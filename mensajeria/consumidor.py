"""Consumidor Kafka con validación determinista en Polars y envío a DLQ."""
import argparse
from datetime import date, datetime, timezone
import json
import logging
from pathlib import Path

import polars as pl

from mensajeria.config import ConfigKafka, RAIZ, conf_librdkafka_consumidor
from mensajeria.productor import _ContadorEntregas, crear_productor, serializar_json
from procesamiento.calidad import validar_avisos, validar_cves

log = logging.getLogger("mensajeria.consumidor")


def crear_consumidor(cfg, group_id=None):
    """Instancia un `confluent_kafka.Consumer` con commit manual."""
    from confluent_kafka import Consumer

    return Consumer(conf_librdkafka_consumidor(cfg, group_id=group_id))


def _registrar_dlq(
    productor_dlq,
    cfg,
    topic_origen,
    partition,
    offset,
    clave,
    payload_crudo,
    motivo,
    error,
    ruta_rechazados=None,
    on_delivery=None,
):
    """Envía un mensaje inválido/corrupto a `vigilante.dlq` y lo audita en JSONL."""
    sobre = {
        "topic_origen": topic_origen,
        "partition": partition,
        "offset": offset,
        "key": clave,
        "motivo": motivo,
        "error": str(error),
        "payload_crudo": payload_crudo,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    productor_dlq.produce(
        topic=cfg.topic_dlq,
        value=serializar_json(sobre),
        key=clave.encode("utf-8") if isinstance(clave, str) else clave,
        on_delivery=on_delivery,
    )
    if ruta_rechazados is not None:
        ruta = Path(ruta_rechazados)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        with open(ruta, "a", encoding="utf-8") as f:
            f.write(json.dumps(sobre, ensure_ascii=False) + "\n")


CAMPOS_NUMERICOS_CVE = (
    "cvss_v40_puntuacion",
    "cvss_v31_puntuacion",
    "cvss_v30_puntuacion",
    "cvss_v2_puntuacion",
    "gravedad_num",
    "epss",
    "epss_percentil",
)
CAMPOS_NUMERICOS_AVISO = ("importancia_num",)


def _preparar_registro_por_topic(topic, cfg, obj):
    """Adapta las claves mínimas si el mensaje viene directo de INCIBE vulnerabilidades."""
    if topic == cfg.topic_incibe_vulnerabilidades and "cve_id" not in obj:
        copia = dict(obj)
        copia["cve_id"] = obj.get("id")
        if "publicado" not in copia:
            copia["publicado"] = obj.get("fecha")
        if "modificado" not in copia:
            copia["modificado"] = obj.get("fecha_modificacion")
        return copia
    return obj


def _error_tipo_numerico(obj, campos):
    """Detecta valores no numéricos o booleanos en campos numéricos del JSON."""
    for campo in campos:
        if campo not in obj or obj[campo] is None:
            continue
        valor = obj[campo]
        if isinstance(valor, bool) or not isinstance(valor, (int, float)):
            return f"Campo numérico inválido '{campo}': {valor!r}"
    return None


def _validar_registros_topic(topic, cfg, items, hoy=None):
    """Valida una lista de mensajes `(meta, dict)` con las reglas de Polars.

    Devuelve `(validos_df, lista_rechazados)` donde cada rechazado es `(meta, motivo, error)`.
    Si un elemento rompe el inferido de tipos de Polars, cae a validación uno a uno
    para aislar solo los mensajes dañados sin perder el resto del lote.
    """
    if not items:
        return pl.DataFrame(), []

    hoy = hoy or date.today()
    es_aviso = topic == cfg.topic_incibe_avisos
    fn_validar = validar_avisos if es_aviso else validar_cves
    campos_num = CAMPOS_NUMERICOS_AVISO if es_aviso else CAMPOS_NUMERICOS_CVE

    filas = []
    items_validables = []
    lista_rech = []

    for meta, obj in items:
        err_tipo = _error_tipo_numerico(obj, campos_num)
        if err_tipo is not None:
            lista_rech.append((meta, "tipo_invalido", err_tipo))
            continue
        fila = dict(_preparar_registro_por_topic(topic, cfg, obj))
        fila["_idx_lote"] = len(items_validables)
        items_validables.append((meta, obj))
        filas.append(fila)

    if not filas:
        return pl.DataFrame(), lista_rech

    try:
        df = pl.DataFrame(filas)
        validos, rechazados = fn_validar(df, hoy=hoy)
        if not rechazados.is_empty():
            for row in rechazados.select(["_idx_lote", "motivo"]).iter_rows(named=True):
                meta, _ = items_validables[row["_idx_lote"]]
                motivo = row["motivo"]
                lista_rech.append((meta, motivo, f"Regla de calidad incumplida: {motivo}"))
        if "_idx_lote" in validos.columns:
            validos = validos.drop("_idx_lote")
        return validos, lista_rech
    except Exception:
        if len(items_validables) == 1:
            meta, _ = items_validables[0]
            lista_rech.append((meta, "esquema_invalido", "Tipos incompatibles en el payload"))
            return pl.DataFrame(), lista_rech

        validos_frames = []
        for meta, obj in items_validables:
            v_df, r_list = _validar_registros_topic(topic, cfg, [(meta, obj)], hoy=hoy)
            if not v_df.is_empty():
                validos_frames.append(v_df)
            lista_rech.extend(r_list)
        if validos_frames:
            return pl.concat(validos_frames, how="diagonal_relaxed"), lista_rech
        return pl.DataFrame(), lista_rech


def _extraer_meta_mensaje(msg):
    """Extrae metadatos y texto UTF-8 de un mensaje de Kafka."""
    clave_raw = msg.key()
    clave = (
        clave_raw.decode("utf-8", errors="replace")
        if isinstance(clave_raw, bytes)
        else clave_raw
    )
    return {
        "topic": msg.topic(),
        "partition": msg.partition(),
        "offset": msg.offset(),
        "key": clave,
        "raw": msg.value(),
    }


def _procesar_lote(
    lote_crudo,
    productor_dlq,
    cfg,
    manejador,
    ruta_rechazados,
    hoy,
):
    """Decodifica, valida y entrega un lote; cualquier fallo individual va a DLQ."""
    por_topic = {}
    rechazados = 0
    validos_total = 0
    contador_dlq = _ContadorEntregas()

    def _enviar_a_dlq(topic_orig, partition, offset, clave, payload, motivo, err):
        _registrar_dlq(
            productor_dlq,
            cfg,
            topic_orig,
            partition,
            offset,
            clave,
            payload,
            motivo,
            err,
            ruta_rechazados=ruta_rechazados,
            on_delivery=contador_dlq.callback,
        )

    for msg in lote_crudo:
        meta = _extraer_meta_mensaje(msg)
        raw = meta["raw"]
        if raw is None:
            _enviar_a_dlq(
                meta["topic"],
                meta["partition"],
                meta["offset"],
                meta["key"],
                "",
                "payload_vacio",
                "Mensaje sin cuerpo",
            )
            rechazados += 1
            continue

        if isinstance(raw, bytes):
            try:
                texto = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                _enviar_a_dlq(
                    meta["topic"],
                    meta["partition"],
                    meta["offset"],
                    meta["key"],
                    raw.decode("utf-8", errors="replace"),
                    "utf8_invalido",
                    exc,
                )
                rechazados += 1
                continue
        else:
            texto = str(raw)

        meta["texto"] = texto
        try:
            obj = json.loads(texto)
        except json.JSONDecodeError as exc:
            _enviar_a_dlq(
                meta["topic"],
                meta["partition"],
                meta["offset"],
                meta["key"],
                texto,
                "json_invalido",
                exc,
            )
            rechazados += 1
            continue

        if not isinstance(obj, dict):
            _enviar_a_dlq(
                meta["topic"],
                meta["partition"],
                meta["offset"],
                meta["key"],
                texto,
                "payload_no_objeto",
                "El mensaje JSON no es un objeto",
            )
            rechazados += 1
            continue

        por_topic.setdefault(meta["topic"], []).append((meta, obj))

    for topic, items in por_topic.items():
        df_val, lista_rech = _validar_registros_topic(topic, cfg, items, hoy=hoy)
        for meta, motivo, err in lista_rech:
            _enviar_a_dlq(
                meta["topic"],
                meta["partition"],
                meta["offset"],
                meta["key"],
                meta["texto"],
                motivo,
                err,
            )
            rechazados += 1

        if not df_val.is_empty():
            if manejador is not None:
                manejador(topic, df_val)
            validos_total += df_val.height

    if rechazados > 0:
        pendientes = int(productor_dlq.flush(15) or 0)
        if (
            pendientes > 0
            or contador_dlq.errores_entrega > 0
            or contador_dlq.confirmados < rechazados
        ):
            raise RuntimeError(
                "No se confirmó la entrega completa a DLQ antes de commit "
                f"(confirmados={contador_dlq.confirmados}, esperados={rechazados}, "
                f"pendientes={pendientes}, errores={contador_dlq.errores_entrega})."
            )
    return validos_total, rechazados


def consumir_mensajes(
    consumidor,
    productor_dlq,
    cfg,
    topics=None,
    manejador=None,
    max_mensajes=None,
    tamano_lote=500,
    timeout_seg=1.0,
    max_vueltas_vacias=3,
    ruta_rechazados=None,
    hoy=None,
):
    """Consume mensajes en micro-lotes con validación, DLQ y commit manual."""
    lista_topics = list(
        topics
        or [
            cfg.topic_cves,
            cfg.topic_incibe_avisos,
            cfg.topic_incibe_vulnerabilidades,
        ]
    )
    ruta_rech = Path(
        ruta_rechazados or (RAIZ / "data" / "rechazados" / "kafka_consumidor.jsonl")
    )
    consumidor.subscribe(lista_topics)

    leidos = 0
    validos = 0
    dlq = 0
    errores_broker = 0
    vueltas_vacias = 0
    lote = []

    def vaciar_lote():
        nonlocal validos, dlq
        if not lote:
            return
        v, r = _procesar_lote(
            lote, productor_dlq, cfg, manejador, ruta_rech, hoy
        )
        validos += v
        dlq += r
        consumidor.commit(asynchronous=False)
        lote.clear()

    try:
        while max_mensajes is None or leidos < max_mensajes:
            msg = consumidor.poll(timeout_seg)
            if msg is None:
                vaciar_lote()
                vueltas_vacias += 1
                if max_vueltas_vacias is not None and vueltas_vacias >= max_vueltas_vacias:
                    break
                continue

            vueltas_vacias = 0
            err = msg.error()
            if err is not None:
                # En confluent_kafka _PARTITION_EOF no es un fallo fatal
                codigo = getattr(err, "code", lambda: None)()
                if str(codigo) == "-191" or "EOF" in str(err):
                    vaciar_lote()
                    continue
                errores_broker += 1
                log.error("Error de broker Kafka: %s", err)
                continue

            lote.append(msg)
            leidos += 1
            if len(lote) >= tamano_lote:
                vaciar_lote()

        vaciar_lote()
    finally:
        consumidor.close()

    return {
        "leidos": leidos,
        "validos": validos,
        "dlq": dlq,
        "errores_broker": errores_broker,
    }


def reprocesar_dlq(
    consumidor,
    productor,
    cfg,
    max_mensajes=None,
    timeout_seg=1.0,
    max_vueltas_vacias=3,
    hoy=None,
):
    """Lee mensajes de `vigilante.dlq` y reenvía los que ahora pasan validación."""
    consumidor.subscribe([cfg.topic_dlq])
    leidos = 0
    reencolados = 0
    descartados = 0
    vueltas_vacias = 0

    try:
        while max_mensajes is None or leidos < max_mensajes:
            msg = consumidor.poll(timeout_seg)
            if msg is None:
                vueltas_vacias += 1
                if max_vueltas_vacias is not None and vueltas_vacias >= max_vueltas_vacias:
                    break
                continue
            vueltas_vacias = 0
            if msg.error() is not None:
                continue
            leidos += 1

            try:
                sobre = json.loads(msg.value().decode("utf-8"))
                topic_orig = sobre["topic_origen"]
                obj = json.loads(sobre["payload_crudo"])
                if not isinstance(obj, dict):
                    raise ValueError("Payload no es objeto JSON")
                df_val, rech = _validar_registros_topic(
                    topic_orig, cfg, [({"topic": topic_orig}, obj)], hoy=hoy
                )
                if df_val.is_empty() or rech:
                    descartados += 1
                else:
                    clave = sobre.get("key")
                    contador = _ContadorEntregas()
                    productor.produce(
                        topic=topic_orig,
                        value=serializar_json(obj),
                        key=clave.encode("utf-8") if isinstance(clave, str) else clave,
                        on_delivery=contador.callback,
                    )
                    pendientes = int(productor.flush(15) or 0)
                    if pendientes > 0 or contador.errores_entrega > 0 or contador.confirmados < 1:
                        raise RuntimeError(
                            f"No se confirmó el reencolado desde DLQ hacia {topic_orig}."
                        )
                    reencolados += 1
            except RuntimeError:
                raise
            except Exception:
                descartados += 1

            consumidor.commit(asynchronous=False)
    finally:
        consumidor.close()

    return {
        "leidos": leidos,
        "reencolados": reencolados,
        "descartados": descartados,
    }


def crear_manejador_postgres(conn, cfg):
    """Persiste solo el topic de CVE; los demás topics mantienen sus destinos actuales."""
    from postgres.db import persistir_cves_validados

    def manejar(topic, df):
        if topic == cfg.topic_cves:
            return persistir_cves_validados(conn, topic, df)
        return 0

    return manejar


def main():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    ap = argparse.ArgumentParser(
        description="Consumidor Kafka con validación Polars y cola de errores (DLQ)."
    )
    ap.add_argument("--max-mensajes", type=int, default=None)
    ap.add_argument("--tamano-lote", type=int, default=500)
    ap.add_argument("--timeout-seg", type=float, default=1.0)
    ap.add_argument("--max-vueltas-vacias", type=int, default=3)
    ap.add_argument("--reprocesar-dlq", action="store_true")
    ap.add_argument(
        "--postgres",
        action="store_true",
        help="Persiste los CVE validados en PostgreSQL antes de confirmar offsets Kafka",
    )
    ap.add_argument(
        "--group-id",
        default=None,
        help="Grupo Kafka opcional (por defecto, KAFKA_GROUP_ID)",
    )
    args = ap.parse_args()

    if args.postgres and args.reprocesar_dlq:
        ap.error("--postgres solo se puede usar en el consumo normal, no al reprocesar la DLQ")

    cfg = ConfigKafka.desde_entorno()
    conn_pg = None
    try:
        manejador = None
        if args.postgres:
            from postgres.db import conectar

            conn_pg = conectar()
            manejador = crear_manejador_postgres(conn_pg, cfg)

        consumidor = crear_consumidor(cfg, group_id=args.group_id)
        productor = crear_productor(cfg)

        if args.reprocesar_dlq:
            resumen = reprocesar_dlq(
                consumidor,
                productor,
                cfg,
                max_mensajes=args.max_mensajes,
                timeout_seg=args.timeout_seg,
                max_vueltas_vacias=args.max_vueltas_vacias,
            )
        else:
            resumen = consumir_mensajes(
                consumidor,
                productor,
                cfg,
                manejador=manejador,
                max_mensajes=args.max_mensajes,
                tamano_lote=args.tamano_lote,
                timeout_seg=args.timeout_seg,
                max_vueltas_vacias=args.max_vueltas_vacias,
            )
    finally:
        if conn_pg is not None:
            conn_pg.close()
    print(json.dumps(resumen, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
