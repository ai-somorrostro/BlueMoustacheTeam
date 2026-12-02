"""Productor Kafka para CVEs integrados, documentos de INCIBE y logs."""
import argparse
from datetime import date, datetime, timezone
import json
import logging
import math
from pathlib import Path

import polars as pl

from mensajeria.config import ConfigKafka, RAIZ, conf_librdkafka_productor

log = logging.getLogger("mensajeria.productor")

RUTAS_LOG_DEFECTO = (
    RAIZ / "data" / "logs" / "scraping.log",
    RAIZ / "data" / "logs" / "cve-descarga.log",
    RAIZ / "data" / "logs" / "cve-normalizar.log",
)


def _limpiar_valor(valor):
    """Convierte NaN/Inf a None y fechas a ISO para evitar JSON inválido."""
    if valor is None:
        return None
    if isinstance(valor, float):
        return valor if math.isfinite(valor) else None
    if isinstance(valor, (date, datetime)):
        return valor.isoformat()
    if isinstance(valor, dict):
        return {k: _limpiar_valor(v) for k, v in valor.items()}
    if isinstance(valor, list):
        return [_limpiar_valor(v) for v in valor]
    return valor


def serializar_json(obj):
    """Serializa un objeto a UTF-8 asegurando que nunca haya valores NaN."""
    limpio = _limpiar_valor(obj)
    return json.dumps(limpio, ensure_ascii=False, allow_nan=False).encode("utf-8")


def crear_productor(cfg):
    """Instancia un `confluent_kafka.Producer` con la configuración indicada."""
    from confluent_kafka import Producer

    return Producer(conf_librdkafka_productor(cfg))


def _construir_sobre_dlq(topic_origen, motivo, error, payload_crudo, clave=None, extra=None):
    sobre = {
        "topic_origen": topic_origen,
        "motivo": motivo,
        "error": str(error),
        "key": clave,
        "payload_crudo": payload_crudo,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if extra:
        sobre.update(extra)
    return sobre


def _enviar_con_reintento(productor, topic, valor_bytes, clave_bytes=None, on_delivery=None):
    """Publica un mensaje gestionando backpressure de la cola interna (`BufferError`)."""
    for _ in range(20):
        try:
            productor.produce(
                topic=topic,
                value=valor_bytes,
                key=clave_bytes,
                on_delivery=on_delivery,
            )
            return
        except BufferError:
            productor.poll(0.1)
    productor.flush(5)
    productor.produce(
        topic=topic,
        value=valor_bytes,
        key=clave_bytes,
        on_delivery=on_delivery,
    )


class _ContadorEntregas:
    def __init__(self):
        self.confirmados = 0
        self.errores_entrega = 0

    def callback(self, err, _msg):
        if err is not None:
            self.errores_entrega += 1
            log.error("Error entregando mensaje a Kafka: %s", err)
        else:
            self.confirmados += 1


def publicar_cves(
    productor,
    cfg,
    ruta_parquet=None,
    tamano_lote=5000,
    limite=None,
):
    """Publica `data/processed/cves.parquet` por lotes hacia `vigilante.cves`."""
    ruta = Path(ruta_parquet or (RAIZ / "data" / "processed" / "cves.parquet"))
    if not ruta.is_file():
        log.warning("No existe %s; se omite publicación de CVEs.", ruta)
        return {"enviados": 0, "confirmados": 0, "dlq": 0, "errores": 0}

    contador = _ContadorEntregas()
    enviados = 0
    dlq = 0
    offset = 0
    lf = pl.scan_parquet(ruta)

    while True:
        pendiente = tamano_lote if limite is None else min(tamano_lote, limite - enviados)
        if pendiente <= 0:
            break
        lote = lf.slice(offset, pendiente).collect()
        if lote.is_empty():
            break

        for fila in lote.iter_rows(named=True):
            cve_id = fila.get("cve_id")
            if not isinstance(cve_id, str) or not cve_id.strip():
                sobre = _construir_sobre_dlq(
                    cfg.topic_cves,
                    "clave_ausente",
                    "Fila sin cve_id válido",
                    json.dumps(_limpiar_valor(fila), ensure_ascii=False),
                )
                _enviar_con_reintento(
                    productor, cfg.topic_dlq, serializar_json(sobre), on_delivery=contador.callback
                )
                dlq += 1
                continue

            payload = serializar_json(fila)
            _enviar_con_reintento(
                productor,
                cfg.topic_cves,
                payload,
                clave_bytes=cve_id.strip().encode("utf-8"),
                on_delivery=contador.callback,
            )
            enviados += 1

        productor.poll(0)
        offset += lote.height
        if lote.height < pendiente:
            break

    productor.flush(30)
    return {
        "enviados": enviados,
        "confirmados": contador.confirmados,
        "dlq": dlq,
        "errores": contador.errores_entrega,
    }


def publicar_jsonl(
    productor,
    cfg,
    ruta_jsonl,
    topic,
    campo_clave,
    limite=None,
):
    """Publica un fichero JSONL usando `campo_clave` como key de Kafka."""
    ruta = Path(ruta_jsonl)
    if not ruta.is_file():
        log.warning("No existe %s; se omite publicación a %s.", ruta, topic)
        return {"enviados": 0, "confirmados": 0, "dlq": 0, "errores": 0}

    contador = _ContadorEntregas()
    enviados = 0
    dlq = 0

    with open(ruta, encoding="utf-8") as f:
        for num_linea, linea in enumerate(f, start=1):
            if limite is not None and enviados >= limite:
                break
            cruda = linea.rstrip("\r\n")
            if not cruda.strip():
                continue
            try:
                obj = json.loads(cruda)
            except json.JSONDecodeError as exc:
                sobre = _construir_sobre_dlq(
                    topic,
                    "json_invalido",
                    exc,
                    cruda,
                    extra={"fichero": str(ruta), "linea": num_linea},
                )
                _enviar_con_reintento(
                    productor, cfg.topic_dlq, serializar_json(sobre), on_delivery=contador.callback
                )
                dlq += 1
                continue

            if not isinstance(obj, dict):
                sobre = _construir_sobre_dlq(
                    topic,
                    "payload_no_objeto",
                    "El registro JSON no es un objeto",
                    cruda,
                    extra={"fichero": str(ruta), "linea": num_linea},
                )
                _enviar_con_reintento(
                    productor, cfg.topic_dlq, serializar_json(sobre), on_delivery=contador.callback
                )
                dlq += 1
                continue

            clave = obj.get(campo_clave)
            if not isinstance(clave, str) or not clave.strip():
                sobre = _construir_sobre_dlq(
                    topic,
                    "clave_ausente",
                    f"Falta campo clave {campo_clave}",
                    cruda,
                    extra={"fichero": str(ruta), "linea": num_linea},
                )
                _enviar_con_reintento(
                    productor, cfg.topic_dlq, serializar_json(sobre), on_delivery=contador.callback
                )
                dlq += 1
                continue

            _enviar_con_reintento(
                productor,
                topic,
                serializar_json(obj),
                clave_bytes=clave.strip().encode("utf-8"),
                on_delivery=contador.callback,
            )
            enviados += 1
            if enviados % 500 == 0:
                productor.poll(0)

    productor.flush(30)
    return {
        "enviados": enviados,
        "confirmados": contador.confirmados,
        "dlq": dlq,
        "errores": contador.errores_entrega,
    }


def _cargar_offsets_logs(ruta_estado):
    if not ruta_estado.is_file():
        return {}
    try:
        datos = json.loads(ruta_estado.read_text(encoding="utf-8"))
        return {k: int(v) for k, v in datos.items()} if isinstance(datos, dict) else {}
    except (json.JSONDecodeError, ValueError):
        return {}


def _guardar_offsets_logs(ruta_estado, offsets):
    ruta_estado.parent.mkdir(parents=True, exist_ok=True)
    tmp = ruta_estado.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(offsets, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    tmp.replace(ruta_estado)


def publicar_logs(
    productor,
    cfg,
    rutas_log=None,
    ruta_estado=None,
    desde_inicio=False,
    formato=None,
    limite=None,
):
    """Publica líneas nuevas de logs en `vigilante.scraping.log` (JSON o texto plano)."""
    rutas = [Path(r) for r in (rutas_log or RUTAS_LOG_DEFECTO)]
    estado_path = Path(ruta_estado or (RAIZ / "data" / "state" / "kafka_logs_offsets.json"))
    modo_formato = (formato or cfg.log_formato).strip().lower()
    if modo_formato not in ("json", "texto"):
        raise ValueError(f"Formato de log inválido: {modo_formato!r}")

    offsets = {} if desde_inicio else _cargar_offsets_logs(estado_path)
    nuevos_offsets = dict(offsets)
    contador = _ContadorEntregas()
    enviados = 0

    for ruta in rutas:
        if not ruta.is_file():
            continue
        tamano = ruta.stat().st_size
        offset_inicial = 0 if desde_inicio else offsets.get(ruta.name, 0)
        if offset_inicial > tamano:
            offset_inicial = 0

        with open(ruta, "rb") as f:
            f.seek(offset_inicial)
            while True:
                if limite is not None and enviados >= limite:
                    break
                linea_bytes = f.readline()
                if not linea_bytes:
                    break
                linea = linea_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                if not linea.strip():
                    nuevos_offsets[ruta.name] = f.tell()
                    continue

                if modo_formato == "json":
                    valor = serializar_json({"log_origen": ruta.name, "mensaje": linea})
                else:
                    valor = linea.encode("utf-8")

                _enviar_con_reintento(
                    productor,
                    cfg.topic_scraping_log,
                    valor,
                    clave_bytes=ruta.name.encode("utf-8"),
                    on_delivery=contador.callback,
                )
                enviados += 1
                nuevos_offsets[ruta.name] = f.tell()

    productor.flush(30)
    if contador.errores_entrega == 0 and not desde_inicio:
        _guardar_offsets_logs(estado_path, nuevos_offsets)
    return {
        "enviados": enviados,
        "confirmados": contador.confirmados,
        "errores": contador.errores_entrega,
    }


def main():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    ap = argparse.ArgumentParser(
        description="Publica datasets procesados, INCIBE y logs en Kafka."
    )
    ap.add_argument(
        "--fuente",
        choices=["cves", "avisos", "vulnerabilidades", "logs", "todo"],
        required=True,
    )
    ap.add_argument("--limite", type=int, default=None, help="Máximo de mensajes por fuente")
    ap.add_argument("--desde-inicio", action="store_true", help="Relee logs desde el byte 0")
    ap.add_argument(
        "--formato-log",
        choices=["json", "texto"],
        default=None,
        help="Sobreescribe KAFKA_LOG_FORMATO",
    )
    args = ap.parse_args()

    cfg = ConfigKafka.desde_entorno()
    productor = crear_productor(cfg)
    resumen = {}

    if args.fuente in ("avisos", "todo"):
        resumen["avisos"] = publicar_jsonl(
            productor,
            cfg,
            RAIZ / "data" / "clean" / "incibe_avisos.jsonl",
            cfg.topic_incibe_avisos,
            "url",
            limite=args.limite,
        )
    if args.fuente in ("vulnerabilidades", "todo"):
        resumen["vulnerabilidades"] = publicar_jsonl(
            productor,
            cfg,
            RAIZ / "data" / "clean" / "incibe_vulnerabilidades.jsonl",
            cfg.topic_incibe_vulnerabilidades,
            "id",
            limite=args.limite,
        )
    if args.fuente in ("cves", "todo"):
        resumen["cves"] = publicar_cves(productor, cfg, limite=args.limite)
    if args.fuente in ("logs", "todo"):
        resumen["logs"] = publicar_logs(
            productor,
            cfg,
            desde_inicio=args.desde_inicio,
            formato=args.formato_log,
            limite=args.limite,
        )

    print(json.dumps(resumen, ensure_ascii=False, indent=2))
    hay_errores = any(v.get("errores", 0) > 0 for v in resumen.values())
    if hay_errores:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
