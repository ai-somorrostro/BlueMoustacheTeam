"""Prueba de extremo a extremo y de fallos: productor -> Kafka -> consumidor -> PostgreSQL.

Es la evidencia reproducible de que el flujo completo funciona y de cómo se
comporta ante fallos. Usa el código real del proyecto (serialización del
productor, `_procesar_lote` del consumidor y `persistir_cves_validados`), no
copias.

Qué hace, en orden:
  1. Elige N CVE reales y deterministas de `data/processed/cves.parquet`
     (los primeros N en KEV, ordenados por cve_id) y los borra de
     `cves_validados` para poder ver que llegan.
  2. Apunta el final actual de cada partición de `vigilante.cves` y
     `vigilante.dlq`: la prueba solo leerá lo que publique ella.
  3. Publica los N CVE y 2 mensajes malos (JSON roto e identificador
     inválido sin `modificado`; Logstash también los manda a su DLQ, así que
     no llegan a Elasticsearch).
  4. Consume desde esas posiciones con el consumidor real y su manejador de
     PostgreSQL, y confirma los offsets después de guardar.
  5. Comprueba: los N están en PostgreSQL y los 2 malos están en
     `vigilante.dlq` con su motivo.
  6. Relectura (simula que el consumidor se cae antes de confirmar y vuelve
     a leer lo mismo): consume otra vez los mismos mensajes y comprueba que
     no hay duplicados ni actualizaciones (ON CONFLICT + hash).
  7. Guarda un JSON de evidencia en `data/evidencias/`.

Uso (desde la raíz del repo, con los .env de Kafka y PostgreSQL):
    python -m mensajeria.prueba_e2e
    python -m mensajeria.prueba_e2e --n 20
Sale con código 0 si todas las comprobaciones pasan y 1 si alguna falla.
"""
import argparse
from datetime import date, datetime, timezone
import json
import logging
import time

import polars as pl

from mensajeria.config import RAIZ, ConfigKafka, conf_librdkafka_consumidor
from mensajeria.consumidor import _procesar_lote, crear_manejador_postgres
from mensajeria.productor import (
    _ContadorEntregas,
    _enviar_con_reintento,
    crear_productor,
    serializar_json,
)

log = logging.getLogger("mensajeria.prueba_e2e")

GRUPO = "bmt-ingesta-prueba-e2e"  # cabe en la ACL prefijada bmt-ingesta-
CLAVE_JSON_ROTO = "PRUEBA-E2E-JSON-ROTO"
CLAVE_ID_INVALIDO = "PRUEBA-E2E-ID-INVALIDO"


def elegir_cves(ruta, n):
    """N CVE reales y siempre los mismos: los primeros en KEV por cve_id."""
    lf = pl.scan_parquet(ruta)
    if "en_kev" in lf.collect_schema().names():
        lf = lf.filter(pl.col("en_kev"))
    return lf.sort("cve_id").head(n).collect()


def posiciones_finales(consumidor, topic):
    """{particion: offset_final} de un topic antes de publicar."""
    from confluent_kafka import TopicPartition

    meta = consumidor.list_topics(topic, timeout=15)
    particiones = sorted(meta.topics[topic].partitions)
    finales = {}
    for p in particiones:
        _bajo, alto = consumidor.get_watermark_offsets(TopicPartition(topic, p), timeout=15)
        finales[p] = alto
    return finales


def leer_desde(consumidor, topic, posiciones, hasta_claves, timeout_s=90):
    """Lee `topic` desde `posiciones` hasta ver todas las claves esperadas."""
    from confluent_kafka import TopicPartition

    consumidor.assign([TopicPartition(topic, p, o) for p, o in posiciones.items()])
    pendientes = set(hasta_claves)
    mensajes = []
    limite = time.monotonic() + timeout_s
    while pendientes and time.monotonic() < limite:
        msg = consumidor.poll(1.0)
        if msg is None or msg.error() is not None:
            continue
        mensajes.append(msg)
        clave = msg.key().decode("utf-8", errors="replace") if msg.key() else None
        pendientes.discard(clave)
    return mensajes, pendientes


def estado_pg(conn, ids):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT cve_id, validado_at FROM cves_validados WHERE cve_id = ANY(%s)",
            (list(ids),),
        )
        return {cve_id: validado_at for cve_id, validado_at in cur.fetchall()}


def ejecutar(n=20, timeout_s=90):
    from confluent_kafka import Consumer

    from postgres.db import conectar

    cfg = ConfigKafka.desde_entorno()
    hoy = date.today()
    comprobaciones = []

    def comprobar(nombre, ok, detalle=""):
        comprobaciones.append({"comprobacion": nombre, "ok": bool(ok), "detalle": detalle})
        log.info("%s %s %s", "OK   " if ok else "FALLO", nombre, detalle)

    df = elegir_cves(RAIZ / "data" / "processed" / "cves.parquet", n)
    ids = df["cve_id"].to_list()
    if not ids:
        raise SystemExit("No hay CVE en data/processed/cves.parquet")

    conn = conectar()
    with conn.cursor() as cur:
        cur.execute("DELETE FROM cves_validados WHERE cve_id = ANY(%s)", (ids,))
    conn.commit()
    comprobar("antes: los CVE de la prueba no están en PostgreSQL", not estado_pg(conn, ids),
              f"{len(ids)} CVE elegidos")

    aux = Consumer(conf_librdkafka_consumidor(cfg, group_id=GRUPO))
    inicio_cves = posiciones_finales(aux, cfg.topic_cves)
    inicio_dlq = posiciones_finales(aux, cfg.topic_dlq)
    aux.close()

    # 3) Publicar: N buenos + 2 malos
    productor = crear_productor(cfg)
    entregas = _ContadorEntregas()
    t0 = time.monotonic()
    for fila in df.iter_rows(named=True):
        _enviar_con_reintento(productor, cfg.topic_cves, serializar_json(fila),
                              clave_bytes=fila["cve_id"].encode("utf-8"),
                              on_delivery=entregas.callback)
    _enviar_con_reintento(productor, cfg.topic_cves, b'{"cve_id": "CVE-PRUEBA-ROTO", ',
                          clave_bytes=CLAVE_JSON_ROTO.encode(), on_delivery=entregas.callback)
    _enviar_con_reintento(productor, cfg.topic_cves,
                          serializar_json({"cve_id": "CVE-PRUEBA-MALO",
                                           "descripcion": "mensaje de prueba e2e"}),
                          clave_bytes=CLAVE_ID_INVALIDO.encode(), on_delivery=entregas.callback)
    productor.flush(30)
    comprobar("productor: Kafka confirma todas las entregas",
              entregas.confirmados == n + 2 and entregas.errores_entrega == 0,
              f"confirmados={entregas.confirmados} errores={entregas.errores_entrega}")

    # 4) Consumir con el código real y guardar en PostgreSQL
    claves = set(ids) | {CLAVE_JSON_ROTO, CLAVE_ID_INVALIDO}
    ruta_rech = RAIZ / "data" / "rechazados" / "kafka_prueba_e2e.jsonl"
    manejador = crear_manejador_postgres(conn, cfg)

    consumidor = Consumer(conf_librdkafka_consumidor(cfg, group_id=GRUPO))
    mensajes, faltan = leer_desde(consumidor, cfg.topic_cves, inicio_cves, claves, timeout_s)
    comprobar("consumidor: recibe todos los mensajes publicados", not faltan,
              f"leidos={len(mensajes)} faltan={sorted(faltan)}")
    validos, rechazados = _procesar_lote(mensajes, productor, cfg, manejador, ruta_rech, hoy)
    consumidor.commit(asynchronous=False)  # solo después de guardar en PostgreSQL
    consumidor.close()
    segundos = round(time.monotonic() - t0, 2)

    pg1 = estado_pg(conn, ids)
    comprobar("PostgreSQL: los N CVE válidos están guardados", len(pg1) == len(ids),
              f"{len(pg1)} de {len(ids)} en cves_validados")
    comprobar("consumidor: los 2 mensajes malos se rechazan", rechazados >= 2,
              f"validos={validos} rechazados={rechazados}")

    # 5) Los malos están en la DLQ con su motivo
    lector = Consumer(conf_librdkafka_consumidor(cfg, group_id=GRUPO))
    msgs_dlq, faltan_dlq = leer_desde(lector, cfg.topic_dlq, inicio_dlq,
                                      {CLAVE_JSON_ROTO, CLAVE_ID_INVALIDO}, timeout_s)
    lector.close()
    motivos = {}
    for m in msgs_dlq:
        try:
            sobre = json.loads(m.value())
        except (TypeError, ValueError):
            continue
        if isinstance(sobre, dict) and sobre.get("key") in (CLAVE_JSON_ROTO, CLAVE_ID_INVALIDO):
            motivos[sobre["key"]] = sobre.get("motivo")
    comprobar("DLQ: el JSON roto está con su motivo",
              motivos.get(CLAVE_JSON_ROTO) == "json_invalido", str(motivos.get(CLAVE_JSON_ROTO)))
    comprobar("DLQ: el identificador inválido está con su motivo",
              bool(motivos.get(CLAVE_ID_INVALIDO)), str(motivos.get(CLAVE_ID_INVALIDO)))

    # 6) Relectura: como si el consumidor se cayera antes de confirmar
    relector = Consumer(conf_librdkafka_consumidor(cfg, group_id=GRUPO))
    mensajes2, _ = leer_desde(relector, cfg.topic_cves, inicio_cves, set(ids), timeout_s)
    relector.close()
    buenos = [m for m in mensajes2 if m.key() and m.key().decode() in set(ids)]
    _procesar_lote(buenos, productor, cfg, manejador, ruta_rech, hoy)
    pg2 = estado_pg(conn, ids)
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM cves_validados WHERE cve_id = ANY(%s)", (ids,))
        filas = cur.fetchone()[0]
    comprobar("relectura: no hay duplicados (una fila por CVE)", filas == len(ids),
              f"filas={filas}")
    comprobar("relectura: no se reescribe nada (mismo validado_at)", pg1 == pg2,
              "ON CONFLICT ... WHERE hash distinto")
    conn.close()

    resultado = {
        "fecha_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "n_cves": len(ids),
        "cves": ids,
        "segundos_publicar_a_guardar": segundos,
        "comprobaciones": comprobaciones,
        "todo_ok": all(c["ok"] for c in comprobaciones),
    }
    destino = RAIZ / "data" / "evidencias" / (
        f"kafka-e2e-{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H%M%SZ')}.json")
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(json.dumps(resultado, ensure_ascii=False, indent=2, default=str) + "\n",
                       encoding="utf-8")
    log.info("evidencia guardada en %s", destino)
    log.info("RESULTADO: %s (%d/%d comprobaciones OK)",
             "TODO OK" if resultado["todo_ok"] else "HAY FALLOS",
             sum(c["ok"] for c in comprobaciones), len(comprobaciones))
    return resultado


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description="Prueba de extremo a extremo Kafka -> PostgreSQL")
    ap.add_argument("--n", type=int, default=20, help="CVE reales a publicar (por defecto 20)")
    ap.add_argument("--timeout", type=int, default=90, help="Segundos máximos de espera")
    args = ap.parse_args()
    resultado = ejecutar(n=args.n, timeout_s=args.timeout)
    raise SystemExit(0 if resultado["todo_ok"] else 1)


if __name__ == "__main__":
    main()
