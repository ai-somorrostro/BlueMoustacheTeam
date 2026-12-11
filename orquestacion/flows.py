"""Flows y tasks de Prefect para orquestar ingesta, procesamiento Polars y Kafka.

Cada fuente dispone de su propio flow y cada fase corre como `@task` con
reintentos y backoff exponencial. Pensado para apuntar a un servidor local
(`PREFECT_API_URL=http://127.0.0.1:4200/api`) o ejecutarse en modo efímero.

Uso:
    python -m orquestacion.flows --flow incibe-avisos --max-paginas 1
    python -m orquestacion.flows --flow cve-masiva --sin-kafka
    python -m orquestacion.flows --flow demo-fallo --fallos-simulados 2
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

os.environ.setdefault("DO_NOT_TRACK", "1")
os.environ.setdefault("PREFECT_SERVER_ANALYTICS_ENABLED", "false")

from prefect import flow, get_run_logger, task
from prefect.tasks import exponential_backoff

from mensajeria.config import ConfigKafka, RAIZ
from mensajeria.productor import (
    crear_productor,
    publicar_cves,
    publicar_jsonl,
    publicar_logs,
)
from procesamiento.pipeline import ejecutar_pipeline
from postgres.consultas import generar_alertas_kev
from postgres.db import conectar


def _ejecutar_modulo(modulo, argumentos=None, timeout_s=3600):
    """Ejecuta un módulo Python del repo con timeout y falla con RuntimeError si hay error."""
    cmd = [sys.executable, "-m", modulo, *(argumentos or [])]
    try:
        res = subprocess.run(
            cmd,
            cwd=str(RAIZ),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Timeout ({timeout_s}s) ejecutando `{' '.join(cmd)}`"
        ) from exc
    if res.returncode != 0:
        detalle = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(
            f"Falló `{' '.join(cmd)}` (código {res.returncode}): {detalle}"
        )
    return res.stdout.strip()


@task(
    name="scrapear-incibe",
    retries=3,
    retry_delay_seconds=exponential_backoff(backoff_factor=10),
)
def tarea_scrapear_incibe(
    fuente,
    max_paginas=None,
    dias=None,
    completa=False,
    refrescar=False,
    forzar=False,
):
    """Ejecuta un scraper de INCIBE (`incibe_avisos` o `incibe_vulnerabilidades`)."""
    log = get_run_logger()
    args = [fuente]
    if max_paginas is not None:
        args.extend(["--max-paginas", str(max_paginas)])
    if dias is not None:
        args.extend(["--dias", str(dias)])
    if completa:
        args.append("--completa")
    if refrescar:
        args.append("--refrescar")
    if forzar:
        args.append("--forzar")
    carga_larga = completa or forzar or (dias is not None and dias >= 2) or (max_paginas is not None and max_paginas > 10)
    timeout_s = 10800 if carga_larga else 1800
    log.info("Lanzando scraper %s con args=%s (timeout=%ss)", fuente, args, timeout_s)
    return _ejecutar_modulo("ingesta.ejecutar", args, timeout_s=timeout_s)


@task(
    name="descargar-cve-masiva",
    retries=3,
    retry_delay_seconds=exponential_backoff(backoff_factor=15),
)
def tarea_descargar_cve(fuentes=None, desde_anio=None, hasta_anio=None, forzar=False):
    """Descarga feeds masivos (NVD, cvelistV5, KEV, EPSS, CWE)."""
    log = get_run_logger()
    args = ["--todo"] if not fuentes else [f"--{f}" for f in fuentes]
    if desde_anio is not None:
        args.extend(["--desde-anio", str(desde_anio)])
    if hasta_anio is not None:
        args.extend(["--hasta-anio", str(hasta_anio)])
    if forzar:
        args.append("--forzar")
    log.info("Descargando CVE masiva con args=%s", args)
    return _ejecutar_modulo("ingesta.cve.descargar", args, timeout_s=3600)


@task(
    name="normalizar-cve-masiva",
    retries=2,
    retry_delay_seconds=exponential_backoff(backoff_factor=5),
)
def tarea_normalizar_cve(fuentes=None):
    """Normaliza las descargas masivas a `data/clean/cve/*.parquet`."""
    log = get_run_logger()
    args = ["--todo"] if not fuentes else [f"--{f}" for f in fuentes]
    log.info("Normalizando CVE masiva con args=%s", args)
    return _ejecutar_modulo("ingesta.cve.normalizar", args, timeout_s=3600)


@task(
    name="procesar-polars",
    retries=2,
    retry_delay_seconds=exponential_backoff(backoff_factor=5),
)
def tarea_procesar_polars(dir_clean=None, dir_processed=None, dir_rechazados=None):
    """Aplica calidad, deduplicación e integración con Polars a `data/processed/`."""
    log = get_run_logger()
    informe = ejecutar_pipeline(
        dir_clean=dir_clean,
        dir_processed=dir_processed,
        dir_rechazados=dir_rechazados,
    )
    log.info("Procesamiento Polars completado: salidas=%d", len(informe["salidas"]))
    return informe


@task(
    name="publicar-kafka",
    retries=3,
    retry_delay_seconds=exponential_backoff(backoff_factor=5),
)
def tarea_publicar_kafka(fuentes, limite=None, solo_modificados=False):
    """Publica las fuentes indicadas en sus topics Kafka (y logs a scraping.log)."""
    log = get_run_logger()
    cfg = ConfigKafka.desde_entorno()
    productor = crear_productor(cfg)
    resumen = {}

    if "avisos" in fuentes or "todo" in fuentes:
        resumen["avisos"] = publicar_jsonl(
            productor,
            cfg,
            RAIZ / "data" / "clean" / "incibe_avisos.jsonl",
            cfg.topic_incibe_avisos,
            "url",
            limite=limite,
        )
    if "vulnerabilidades" in fuentes or "todo" in fuentes:
        resumen["vulnerabilidades"] = publicar_jsonl(
            productor,
            cfg,
            RAIZ / "data" / "clean" / "incibe_vulnerabilidades.jsonl",
            cfg.topic_incibe_vulnerabilidades,
            "id",
            limite=limite,
        )
    if "cves" in fuentes or "todo" in fuentes:
        resumen["cves"] = publicar_cves(
            productor,
            cfg,
            limite=limite,
            solo_modificados=solo_modificados,
        )
    if "logs" in fuentes or "todo" in fuentes:
        resumen["logs"] = publicar_logs(productor, cfg, limite=limite)

    hay_errores = any(
        v.get("errores", 0) > 0
        or v.get("pendientes", 0) > 0
        or v.get("confirmados", 0) < v.get("enviados", 0) + v.get("dlq", 0)
        for v in resumen.values()
    )
    if hay_errores:
        raise RuntimeError(f"Errores o entregas sin confirmar en Kafka: {resumen}")
    log.info("Publicación Kafka completada: %s", resumen)
    return resumen


@task(
    name="comprobar-versiones",
    retries=2,
    retry_delay_seconds=exponential_backoff(backoff_factor=10),
)
def tarea_comprobar_versiones(seco=False):
    """Cruza inventario con rangos CPE en Elasticsearch y actualiza `coincidencias`."""
    log = get_run_logger()
    args = ["--seco"] if seco else []
    log.info("Ejecutando comprobador de versiones con args=%s", args)
    salida = _ejecutar_modulo("comprobador.comprobar", args, timeout_s=1800)
    ultima = salida.splitlines()[-1].strip() if salida else ""
    if ultima:
        try:
            return json.loads(ultima)
        except json.JSONDecodeError:
            pass
    return {"salida": salida}


@task(
    name="generar-alertas-kev",
    retries=2,
    retry_delay_seconds=exponential_backoff(backoff_factor=5),
)
def tarea_alertas_kev():
    """Detecta e inserta de forma idempotente nuevas alertas KEV en PostgreSQL."""
    log = get_run_logger()
    with conectar() as conn:
        resumen = generar_alertas_kev(conn)
    log.info(
        "Alertas KEV procesadas: nuevas=%d total=%d",
        resumen["total_nuevas"],
        resumen["total_alertas"],
    )
    return resumen


@task(
    name="demo-fallo-recuperable",
    retries=3,
    retry_delay_seconds=[1, 2, 4],
)
def tarea_demo_fallo_recuperable(fallos_simulados=2, estado_intentos=None):
    """Falla los primeros `fallos_simulados` intentos y se recupera en el siguiente."""
    log = get_run_logger()
    if estado_intentos is None:
        estado_intentos = {}
    intento = estado_intentos.get("intentos", 0) + 1
    estado_intentos["intentos"] = intento

    if intento <= fallos_simulados:
        log.warning(
            "Fallo transitorio simulado (%d/%d); Prefect reintentará con backoff.",
            intento,
            fallos_simulados,
        )
        raise RuntimeError(f"Fallo forzado en intento {intento}")

    log.info("Recuperado con éxito en el intento %d.", intento)
    return {"intentos_totales": intento, "estado": "recuperado"}


@flow(name="incibe-avisos")
def flow_incibe_avisos(
    max_paginas=None,
    completa=False,
    refrescar=False,
    publicar_kafka=True,
    limite_kafka=None,
):
    """Flow por fuente: scraper de avisos INCIBE -> Polars -> Kafka."""
    scrape = tarea_scrapear_incibe(
        "incibe_avisos",
        max_paginas=max_paginas,
        completa=completa,
        refrescar=refrescar,
    )
    informe = tarea_procesar_polars(wait_for=[scrape])
    kafka_res = None
    if publicar_kafka:
        kafka_res = tarea_publicar_kafka(["avisos", "logs"], limite=limite_kafka, wait_for=[informe])
    return {"informe": informe, "kafka": kafka_res}


@flow(name="incibe-vulnerabilidades")
def flow_incibe_vulnerabilidades(
    dias=2,
    max_paginas=None,
    forzar=False,
    publicar_kafka=True,
    limite_kafka=None,
):
    """Flow por fuente: scraper de vulnerabilidades INCIBE -> Polars -> Kafka."""
    scrape = tarea_scrapear_incibe(
        "incibe_vulnerabilidades",
        dias=dias,
        max_paginas=max_paginas,
        forzar=forzar,
    )
    informe = tarea_procesar_polars(wait_for=[scrape])
    kafka_res = None
    if publicar_kafka:
        kafka_res = tarea_publicar_kafka(
            ["vulnerabilidades", "logs"], limite=limite_kafka, wait_for=[informe]
        )
    return {"informe": informe, "kafka": kafka_res}


@flow(name="cve-masiva")
def flow_cve_masiva(
    fuentes=None,
    desde_anio=None,
    hasta_anio=None,
    publicar_kafka=True,
    limite_kafka=None,
    solo_modificados=False,
):
    """Flow por fuente: descarga masiva -> normalización -> Polars -> Kafka."""
    desc = tarea_descargar_cve(
        fuentes=fuentes,
        desde_anio=desde_anio,
        hasta_anio=hasta_anio,
    )
    norm = tarea_normalizar_cve(fuentes=fuentes, wait_for=[desc])
    informe = tarea_procesar_polars(wait_for=[norm])
    kafka_res = None
    if publicar_kafka:
        kafka_res = tarea_publicar_kafka(
            ["cves", "logs"],
            limite=limite_kafka,
            solo_modificados=solo_modificados,
            wait_for=[informe],
        )
    return {"informe": informe, "kafka": kafka_res}


@flow(name="pipeline-completo")
def flow_pipeline_completo(
    max_paginas_avisos=2,
    dias_vulns=2,
    fuentes_cve=None,
    publicar_kafka=True,
    limite_kafka=None,
    solo_modificados=False,
):
    """Flow maestro: actualiza todas las fuentes, integra en Polars y publica en Kafka."""
    t_av = tarea_scrapear_incibe("incibe_avisos", max_paginas=max_paginas_avisos)
    t_vu = tarea_scrapear_incibe("incibe_vulnerabilidades", dias=dias_vulns)
    t_desc = tarea_descargar_cve(fuentes=fuentes_cve)
    t_norm = tarea_normalizar_cve(fuentes=fuentes_cve, wait_for=[t_desc])
    informe = tarea_procesar_polars(wait_for=[t_av, t_vu, t_norm])
    kafka_res = None
    if publicar_kafka:
        kafka_res = tarea_publicar_kafka(
            ["todo"],
            limite=limite_kafka,
            solo_modificados=solo_modificados,
            wait_for=[informe],
        )
    return {"informe": informe, "kafka": kafka_res}


FUENTES_CVE_DIARIAS = ("nvd", "kev", "epss")


@flow(name="ejecucion-diaria")
def flow_ejecucion_diaria(
    max_paginas_avisos=2,
    dias_vulns=2,
    fuentes_cve=FUENTES_CVE_DIARIAS,
    publicar_kafka=True,
    limite_kafka=None,
    solo_modificados=True,
    comprobar_seco=False,
):
    """Flow diario: ingesta -> Polars -> Kafka incremental -> comprobador -> alertas KEV."""
    fuentes = list(fuentes_cve) if fuentes_cve is not None else list(FUENTES_CVE_DIARIAS)
    t_av = tarea_scrapear_incibe("incibe_avisos", max_paginas=max_paginas_avisos)
    t_vu = tarea_scrapear_incibe("incibe_vulnerabilidades", dias=dias_vulns)
    t_desc = tarea_descargar_cve(fuentes=fuentes)
    t_norm = tarea_normalizar_cve(fuentes=fuentes, wait_for=[t_desc])
    informe = tarea_procesar_polars(wait_for=[t_av, t_vu, t_norm])
    kafka_res = None
    if publicar_kafka:
        kafka_res = tarea_publicar_kafka(
            ["todo"],
            limite=limite_kafka,
            solo_modificados=solo_modificados,
            wait_for=[informe],
        )
    espera_comp = [kafka_res] if kafka_res is not None else [informe]
    comp = tarea_comprobar_versiones(seco=comprobar_seco, wait_for=espera_comp)
    alertas = None
    if not comprobar_seco:
        alertas = tarea_alertas_kev(wait_for=[comp])
    return {
        "informe": informe,
        "kafka": kafka_res,
        "comprobador": comp,
        "alertas_kev": alertas,
    }


@flow(name="alertas-kev")
def flow_alertas_kev():
    """Flow de comprobación de nuevas alertas KEV en el inventario."""
    return tarea_alertas_kev()


@flow(name="demo-fallo-recuperacion")
def flow_demo_fallo_recuperacion(fallos_simulados=2):
    """Demo de recuperación automática ante fallo transitorio con backoff."""
    estado = {"intentos": 0}
    return tarea_demo_fallo_recuperable(
        fallos_simulados=fallos_simulados, estado_intentos=estado
    )


def main():
    ap = argparse.ArgumentParser(description="Ejecuta flows de Prefect del proyecto.")
    ap.add_argument(
        "--flow",
        choices=[
            "incibe-avisos",
            "incibe-vulnerabilidades",
            "cve-masiva",
            "completo",
            "diario",
            "alertas-kev",
            "demo-fallo",
        ],
        required=True,
    )
    ap.add_argument(
        "--max-paginas",
        type=int,
        default=None,
        help="Máximo de páginas en scrapers (por defecto 2, salvo --completa)",
    )
    ap.add_argument("--dias", type=int, default=2)
    ap.add_argument("--completa", action="store_true", help="Carga completa en incibe-avisos")
    ap.add_argument("--refrescar", action="store_true", help="Re-descarga URLs ya guardadas en incibe-avisos")
    ap.add_argument(
        "--forzar",
        action="store_true",
        help="Ignora el techo de páginas/días en incibe-vulnerabilidades",
    )
    ap.add_argument("--fallos-simulados", type=int, default=2)
    ap.add_argument("--sin-kafka", action="store_true")
    ap.add_argument("--seco", action="store_true", help="Ejecuta el comprobador sin escribir en PostgreSQL (en --flow diario)")
    ap.add_argument("--limite-kafka", type=int, default=None)
    ap.add_argument(
        "--solo-modificados",
        action="store_true",
        help="Publica solo CVEs nuevos o modificados frente a cves_publicados en PostgreSQL",
    )
    ap.add_argument(
        "--api-url",
        default=None,
        help="Sobreescribe PREFECT_API_URL (ej. http://127.0.0.1:4200/api)",
    )
    args = ap.parse_args()

    if args.api_url:
        os.environ["PREFECT_API_URL"] = args.api_url

    max_paginas = args.max_paginas if args.max_paginas is not None else (None if args.completa else 2)
    publicar = not args.sin_kafka
    if args.flow == "incibe-avisos":
        salida = flow_incibe_avisos(
            max_paginas=max_paginas,
            completa=args.completa,
            refrescar=args.refrescar,
            publicar_kafka=publicar,
            limite_kafka=args.limite_kafka,
        )
    elif args.flow == "incibe-vulnerabilidades":
        salida = flow_incibe_vulnerabilidades(
            dias=args.dias,
            max_paginas=max_paginas,
            forzar=args.forzar,
            publicar_kafka=publicar,
            limite_kafka=args.limite_kafka,
        )
    elif args.flow == "cve-masiva":
        salida = flow_cve_masiva(
            publicar_kafka=publicar,
            limite_kafka=args.limite_kafka,
            solo_modificados=args.solo_modificados,
        )
    elif args.flow == "completo":
        salida = flow_pipeline_completo(
            max_paginas_avisos=max_paginas,
            dias_vulns=args.dias,
            publicar_kafka=publicar,
            limite_kafka=args.limite_kafka,
            solo_modificados=args.solo_modificados,
        )
    elif args.flow == "diario":
        salida = flow_ejecucion_diaria(
            max_paginas_avisos=max_paginas,
            dias_vulns=args.dias,
            publicar_kafka=publicar,
            limite_kafka=args.limite_kafka,
            solo_modificados=True,
            comprobar_seco=args.seco,
        )
    elif args.flow == "alertas-kev":
        salida = flow_alertas_kev()
    else:
        salida = flow_demo_fallo_recuperacion(fallos_simulados=args.fallos_simulados)

    print(json.dumps(salida, ensure_ascii=False, indent=2, default=str))


if __name__ == "__main__":
    main()

