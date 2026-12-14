"""Gestión del work pool, deployment diario y worker de Prefect 3.

Uso:
    python -m orquestacion.worker --desplegar
    python -m orquestacion.worker --iniciar
    python -m orquestacion.worker --ejecutar-ahora
"""
import argparse
import json
import logging
import os
from pathlib import Path
import subprocess
import sys

from mensajeria.config import RAIZ

log = logging.getLogger("orquestacion.worker")

PREFECT_API_DEFECTO = "http://127.0.0.1:4200/api"
POOL_DEFECTO = "vigilante-pool"
DEPLOYMENT_DIARIO = "ejecucion-diaria/diario"
CRON_DIARIO_DEFECTO = "0 3 * * *"
ZONA_HORARIA_DEFECTO = "Europe/Madrid"


def configurar_entorno_prefect(api_url=None):
    """Fija las variables mínimas de Prefect sin telemetría."""
    os.environ["DO_NOT_TRACK"] = "1"
    os.environ["PREFECT_SERVER_ANALYTICS_ENABLED"] = "false"
    if api_url:
        os.environ["PREFECT_API_URL"] = api_url
    else:
        os.environ.setdefault("PREFECT_API_URL", PREFECT_API_DEFECTO)
    return os.environ["PREFECT_API_URL"]


def _comando_prefect(argumentos):
    """Construye la invocación al binario `prefect` del mismo entorno Python."""
    binario = Path(sys.executable).with_name("prefect")
    if binario.is_file():
        return [str(binario), *argumentos]
    return [sys.executable, "-m", "prefect", *argumentos]


def _ejecutar_prefect(argumentos, comprobar=True):
    cmd = _comando_prefect(argumentos)
    res = subprocess.run(
        cmd,
        cwd=str(RAIZ),
        capture_output=True,
        text=True,
        check=False,
    )
    if comprobar and res.returncode != 0:
        detalle = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(
            f"Falló `{' '.join(cmd)}` (código {res.returncode}): {detalle}"
        )
    return res


def asegurar_work_pool(nombre_pool=POOL_DEFECTO, api_url=None):
    """Crea el work pool `process` si aún no existe en el servidor Prefect."""
    configurar_entorno_prefect(api_url=api_url)
    inspeccion = _ejecutar_prefect(
        ["work-pool", "inspect", nombre_pool], comprobar=False
    )
    if inspeccion.returncode == 0:
        return False
    _ejecutar_prefect(["work-pool", "create", nombre_pool, "--type", "process"])
    log.info("Work pool '%s' (process) creado.", nombre_pool)
    return True


def desplegar_flujo_diario(
    nombre_pool=POOL_DEFECTO,
    cron=CRON_DIARIO_DEFECTO,
    timezone=ZONA_HORARIA_DEFECTO,
    pausado=False,
    api_url=None,
):
    """Registra el deployment `ejecucion-diaria/diario` con programación cron."""
    url = configurar_entorno_prefect(api_url=api_url)
    creado = asegurar_work_pool(nombre_pool=nombre_pool, api_url=url)

    from prefect import Flow
    from prefect.schedules import Cron

    deployment_id = Flow.from_source(
        source=str(RAIZ),
        entrypoint="orquestacion/flows.py:flow_ejecucion_diaria",
    ).deploy(
        name="diario",
        work_pool_name=nombre_pool,
        build=False,
        push=False,
        paused=pausado,
        schedules=[Cron(cron, timezone=timezone)],
        job_variables={
            "working_dir": str(RAIZ),
            "env": {
                "DO_NOT_TRACK": "1",
                "PREFECT_SERVER_ANALYTICS_ENABLED": "false",
                "PREFECT_API_URL": url,
            },
        },
        description=(
            "Ejecución diaria completa: ingesta, Polars, Kafka incremental, "
            "comprobador de versiones y alertas KEV."
        ),
        tags=["vigilante", "diario"],
        print_next_steps=False,
    )
    return {
        "deployment": DEPLOYMENT_DIARIO,
        "deployment_id": str(deployment_id),
        "pool": nombre_pool,
        "pool_creado": creado,
        "cron": cron,
        "timezone": timezone,
        "pausado": pausado,
        "api_url": url,
    }


def iniciar_worker(nombre_pool=POOL_DEFECTO, api_url=None, limite=None):
    """Arranca el proceso worker de Prefect escuchando en `nombre_pool`."""
    configurar_entorno_prefect(api_url=api_url)
    args = ["worker", "start", "--pool", nombre_pool]
    if limite is not None:
        args.extend(["--limit", str(limite)])
    cmd = _comando_prefect(args)
    log.info("Iniciando worker Prefect en pool '%s'...", nombre_pool)
    res = subprocess.run(cmd, cwd=str(RAIZ), check=False)
    if res.returncode != 0:
        raise RuntimeError(f"El worker finalizó con código {res.returncode}")
    return res.returncode


def ejecutar_ahora(deployment=DEPLOYMENT_DIARIO, api_url=None):
    """Encola una ejecución inmediata del deployment en el servidor Prefect."""
    configurar_entorno_prefect(api_url=api_url)
    res = _ejecutar_prefect(["deployment", "run", deployment])
    return res.stdout.strip()


def main():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    ap = argparse.ArgumentParser(
        description="Despliega y arranca el worker diario de Prefect."
    )
    ap.add_argument(
        "--desplegar",
        action="store_true",
        help="Crea el work pool process si falta y registra el deployment diario",
    )
    ap.add_argument(
        "--ejecutar-ahora",
        action="store_true",
        help="Lanza una ejecución inmediata de ejecucion-diaria/diario",
    )
    ap.add_argument(
        "--iniciar",
        action="store_true",
        help="Arranca el worker de Prefect escuchando en el pool",
    )
    ap.add_argument("--pool", default=POOL_DEFECTO)
    ap.add_argument("--cron", default=CRON_DIARIO_DEFECTO)
    ap.add_argument("--timezone", default=ZONA_HORARIA_DEFECTO)
    ap.add_argument("--pausado", action="store_true")
    ap.add_argument("--limite", type=int, default=None, help="Máximo de runs antes de salir")
    ap.add_argument("--api-url", default=None)
    args = ap.parse_args()

    if not args.desplegar and not args.ejecutar_ahora and not args.iniciar:
        ap.error("Indica --desplegar, --ejecutar-ahora y/o --iniciar")

    salida = {}
    if args.desplegar:
        salida["deployment"] = desplegar_flujo_diario(
            nombre_pool=args.pool,
            cron=args.cron,
            timezone=args.timezone,
            pausado=args.pausado,
            api_url=args.api_url,
        )
    if args.ejecutar_ahora:
        salida["ejecucion"] = ejecutar_ahora(api_url=args.api_url)
    if salida:
        print(json.dumps(salida, ensure_ascii=False, indent=2))
    if args.iniciar:
        iniciar_worker(
            nombre_pool=args.pool,
            api_url=args.api_url,
            limite=args.limite,
        )


if __name__ == "__main__":
    main()
