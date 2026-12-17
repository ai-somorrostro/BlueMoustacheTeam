"""Prueba de un fallo REAL de un servicio externo: Kafka parado durante un flow.

La demo `demo-fallo-recuperacion` provoca el fallo desde el propio código. Esta
prueba no simula nada: usa la task real `publicar-kafka` (la misma del flow
diario, con `retries=3` y espera exponencial de 5, 10 y 20 s) mientras el
broker de Kafka está parado de verdad en g4-lk.

Qué se ve:
  1. Con Kafka parado, el productor no consigue confirmar las entregas en 30 s
     (`flush(30)`), la task lanza el error y Prefect la deja en AwaitingRetry.
  2. Se vuelve a arrancar Kafka a mano mientras Prefect espera.
  3. En el siguiente reintento las entregas se confirman y el flow acaba en
     Completed. Si Kafka no vuelve a tiempo, el flow acaba en Failed con el
     motivo registrado: tampoco se queda colgado ni pierde la traza.

Todo queda en la interfaz de Prefect (flow `prueba-fallo-real-kafka`) y en el log.

Uso (en g4-gpu, como bmt-worker, desde /srv/bmt-worker/app):
    python -m orquestacion.prueba_fallo_real
    python -m orquestacion.prueba_fallo_real --limite 5
"""
import argparse

from prefect import flow, get_run_logger

from orquestacion.flows import tarea_publicar_kafka


@flow(name="prueba-fallo-real-kafka")
def flow_prueba_fallo_real_kafka(limite=5):
    """Publica unos pocos avisos de INCIBE ya existentes con la task real."""
    log = get_run_logger()
    log.info(
        "Publicando %d avisos con la task real publicar-kafka "
        "(retries=3, esperas de 5, 10 y 20 s).",
        limite,
    )
    return tarea_publicar_kafka(["avisos"], limite=limite)


def main():
    ap = argparse.ArgumentParser(description="Prueba de fallo real de Kafka en un flow de Prefect")
    ap.add_argument("--limite", type=int, default=5, help="Avisos a publicar (por defecto 5)")
    args = ap.parse_args()
    flow_prueba_fallo_real_kafka(limite=args.limite)


if __name__ == "__main__":
    main()
