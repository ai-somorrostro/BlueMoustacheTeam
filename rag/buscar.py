"""Búsqueda por significado (kNN) en vigilante-fragmentos, para probar el RAG a mano.

    python -m rag.buscar "¿hay alguna vulnerabilidad crítica en routers D-Link?"
    python -m rag.buscar -k 10 --fuente avisos "ejecución remota de código en PHP"
"""
from __future__ import annotations

import argparse
import sys

from rag.fragmentos import ENV_ES, ENV_VLLM, ES, INDICE_DESTINO, Embeddings, cargar_env


def buscar(pregunta: str, k: int = 5, fuente: str | None = None) -> list[dict]:
    """Devuelve los k fragmentos más parecidos a la pregunta (similitud coseno)."""
    vector = Embeddings().calcular([pregunta])[0]
    knn = {"field": "embedding", "query_vector": vector, "k": k, "num_candidates": max(50, k * 10)}
    if fuente:
        knn["filter"] = {"term": {"fuente": fuente}}
    resp = ES().pedir("POST", f"/{INDICE_DESTINO}/_search", json={
        "knn": knn, "size": k, "_source": ["fragmento_id", "fuente", "cve_ids", "url", "texto"]})
    return [{"puntuacion": h["_score"], **h["_source"]} for h in resp["hits"]["hits"]]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pregunta")
    ap.add_argument("-k", type=int, default=5)
    ap.add_argument("--fuente", choices=["cves", "avisos", "vulnerabilidades"])
    args = ap.parse_args(argv)
    cargar_env(ENV_ES)
    cargar_env(ENV_VLLM)
    for i, r in enumerate(buscar(args.pregunta, args.k, args.fuente), 1):
        primera = r["texto"].splitlines()[0][:100]
        print(f"{i}. {r['puntuacion']:.3f}  {r['fuente']:<16} {','.join(r['cve_ids'][:3]):<32} {primera}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
