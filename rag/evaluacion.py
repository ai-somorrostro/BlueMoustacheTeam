"""Métricas de recuperación, las mismas que el repo del profesor
(ai-somorrostro/reto_1_1-2627-Rag-Modal-Multimodal-OCR, rag_lab/evaluation.py).

La unidad correcta aquí es el DOCUMENTO (fuente:id): un fragmento acierta si sale del documento
del que se hizo la pregunta. Así sirve para cualquier troceado.
"""
from __future__ import annotations

import numpy as np


def recall_at_k(recuperados: list[str], correctos: set[str], k: int) -> float:
    """1 si alguno de los k primeros documentos es correcto, 0 si no."""
    return float(any(d in correctos for d in recuperados[:k]))


def mrr_at_k(recuperados: list[str], correctos: set[str], k: int) -> float:
    """Inverso de la posición del primer documento correcto entre los k primeros (0 si no hay)."""
    for posicion, d in enumerate(recuperados[:k], start=1):
        if d in correctos:
            return 1.0 / posicion
    return 0.0


def evaluar_recuperacion(resultados: list[dict], ks=(5, 10)) -> dict:
    """`resultados`: [{"recuperados": [doc, ...], "correctos": [doc], "tipo": str}, ...]"""
    salida = {}
    for k in ks:
        salida[f"recall@{k}"] = float(np.mean([recall_at_k(r["recuperados"], set(r["correctos"]), k) for r in resultados]))
    salida["MRR@10"] = float(np.mean([mrr_at_k(r["recuperados"], set(r["correctos"]), 10) for r in resultados]))
    for tipo in sorted({r["tipo"] for r in resultados}):
        de_tipo = [r for r in resultados if r["tipo"] == tipo]
        salida[f"recall@5_{tipo}"] = float(np.mean([recall_at_k(r["recuperados"], set(r["correctos"]), 5) for r in de_tipo]))
    return salida


def percentiles_latencia(latencias_ms: list[float]) -> dict:
    return {"latencia_p50_ms": float(np.percentile(latencias_ms, 50)),
            "latencia_p95_ms": float(np.percentile(latencias_ms, 95))}


def rrf(rankings: list[list[str]], k: int = 60) -> list[str]:
    """Reciprocal Rank Fusion (k=60, como el profesor): suma 1/(k+posición) de cada ranking."""
    puntos: dict[str, float] = {}
    for ranking in rankings:
        for posicion, unidad in enumerate(ranking, start=1):
            puntos[unidad] = puntos.get(unidad, 0.0) + 1.0 / (k + posicion)
    return sorted(puntos, key=puntos.get, reverse=True)
