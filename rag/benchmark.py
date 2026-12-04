"""Benchmark del RAG con el método del profesor: un set de preguntas fijo y una fila por versión en results.csv.

Todo en memoria en g4-gpu: NO escribe en Elasticsearch (solo lee los documentos para el corpus).

  1. python -m rag.benchmark corpus      # ~/bmt-data/eval/corpus.jsonl (INCIBE + CVE de KEV + CVE recientes)
  2. python -m rag.benchmark preguntas   # rag/eval/preguntas.jsonl generadas por el LLM local (revisar a mano)
  3. python -m rag.benchmark evaluar --version V0 --tecnica denso --solo-revisadas   # bge-m3 (bmt-embed)
     python -m rag.benchmark evaluar --version V2 --tecnica bm25 --solo-revisadas
     python -m rag.benchmark evaluar --version V3 --tecnica hibrido --solo-revisadas
     python -m rag.benchmark evaluar --version E1 --tecnica denso --modelo qwen3-embedding --url http://127.0.0.1:8002/v1 --solo-revisadas
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import os
import random
import re
import sys
import time
from pathlib import Path

import numpy as np
import requests

from rag.evaluacion import evaluar_recuperacion, percentiles_latencia, rrf
from rag.fragmentos import ENV_ES, ENV_VLLM, ES, FUENTES, cargar_env, fragmentos_de

DIR_DATOS = Path("~/bmt-data/eval").expanduser()          # corpus y vectores: datos, fuera de Git
CORPUS = DIR_DATOS / "corpus.jsonl"
DIR_EVAL = Path(__file__).resolve().parent / "eval"         # preguntas y resultados: sí van a Git
PREGUNTAS = DIR_EVAL / "preguntas.jsonl"
RESULTADOS = DIR_EVAL / "results.csv"
SEMILLA = 42
CVES_RECIENTES = 2000

# Cada modelo de embeddings tiene su forma de escribir la PREGUNTA (los documentos van tal cual)
TAREA = "Given a question about a security vulnerability, retrieve the advisory or CVE description that answers it"
MODELOS = {
    "bge-m3": {"nombre_servido": "bmt-embed", "plantilla": "{q}"},
    "qwen3-embedding": {"nombre_servido": "cand-embed", "plantilla": "Instruct: " + TAREA + "\nQuery:{q}"},
    # e5 (XLM-RoBERTa) solo admite 512 tokens: vLLM recorta los textos más largos
    "e5-large-instruct": {"nombre_servido": "cand-embed", "plantilla": "Instruct: " + TAREA + "\nQuery: {q}", "truncar": 510},
}
COLUMNAS = ["version", "tecnica", "modelo_embeddings", "corpus", "n_preguntas", "recall@5", "recall@10", "MRR@10",
            "latencia_p50_ms", "latencia_p95_ms", "recall@5_cves", "recall@5_avisos", "recall@5_vulnerabilidades", "fecha"]

log = logging.getLogger("benchmark")


def doc_de(fragmento_id: str) -> str:
    """'avisos:abc:3' -> 'avisos:abc' (el documento del que sale el fragmento)."""
    return fragmento_id.rsplit(":", 1)[0]


def leer_jsonl(ruta: Path) -> list[dict]:
    with ruta.open(encoding="utf-8") as f:
        return [json.loads(linea) for linea in f if linea.strip()]


# ------------------------------------------------------------------ 1. corpus ---
def crear_corpus(args) -> None:
    """INCIBE completo + CVE de KEV + los CVE más recientes. Determinista y de tamaño manejable."""
    es = ES()
    consultas = {
        "avisos": [{"match_all": {}}],
        "vulnerabilidades": [{"match_all": {}}],
        "cves": [{"term": {"en_kev": True}}],
    }
    frags, vistos = [], set()
    for fuente, lista in consultas.items():
        for consulta in lista:
            for doc_id, d in es.leer(FUENTES[fuente], consulta, None):
                if (fuente, doc_id) not in vistos:
                    vistos.add((fuente, doc_id))
                    frags.extend(fragmentos_de(fuente, doc_id, d))
    # CVE recientes: los N con fecha de publicación más nueva (una sola búsqueda ordenada)
    resp = es.pedir("POST", f"/{FUENTES['cves']}/_search", json={
        "size": CVES_RECIENTES, "sort": [{"publicado": "desc"}], "query": {"exists": {"field": "descripcion"}}})
    for h in resp["hits"]["hits"]:
        if ("cves", h["_id"]) not in vistos:
            vistos.add(("cves", h["_id"]))
            frags.extend(fragmentos_de("cves", h["_id"], h["_source"]))
    DIR_DATOS.mkdir(parents=True, exist_ok=True)
    with CORPUS.open("w", encoding="utf-8") as f:
        for fr in frags:
            f.write(json.dumps({k: fr[k] for k in ("fragmento_id", "fuente", "texto", "cve_ids")}, ensure_ascii=False) + "\n")
    por_fuente = {f: sum(1 for x in frags if x["fuente"] == f) for f in FUENTES}
    log.info("corpus: %d documentos -> %d fragmentos %s -> %s", len(vistos), len(frags), por_fuente, CORPUS)


# --------------------------------------------------------------- 2. preguntas ---
PROMPT_PREGUNTA = """Eres un administrador de sistemas que usa un asistente de ciberseguridad.
A partir del TEXTO, escribe UNA pregunta en español que se responda con ese texto, como la haría alguien
preocupado por sus sistemas. Reglas:
- No copies el título ni frases literales; no pongas el identificador CVE en la pregunta.
- Menciona el producto o el tipo de fallo para que la pregunta tenga sentido sola.
- La respuesta esperada, corta (una frase), sacada del texto.
Responde SOLO con JSON: {{"pregunta": "...", "respuesta_esperada": "..."}}

TEXTO:
{texto}"""


def llm(prompt: str) -> str:
    r = requests.post(os.environ["VLLM_LLM_URL"].rstrip("/") + "/chat/completions",
                      headers={"Authorization": f"Bearer {os.environ['VLLM_API_KEY']}"}, timeout=180, json={
                          "model": "bmt-llm", "temperature": 0.3, "max_tokens": 300,
                          "messages": [{"role": "user", "content": prompt}],
                          "chat_template_kwargs": {"enable_thinking": False}})
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]


def crear_preguntas(args) -> None:
    """Una pregunta por documento elegido al azar (semilla fija), repartidas por fuente."""
    corpus = leer_jsonl(CORPUS)
    primeros = {}                                   # primer fragmento de cada documento
    for fr in corpus:
        primeros.setdefault(doc_de(fr["fragmento_id"]), fr)
    reparto = {"cves": args.n_cves, "avisos": args.n_avisos, "vulnerabilidades": args.n_vulnerabilidades}
    rnd = random.Random(SEMILLA)
    DIR_EVAL.mkdir(exist_ok=True)
    n, salida = 0, []
    for fuente, cuantos in reparto.items():
        docs = sorted(d for d, fr in primeros.items() if fr["fuente"] == fuente and len(fr["texto"]) > 150)
        for doc in rnd.sample(docs, min(cuantos, len(docs))):
            texto = primeros[doc]["texto"]
            try:
                bruto = llm(PROMPT_PREGUNTA.format(texto=texto[:3000]))
                datos = json.loads(re.search(r"\{.*\}", bruto, re.S).group(0))
            except (requests.RequestException, AttributeError, json.JSONDecodeError) as e:
                log.warning("sin pregunta para %s: %s", doc, e)
                continue
            n += 1
            salida.append({"id": f"q{n:02d}", "pregunta": datos["pregunta"].strip(),
                           "respuesta_esperada": datos.get("respuesta_esperada", "").strip(),
                           "documentos": [doc], "tipo": fuente, "origen": "generada por LLM (Qwen3-8B)",
                           "revisar_manual": True})
            log.info("%s [%s] %s", salida[-1]["id"], fuente, salida[-1]["pregunta"])
    with PREGUNTAS.open("w", encoding="utf-8") as f:
        for p in salida:
            f.write(json.dumps(p, ensure_ascii=False) + "\n")
    log.info("%d preguntas -> %s (REVÍSALAS: pon revisar_manual a false en las buenas)", len(salida), PREGUNTAS)


# ----------------------------------------------------------------- 3. evaluar ---
def embeddings(textos: list[str], url: str, modelo: str, lote: int = 64, truncar: int | None = None) -> np.ndarray:
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {os.environ['VLLM_API_KEY']}"
    vectores = []
    for i in range(0, len(textos), lote):
        cuerpo = {"model": modelo, "input": textos[i:i + lote]}
        if truncar:
            cuerpo["truncate_prompt_tokens"] = truncar
        r = s.post(url.rstrip("/") + "/embeddings", json=cuerpo, timeout=300)
        r.raise_for_status()
        vectores.extend(d["embedding"] for d in sorted(r.json()["data"], key=lambda x: x["index"]))
        if i and i % 2048 == 0:
            log.info("  embeddings %d/%d", i, len(textos))
    m = np.asarray(vectores, dtype=np.float32)
    return m / np.linalg.norm(m, axis=1, keepdims=True)    # normalizados: producto escalar = coseno


def ranking_docs(orden_fragmentos, corpus, n=10) -> list[str]:
    """De fragmentos ordenados a documentos sin repetir (dos trozos del mismo aviso cuentan una vez)."""
    docs = []
    for i in orden_fragmentos:
        d = doc_de(corpus[i]["fragmento_id"])
        if d not in docs:
            docs.append(d)
        if len(docs) == n:
            break
    return docs


def evaluar(args) -> None:
    corpus, preguntas = leer_jsonl(CORPUS), leer_jsonl(PREGUNTAS)
    if args.solo_revisadas:
        preguntas = [p for p in preguntas if not p.get("revisar_manual")]
    cfg = MODELOS[args.modelo]
    url = args.url or os.environ.get("VLLM_EMBED_URL", "")
    textos = [fr["texto"] for fr in corpus]
    candidatos = min(args.candidatos, len(corpus))   # cuántos pide cada técnica antes de fusionar

    matriz = None
    if args.tecnica in ("denso", "hibrido"):
        # La caché lleva la huella del corpus: si se regenera corpus.jsonl, se recalcula sola (revisión de Sendoa)
        huella = hashlib.sha256("\n".join(textos).encode("utf-8")).hexdigest()[:12]
        cache = DIR_DATOS / f"emb-{args.modelo}-{huella}.npy"
        if cache.exists() and not args.recalcular:
            matriz = np.load(cache)
        else:
            t0 = time.time()
            matriz = embeddings(textos, url, cfg["nombre_servido"], truncar=cfg.get("truncar"))
            np.save(cache, matriz)
            log.info("corpus vectorizado con %s en %.0f s (%.0f fragmentos/s)", args.modelo,
                     time.time() - t0, len(textos) / (time.time() - t0))
    bm25 = None
    if args.tecnica in ("bm25", "hibrido"):
        import bm25s
        import Stemmer
        stem = Stemmer.Stemmer("spanish")
        bm25 = (bm25s, stem, bm25s.BM25())
        bm25[2].index(bm25s.tokenize(textos, stopwords="es", stemmer=stem, show_progress=False), show_progress=False)

    resultados, latencias = [], []
    for p in preguntas:
        t0 = time.perf_counter()
        rankings = []
        if matriz is not None:
            q = embeddings([cfg["plantilla"].format(q=p["pregunta"])], url, cfg["nombre_servido"], truncar=cfg.get("truncar"))[0]
            rankings.append(list(np.argsort(-(matriz @ q))[:candidatos]))
        if bm25 is not None:
            mod, stem, ret = bm25
            idx, _ = ret.retrieve(mod.tokenize([p["pregunta"]], stopwords="es", stemmer=stem, show_progress=False),
                                  k=candidatos, show_progress=False)
            rankings.append(list(idx[0]))
        orden = rankings[0] if len(rankings) == 1 else rrf([[int(i) for i in r] for r in rankings])
        latencias.append((time.perf_counter() - t0) * 1000)
        resultados.append({"id": p["id"], "tipo": p["tipo"], "correctos": p["documentos"],
                           "recuperados": ranking_docs([int(i) for i in orden], corpus)})

    m = {**evaluar_recuperacion(resultados), **percentiles_latencia(latencias)}
    fila = {"version": args.version, "tecnica": args.tecnica, "modelo_embeddings": args.modelo if matriz is not None else "-",
            "corpus": f"{len(corpus)} fragmentos", "n_preguntas": len(preguntas), "fecha": time.strftime("%Y-%m-%d %H:%M")}
    fila.update({k: round(v, 4) for k, v in m.items() if k in COLUMNAS})
    nuevo = not RESULTADOS.exists()
    with RESULTADOS.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNAS, extrasaction="ignore")
        if nuevo:
            w.writeheader()
        w.writerow(fila)
    fallos = [r for r in resultados if not set(r["correctos"]) & set(r["recuperados"][:5])]
    log.info("%s %s %s: recall@5=%.2f recall@10=%.2f MRR@10=%.2f p50=%.0f ms -> %s", args.version, args.tecnica,
             fila["modelo_embeddings"], m["recall@5"], m["recall@10"], m["MRR@10"], m["latencia_p50_ms"], RESULTADOS)
    for r in fallos:
        log.info("  fallo %s (%s): esperado %s, top-3 %s", r["id"], r["tipo"], r["correctos"], r["recuperados"][:3])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="paso", required=True)
    sub.add_parser("corpus")
    pp = sub.add_parser("preguntas")
    pp.add_argument("--n-cves", type=int, default=12)
    pp.add_argument("--n-avisos", type=int, default=12)
    pp.add_argument("--n-vulnerabilidades", type=int, default=6)
    pe = sub.add_parser("evaluar")
    pe.add_argument("--version", required=True)
    pe.add_argument("--tecnica", choices=["denso", "bm25", "hibrido"], required=True)
    pe.add_argument("--modelo", choices=list(MODELOS), default="bge-m3")
    pe.add_argument("--url", help="URL /v1 del modelo de embeddings (por defecto bmt-embed)")
    pe.add_argument("--candidatos", type=int, default=50, help="resultados que pide cada técnica antes de fusionar (las métricas son siempre @5 y @10)")
    pe.add_argument("--recalcular", action="store_true", help="ignora la caché de vectores del corpus")
    pe.add_argument("--solo-revisadas", action="store_true", help="solo preguntas con revisar_manual=false")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    # Cada paso carga solo los secretos que usa (revisión de Sendoa): BM25 no necesita ninguno
    if args.paso == "corpus":
        cargar_env(ENV_ES)
    if args.paso == "preguntas" or (args.paso == "evaluar" and args.tecnica != "bm25"):
        cargar_env(ENV_VLLM)
    {"corpus": crear_corpus, "preguntas": crear_preguntas, "evaluar": evaluar}[args.paso](args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
