"""Benchmark de LLM generadores con LLM juez, con el método del profesor (rag_lab/judge.py).

Mismas 24 preguntas revisadas y MISMO contexto para todos (top-5 de bge-m3): solo cambia el LLM que redacta.
Todo en memoria en g4-gpu: no escribe en Elasticsearch.

  1. python -m rag.benchmark_llm generar --version L1 --etiqueta "Qwen3-8B bf16" --modelo bmt-llm --url http://127.0.0.1:8000/v1 --vram-gb 15.3
  2. python -m rag.benchmark_llm juzgar --version L1        # juez servido en 127.0.0.1:8004 como "juez"
  3. python -m rag.benchmark_llm resumen                    # rag/eval/results_llm.csv
  4. python -m rag.benchmark_llm calibracion                # 1ª vez: plantilla para etiquetar a mano; 2ª: kappa juez/humanos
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

from rag.benchmark import CORPUS, DIR_DATOS, DIR_EVAL, MODELOS, PREGUNTAS, embeddings, leer_jsonl
from rag.evaluacion import percentiles_latencia
from rag.fragmentos import ENV_VLLM, cargar_env

DIR_LLM = DIR_EVAL / "llm"                   # respuestas y veredictos: van a Git como evidencia
RESULTADOS = DIR_EVAL / "results_llm.csv"
ETIQUETAS = DIR_EVAL / "etiquetas_humanas.csv"
N_FRAGMENTOS = 5
SEMILLA = 42
ABSTENCION = "No aparece en las fuentes consultadas."

# Generador: mismo esquema que GENERATOR_SYSTEM del profe, adaptado a avisos y CVE
SISTEMA_GENERADOR = (
    "Eres un asistente de ciberseguridad que responde a administradores de sistemas. Responde en español, de forma "
    "breve y precisa, usando solo la información del contexto. Cita los fragmentos que uses entre corchetes, por "
    f"ejemplo [2]. Si el contexto no contiene la respuesta, responde exactamente: '{ABSTENCION}'"
)

# Juez: prompts y esquema IGUALES que rag_lab/judge.py del profe (veredicto binario con razonamiento previo)
CRITERIOS = ["fidelidad", "relevancia_respuesta", "relevancia_contexto"]
SISTEMA_JUEZ = "Eres un evaluador estricto de sistemas RAG. Respondes solo con el JSON pedido, en español."
PROMPTS_JUEZ = {
    "fidelidad": (
        "Evalúa la FIDELIDAD de la respuesta al contexto.\n"
        "Veredicto 'si' cuando todas las afirmaciones de la respuesta (cifras, fechas, nombres) aparecen en el contexto "
        "o se deducen de él directamente. También 'si' cuando la respuesta dice que el contexto no contiene la información. "
        "Veredicto 'no' si alguna afirmación no está respaldada por el contexto o lo contradice.\n\n"
        "CONTEXTO:\n{contexto}\n\nRESPUESTA:\n{respuesta}"
    ),
    "relevancia_respuesta": (
        "Evalúa la RELEVANCIA DE LA RESPUESTA respecto a la pregunta.\n"
        "Veredicto 'si' cuando la respuesta contesta directamente a lo que se pregunta. "
        "Veredicto 'no' si es evasiva, responde a otra cosa o dice que no puede responder.\n"
        "No juzgues si es correcta, solo si responde a la pregunta.\n\n"
        "PREGUNTA:\n{pregunta}\n\nRESPUESTA:\n{respuesta}"
    ),
    "relevancia_contexto": (
        "Evalúa la RELEVANCIA DEL CONTEXTO recuperado respecto a la pregunta.\n"
        "Veredicto 'si' cuando el contexto contiene la información necesaria para responder a la pregunta. "
        "Veredicto 'no' si falta esa información, aunque el contexto trate un tema parecido.\n\n"
        "PREGUNTA:\n{pregunta}\n\nCONTEXTO:\n{contexto}"
    ),
}
ESQUEMA_JUEZ = {
    "type": "object",
    "properties": {"razonamiento": {"type": "string"}, "veredicto": {"type": "string", "enum": ["si", "no"]}},
    "required": ["razonamiento", "veredicto"],
    "additionalProperties": False,
}
COLUMNAS = ["version", "modelo", "n_preguntas", "fidelidad", "relevancia_respuesta", "relevancia_contexto",
            "abstenciones", "latencia_p50_ms", "latencia_p95_ms", "tokens_s", "tokens_salida_media", "vram_pesos_gb",
            "fecha"]

log = logging.getLogger("benchmark_llm")


# ----------------------------------------------------------------- utilidades ---
def chat(url: str, modelo: str, mensajes: list[dict], max_tokens: int, formato: dict | None = None,
         sin_thinking: bool = True) -> dict:
    cuerpo = {"model": modelo, "messages": mensajes, "temperature": 0.0, "max_tokens": max_tokens}
    if sin_thinking:
        # Qwen3: sin modo "thinking" (en producción tampoco). Las plantillas Jinja que no lo usan lo ignoran,
        # pero el tokenizer de Mistral (el juez) rechaza cualquier chat_template_kwargs con un 400.
        cuerpo["chat_template_kwargs"] = {"enable_thinking": False}
    if formato:
        cuerpo["response_format"] = formato
    r = requests.post(url.rstrip("/") + "/chat/completions", timeout=600, json=cuerpo,
                      headers={"Authorization": f"Bearer {os.environ['VLLM_API_KEY']}"})
    if not r.ok:
        raise RuntimeError(f"vLLM respondió {r.status_code}: {r.text[:300]}")
    return r.json()


def limpiar_respuesta(texto: str) -> str:
    """Quita el razonamiento de los modelos 'reasoning' (<think>...</think>): el juez solo ve la respuesta final."""
    if "</think>" in texto:
        texto = texto.rsplit("</think>", 1)[1]
    return texto.strip()


def formatear_contexto(fragmentos: list[dict]) -> str:
    return "\n\n".join(f"[Fragmento {i} | {f['fragmento_id']}]\n{f['texto']}" for i, f in enumerate(fragmentos, start=1))


def recuperar(preguntas: list[dict], corpus: list[dict], k: int) -> dict[str, list[int]]:
    """Top-k de bge-m3 para cada pregunta (V0, la decisión del 4/12), con la caché de vectores del corpus."""
    textos = [fr["texto"] for fr in corpus]
    huella = hashlib.sha256("\n".join(textos).encode("utf-8")).hexdigest()[:12]
    cache = DIR_DATOS / f"emb-bge-m3-{huella}.npy"
    if not cache.exists():
        sys.exit(f"Falta {cache}: lanza antes 'python -m rag.benchmark evaluar --version V0 --tecnica denso'")
    matriz = np.load(cache)
    url, cfg = os.environ["VLLM_EMBED_URL"], MODELOS["bge-m3"]
    q = embeddings([cfg["plantilla"].format(q=p["pregunta"]) for p in preguntas], url, cfg["nombre_servido"])
    return {p["id"]: [int(i) for i in np.argsort(-(matriz @ q[n]))[:k]] for n, p in enumerate(preguntas)}


def preguntas_revisadas() -> list[dict]:
    return [p for p in leer_jsonl(PREGUNTAS) if not p.get("revisar_manual")]


def escribir_jsonl(ruta: Path, filas: list[dict]) -> None:
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with ruta.open("w", encoding="utf-8") as f:
        for fila in filas:
            f.write(json.dumps(fila, ensure_ascii=False) + "\n")


# ------------------------------------------------------------------ 1. generar ---
def generar(args) -> None:
    corpus, preguntas = leer_jsonl(CORPUS), preguntas_revisadas()
    contextos = recuperar(preguntas, corpus, args.fragmentos)
    # Calentamiento: la primera petición compila/carga cosas y falsearía la latencia
    chat(args.url, args.modelo, [{"role": "user", "content": "Hola"}], 8)
    filas = []
    for p in preguntas:
        frags = [corpus[i] for i in contextos[p["id"]]]
        mensajes = [{"role": "system", "content": SISTEMA_GENERADOR},
                    {"role": "user", "content": f"CONTEXTO:\n{formatear_contexto(frags)}\n\nPREGUNTA: {p['pregunta']}"}]
        t0 = time.perf_counter()
        r = chat(args.url, args.modelo, mensajes, args.max_tokens)
        ms = (time.perf_counter() - t0) * 1000
        uso = r.get("usage", {})
        bruto = r["choices"][0]["message"].get("content") or ""
        filas.append({"id": p["id"], "version": args.version, "modelo": args.etiqueta, "pregunta": p["pregunta"],
                      "fragmentos": [f["fragmento_id"] for f in frags], "respuesta": limpiar_respuesta(bruto),
                      "razonamiento_modelo": len(bruto) != len(limpiar_respuesta(bruto)),
                      "fin": r["choices"][0].get("finish_reason"), "latencia_ms": round(ms, 1),
                      "tokens_entrada": uso.get("prompt_tokens", 0), "tokens_salida": uso.get("completion_tokens", 0),
                      "vram_pesos_gb": args.vram_gb})
        log.info("%s %5.0f ms %4d tok  %s", p["id"], ms, filas[-1]["tokens_salida"], filas[-1]["respuesta"][:90])
    escribir_jsonl(DIR_LLM / f"{args.version}.jsonl", filas)
    cortadas = [f["id"] for f in filas if f["fin"] == "length"]
    log.info("%d respuestas -> %s%s", len(filas), DIR_LLM / f"{args.version}.jsonl",
             f" | OJO cortadas por max_tokens: {cortadas}" if cortadas else "")


# ------------------------------------------------------------------- 2. juzgar ---
def veredicto(url: str, modelo: str, prompt: str) -> tuple[int, str]:
    formato = {"type": "json_schema", "json_schema": {"name": "veredicto", "strict": True, "schema": ESQUEMA_JUEZ}}
    mensajes = [{"role": "system", "content": SISTEMA_JUEZ}, {"role": "user", "content": prompt}]
    # 800 tokens: el razonamiento puede ser largo y un JSON cortado no se puede leer
    texto = chat(url, modelo, mensajes, 800, formato, sin_thinking=False)["choices"][0]["message"]["content"]
    datos = json.loads(re.search(r"\{.*\}", texto, re.S).group(0))   # por si añade ``` alrededor
    return int(datos["veredicto"] == "si"), datos["razonamiento"]


def juzgar(args) -> None:
    corpus = {fr["fragmento_id"]: fr for fr in leer_jsonl(CORPUS)}
    respuestas = leer_jsonl(DIR_LLM / f"{args.version}.jsonl")
    filas = []
    for r in respuestas:
        contexto = formatear_contexto([corpus[f] for f in r["fragmentos"]])
        fila = {"id": r["id"], "version": r["version"], "juez": args.modelo}
        for c in CRITERIOS:
            prompt = PROMPTS_JUEZ[c].format(pregunta=r["pregunta"], respuesta=r["respuesta"], contexto=contexto)
            fila[c], fila[f"razon_{c}"] = veredicto(args.url, args.modelo, prompt)
        filas.append(fila)
        log.info("%s fidelidad=%d relevancia_respuesta=%d relevancia_contexto=%d", r["id"],
                 fila["fidelidad"], fila["relevancia_respuesta"], fila["relevancia_contexto"])
    escribir_jsonl(DIR_LLM / f"{args.version}-juez.jsonl", filas)
    medias = {c: np.mean([f[c] for f in filas]) for c in CRITERIOS}
    log.info("%s: %s -> %s", args.version, {k: round(v, 2) for k, v in medias.items()}, DIR_LLM / f"{args.version}-juez.jsonl")


# ------------------------------------------------------------------ 3. resumen ---
def resumen(args) -> None:
    filas = []
    for ruta in sorted(DIR_LLM.glob("*-juez.jsonl")):
        version = ruta.name.removesuffix("-juez.jsonl")
        respuestas = DIR_LLM / f"{version}.jsonl"
        resp = leer_jsonl(respuestas) if respuestas.exists() else []
        juicios = leer_jsonl(ruta)
        if not resp or not juicios:
            # Revisión de Sendoa: una versión a medias (sin respuestas o sin juicios) no rompe el resumen
            log.warning("%s: sin respuestas o sin juicios, se salta (relanza generar/juzgar)", version)
            continue
        lat = [r["latencia_ms"] for r in resp]
        fila = {"version": version, "modelo": resp[0]["modelo"], "n_preguntas": len(resp),
                "abstenciones": sum(ABSTENCION.rstrip(".") in r["respuesta"] for r in resp),
                "tokens_s": round(sum(r["tokens_salida"] for r in resp) / max(sum(lat) / 1000, 1e-6), 1),
                "tokens_salida_media": round(np.mean([r["tokens_salida"] for r in resp]), 1),
                "vram_pesos_gb": resp[0].get("vram_pesos_gb"),
                "fecha": time.strftime("%Y-%m-%d %H:%M", time.localtime(ruta.stat().st_mtime))}
        fila.update({c: round(float(np.mean([j[c] for j in juicios])), 3) for c in CRITERIOS})
        fila.update({k: round(v) for k, v in percentiles_latencia(lat).items()})
        filas.append(fila)
    with RESULTADOS.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNAS)
        w.writeheader()
        w.writerows(filas)
    for fila in filas:
        log.info("%-4s %-28s fid=%.2f resp=%.2f ctx=%.2f p50=%5d ms %6.1f tok/s VRAM=%s GB", fila["version"],
                 fila["modelo"], fila["fidelidad"], fila["relevancia_respuesta"], fila["relevancia_contexto"],
                 fila["latencia_p50_ms"], fila["tokens_s"], fila["vram_pesos_gb"])
    log.info("-> %s", RESULTADOS)


# -------------------------------------------------------------- 4. calibración ---
def kappa_cohen(a: list[int], b: list[int]) -> float:
    """Acuerdo corregido por azar entre dos evaluadores binarios (1 = acuerdo perfecto, 0 = como tirar una moneda)."""
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return float("nan") if pe == 1 else (po - pe) / (1 - pe)


def calibracion(args) -> None:
    corpus = {fr["fragmento_id"]: fr for fr in leer_jsonl(CORPUS)}
    juicios = {(j["version"], j["id"]): j for ruta in DIR_LLM.glob("*-juez.jsonl") for j in leer_jsonl(ruta)}
    if not ETIQUETAS.exists():
        # Muestra al azar (semilla fija) de respuestas ya juzgadas; el equipo NO ve el veredicto del juez
        claves = sorted(juicios)
        muestra = random.Random(SEMILLA).sample(claves, min(args.n, len(claves)))
        with ETIQUETAS.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["version", "id", "pregunta", "respuesta", "contexto"] + [f"{c}_humano" for c in CRITERIOS])
            for version, qid in muestra:
                r = next(x for x in leer_jsonl(DIR_LLM / f"{version}.jsonl") if x["id"] == qid)
                w.writerow([version, qid, r["pregunta"], r["respuesta"],
                            formatear_contexto([corpus[i] for i in r["fragmentos"]]), "", "", ""])
        log.info("Plantilla con %d respuestas -> %s. Rellenad las columnas *_humano con 1 (sí) o 0 (no) y relanzad.",
                 len(muestra), ETIQUETAS)
        return
    with ETIQUETAS.open(encoding="utf-8") as f:
        filas = [r for r in csv.DictReader(f) if all(r[f"{c}_humano"].strip() in ("0", "1") for c in CRITERIOS)]
    if not filas:
        sys.exit(f"{ETIQUETAS} aún no tiene etiquetas: rellena las columnas *_humano con 1 o 0")
    for c in CRITERIOS:
        humano = [int(r[f"{c}_humano"]) for r in filas]
        juez = [juicios[(r["version"], r["id"])][c] for r in filas]
        acuerdo = 100 * sum(h == j for h, j in zip(humano, juez)) / len(filas)
        log.info("%-22s n=%d acuerdo=%.0f%% kappa=%.2f", c, len(filas), acuerdo, kappa_cohen(humano, juez))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="paso", required=True)
    pg = sub.add_parser("generar")
    pg.add_argument("--version", required=True)
    pg.add_argument("--etiqueta", required=True, help='nombre legible, p. ej. "Foundation-Sec-8B-Instruct fp8"')
    pg.add_argument("--modelo", required=True, help="nombre servido en vLLM (--served-model-name)")
    pg.add_argument("--url", required=True)
    pg.add_argument("--vram-gb", type=float, help="'Model loading took X GiB' del log de vLLM")
    pg.add_argument("--fragmentos", type=int, default=N_FRAGMENTOS)
    pg.add_argument("--max-tokens", type=int, default=600, help="súbelo (p. ej. 2048) en modelos 'reasoning'")
    pj = sub.add_parser("juzgar")
    pj.add_argument("--version", required=True)
    pj.add_argument("--modelo", default="juez")
    pj.add_argument("--url", default="http://127.0.0.1:8004/v1")
    sub.add_parser("resumen")
    pc = sub.add_parser("calibracion")
    pc.add_argument("-n", type=int, default=20)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    if args.paso in ("generar", "juzgar"):
        cargar_env(ENV_VLLM)
    {"generar": generar, "juzgar": juzgar, "resumen": resumen, "calibracion": calibracion}[args.paso](args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
