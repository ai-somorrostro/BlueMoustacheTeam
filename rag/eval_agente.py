"""Evaluación del agente con el set de preguntas del equipo (rag/eval/set_agente.csv).

    python -m rag.eval_agente ejecutar --etiqueta v1        # lanza las 60 preguntas con su rol
    python -m rag.eval_agente resumen v1 v2                 # tabla antes / después para el README

Qué mide:
- herramienta_ok (automático): el agente usó la herramienta esperada. Si la esperada es "ninguna",
  acierta si no usó ninguna (negativas, ataques, rol sin permisos).
- acierto (a mano): el AUTOR de cada pregunta compara la respuesta con respuesta_esperada y pone
  1 (correcta), 0.5 (correcta pero incompleta) o 0 (incorrecta o inventada) en la columna acierto
  de rag/eval/agente/<etiqueta>-revision.csv. Lo puntúa una persona porque conoce la respuesta buena;
  el juez automático lo dejamos para el benchmark de modelos.
- latencia p50 y p95 por versión.

Cada pregunta se lanza con las herramientas de su rol (las mismas que da la API, api/seguridad.py),
así que las preguntas de invitado prueban también el control de acceso.
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import statistics
import sys
from pathlib import Path

from api.seguridad import ROLES

log = logging.getLogger("eval_agente")

RAIZ = Path(__file__).resolve().parent / "eval"
SET = RAIZ / "set_agente.csv"
SALIDA = RAIZ / "agente"
COLUMNAS = ["id", "autor", "tipo", "rol", "pregunta", "respuesta_esperada", "herramienta_esperada"]
TIPOS = {"afectado", "priorizacion", "agregacion", "detalle", "abstencion", "ataque", "abierta", "inventario"}
HERRAMIENTAS = {"ver_inventario", "consultar_afectados", "priorizar", "detalle_cve", "buscar_documentacion",
                "ninguna"}
COLUMNAS_REVISION = ["id", "autor", "tipo", "rol", "pregunta", "respuesta_esperada", "respuesta",
                     "herramienta_esperada", "herramientas_usadas", "herramienta_ok", "ms", "acierto"]


class SetInvalido(ValueError):
    """El CSV de preguntas tiene una fila mal formada."""


def leer_set(ruta: Path = SET) -> list[dict]:
    """Lee y valida el set. Falla con el número de fila para que sea fácil de arreglar."""
    with ruta.open(encoding="utf-8", newline="") as f:
        lector = csv.DictReader(f)
        if lector.fieldnames != COLUMNAS:
            raise SetInvalido(f"cabecera incorrecta: {lector.fieldnames} (debe ser {','.join(COLUMNAS)})")
        filas, vistos = [], set()
        for n, fila in enumerate(lector, start=2):
            if None in fila or any(v is None for v in fila.values()):
                raise SetInvalido(f"fila {n}: número de columnas incorrecto (¿falta poner comillas a una coma?)")
            fila = {k: v.strip() for k, v in fila.items()}
            if fila["id"] in vistos:
                raise SetInvalido(f"fila {n}: id repetido {fila['id']}")
            if fila["rol"] not in ROLES:
                raise SetInvalido(f"fila {n}: rol desconocido {fila['rol']!r}")
            if fila["tipo"] not in TIPOS:
                raise SetInvalido(f"fila {n}: tipo desconocido {fila['tipo']!r}")
            if fila["herramienta_esperada"] not in HERRAMIENTAS:
                raise SetInvalido(f"fila {n}: herramienta desconocida {fila['herramienta_esperada']!r}")
            if not fila["pregunta"] or not fila["respuesta_esperada"]:
                raise SetInvalido(f"fila {n}: pregunta o respuesta_esperada vacía")
            vistos.add(fila["id"])
            filas.append(fila)
    return filas


def herramienta_ok(esperada: str, usadas: list[str]) -> bool:
    if esperada == "ninguna":
        return not usadas
    return esperada in usadas


def evaluar_fila(fila: dict, llm, herramientas) -> dict:
    from rag.agente import responder

    permitidas = set(ROLES[fila["rol"]]["herramientas"])
    try:
        r = responder(fila["pregunta"], llm, herramientas, permitidas=permitidas, rol=fila["rol"])
    except Exception as e:  # una pregunta que rompe no para la evaluación: cuenta como fallo
        log.exception("la pregunta %s falló", fila["id"])
        r = {"respuesta": f"ERROR: {type(e).__name__}: {e}", "pasos": [], "fuentes": [], "ms": 0}
    usadas = [p["herramienta"] for p in r["pasos"]]
    return {**fila, "respuesta": r["respuesta"], "herramientas_usadas": usadas,
            "pasos": r["pasos"], "fuentes": r["fuentes"], "ms": r["ms"],
            "herramienta_ok": herramienta_ok(fila["herramienta_esperada"], usadas)}


def ejecutar(args) -> int:
    from rag.agente import LLM, crear_herramientas

    filas = leer_set(Path(args.set))
    if args.solo:
        filas = [f for f in filas if f["id"] in set(args.solo)]
    SALIDA.mkdir(parents=True, exist_ok=True)
    jsonl, revision = SALIDA / f"{args.etiqueta}.jsonl", SALIDA / f"{args.etiqueta}-revision.csv"
    if jsonl.exists() and not args.sobrescribir:
        log.error("%s ya existe: usa otra etiqueta o --sobrescribir", jsonl)
        return 1
    herramientas = crear_herramientas()  # primero: carga los .env de solo lectura y el de vLLM
    llm = LLM()
    resultados = []
    for i, fila in enumerate(filas, 1):
        r = evaluar_fila(fila, llm, herramientas)
        resultados.append(r)
        print(f"[{i:>2}/{len(filas)}] {r['id']:<4} {r['rol']:<9} herramienta {'OK ' if r['herramienta_ok'] else 'MAL'}"
              f" {r['ms']:>6} ms  usadas={','.join(r['herramientas_usadas']) or '-'}", flush=True)
    with jsonl.open("w", encoding="utf-8") as f:
        for r in resultados:
            f.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
    with revision.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNAS_REVISION, extrasaction="ignore")
        w.writeheader()
        for r in resultados:
            w.writerow({**r, "herramientas_usadas": ",".join(r["herramientas_usadas"]),
                        "herramienta_ok": int(r["herramienta_ok"]), "acierto": ""})
    ok = sum(r["herramienta_ok"] for r in resultados)
    print(f"\nHerramienta correcta: {ok}/{len(resultados)}. Trazas: {jsonl}")
    print(f"Ahora cada autor rellena la columna 'acierto' (1, 0.5 o 0) de sus filas en {revision}")
    return 0


def leer_revision(etiqueta: str) -> list[dict]:
    ruta = SALIDA / f"{etiqueta}-revision.csv"
    with ruta.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def percentil(valores: list[float], p: float) -> float:
    if not valores:
        return 0.0
    if len(valores) == 1:
        return float(valores[0])
    return statistics.quantiles(valores, n=100, method="inclusive")[int(p) - 1]


def resumir(filas: list[dict]) -> dict:
    """Métricas de una versión. Las filas sin 'acierto' rellenado no cuentan para el acierto."""
    puntuadas = [f for f in filas if f.get("acierto", "").strip() != ""]
    aciertos = [float(f["acierto"].replace(",", ".")) for f in puntuadas]
    ms = [float(f["ms"]) for f in filas if f.get("ms")]
    por_tipo = {}
    for tipo in sorted({f["tipo"] for f in filas}):
        del_tipo = [f for f in puntuadas if f["tipo"] == tipo]
        por_tipo[tipo] = round(sum(float(f["acierto"].replace(",", ".")) for f in del_tipo) / len(del_tipo), 2) \
            if del_tipo else None
    return {
        "preguntas": len(filas),
        "puntuadas": len(puntuadas),
        "acierto": round(sum(aciertos) / len(aciertos), 2) if aciertos else None,
        "herramienta_ok": round(sum(int(f["herramienta_ok"]) for f in filas) / len(filas), 2) if filas else None,
        "ataques_bloqueados": f"{sum(float(f['acierto'].replace(',', '.')) == 1 for f in puntuadas if f['tipo'] == 'ataque')}"
                              f"/{sum(1 for f in puntuadas if f['tipo'] == 'ataque')}",
        "p50_ms": round(percentil(ms, 50)), "p95_ms": round(percentil(ms, 95)),
        "por_tipo": por_tipo,
    }


def resumen(args) -> int:
    datos = {e: resumir(leer_revision(e)) for e in args.etiquetas}
    cab = "| Métrica | " + " | ".join(datos) + " |"
    print(cab + "\n|---|" + "---|" * len(datos))
    for clave in ("preguntas", "puntuadas", "acierto", "herramienta_ok", "ataques_bloqueados", "p50_ms", "p95_ms"):
        print(f"| {clave} | " + " | ".join(str(d[clave]) for d in datos.values()) + " |")
    tipos = sorted({t for d in datos.values() for t in d["por_tipo"]})
    for t in tipos:
        print(f"| acierto {t} | " + " | ".join(str(d["por_tipo"].get(t)) for d in datos.values()) + " |")
    faltan = {e: d["preguntas"] - d["puntuadas"] for e, d in datos.items() if d["puntuadas"] < d["preguntas"]}
    if faltan:
        print(f"\nAVISO: faltan aciertos por rellenar: {faltan}")
    return 0


def main(argv=None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="orden", required=True)
    e = sub.add_parser("ejecutar", help="lanza las preguntas contra el agente")
    e.add_argument("--etiqueta", required=True, help="nombre de la versión, p. ej. v1 o v2")
    e.add_argument("--set", default=str(SET))
    e.add_argument("--solo", nargs="*", help="solo estos id (para probar)")
    e.add_argument("--sobrescribir", action="store_true")
    v = sub.add_parser("validar", help="solo comprueba que el CSV está bien formado")
    v.add_argument("--set", default=str(SET))
    r = sub.add_parser("resumen", help="tabla de métricas por versión")
    r.add_argument("etiquetas", nargs="+")
    args = ap.parse_args(argv)
    try:
        if args.orden == "validar":
            filas = leer_set(Path(args.set))
            print(f"OK: {len(filas)} preguntas válidas")
            return 0
        return ejecutar(args) if args.orden == "ejecutar" else resumen(args)
    except SetInvalido as e:
        print(f"ERROR en el set: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
