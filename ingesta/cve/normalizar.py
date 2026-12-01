"""Normaliza los datos crudos de CVE (NVD, KEV y EPSS) a Parquet con Polars.

Entrada (la genera ingesta/cve/descargar.py):

    data/raw/nvd/nvdcve-2.0-<anio>.json.gz
    data/raw/kev/known_exploited_vulnerabilities-<fecha>.json
    data/raw/epss/epss_scores-<fecha>.csv.gz

Salida:

    data/clean/cve/cve-<anio>.parquet       una fila por CVE
    data/clean/cve/cpe-<anio>.parquet       una fila por rango CPE afectado
    data/clean/cve/cve.parquet              todos los años juntos
    data/clean/cve/cve_cpe.parquet          todos los rangos CPE juntos
    data/clean/cve/kev.parquet              catálogo KEV
    data/clean/cve/epss.parquet             puntuaciones EPSS del día
    data/clean/cve/cve_enriquecido.parquet  CVE + KEV + EPSS
    data/clean/cve/_manifest.json           recuento y fuentes usadas

El NVD se procesa año a año y en streaming (ijson + sink_parquet) para no
cargar en memoria los ficheros de 300-600 MB descomprimidos.

Uso (desde la raíz del repo):

    python -m ingesta.cve.normalizar --todo
    python -m ingesta.cve.normalizar --nvd --kev --epss
"""
import argparse
import gzip
import io
import json
import logging
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import polars as pl

from ingesta.scrapers.base import RAIZ

DIR_RAW = RAIZ / "data" / "raw"
DIR_NVD = DIR_RAW / "nvd"
DIR_KEV = DIR_RAW / "kev"
DIR_EPSS = DIR_RAW / "epss"
DIR_OUT = RAIZ / "data" / "clean" / "cve"
DIR_TMP = RAIZ / "data" / "tmp"

SCHEMA_CVE = {
    "cve_id": pl.String,
    "anio": pl.Int64,
    "fuente": pl.String,
    "publicado": pl.String,
    "modificado": pl.String,
    "estado": pl.String,
    "descripcion": pl.String,
    "cvss_v40_puntuacion": pl.Float64,
    "cvss_v40_gravedad": pl.String,
    "cvss_v40_vector": pl.String,
    "cvss_v31_puntuacion": pl.Float64,
    "cvss_v31_gravedad": pl.String,
    "cvss_v31_vector": pl.String,
    "cvss_v2_puntuacion": pl.Float64,
    "cvss_v2_gravedad": pl.String,
    "cvss_v2_vector": pl.String,
    "cwe": pl.List(pl.String),
    "referencias": pl.List(pl.String),
}

SCHEMA_CPE = {
    "cve_id": pl.String,
    "anio": pl.Int64,
    "criteria": pl.String,
    "match_criteria_id": pl.String,
    "vulnerable": pl.Boolean,
    "inicio_incluido": pl.String,
    "inicio_excluido": pl.String,
    "fin_incluido": pl.String,
    "fin_excluido": pl.String,
    "operador": pl.String,
    "negado": pl.Boolean,
}


def configurar_log():
    log = logging.getLogger("cve.normalizar")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    formato = logging.Formatter("%(asctime)s %(levelname)s %(message)s",
                                datefmt="%Y-%m-%dT%H:%M:%S")
    carpeta = RAIZ / "data" / "logs"
    carpeta.mkdir(parents=True, exist_ok=True)
    for h in (logging.FileHandler(carpeta / "cve-normalizar.log", encoding="utf-8"),
              logging.StreamHandler()):
        h.setFormatter(formato)
        log.addHandler(h)
    return log


# --------------------------------------------------------------------- NVD
def _descripcion(cve):
    """Descripción en inglés (o la primera disponible)."""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en" and d.get("value"):
            return d["value"]
    for d in cve.get("descriptions") or []:
        if d.get("value"):
            return d["value"]
    return None


def _metrica(metrics, clave):
    """CVSS preferente: fuente Primary si existe; si no, la primera."""
    lista = (metrics or {}).get(clave) or []
    if not lista:
        return {"puntuacion": None, "gravedad": None, "vector": None}
    elegida = next((m for m in lista if m.get("type") == "Primary"), lista[0])
    datos = elegida.get("cvssData") or {}
    puntuacion = datos.get("baseScore")
    # ijson devuelve Decimal; Parquet/JSON trabajan mejor con float.
    if puntuacion is not None:
        puntuacion = float(puntuacion)
    return {
        "puntuacion": puntuacion,
        "gravedad": datos.get("baseSeverity") or elegida.get("baseSeverity"),
        "vector": datos.get("vectorString"),
    }


def _cwe(cve):
    """Lista de CWE-xxx citados, sin duplicados."""
    vistos = []
    for grupo in cve.get("weaknesses") or []:
        for d in grupo.get("description") or []:
            valor = (d.get("value") or "").strip().upper()
            if re.fullmatch(r"CWE-\d+", valor) and valor not in vistos:
                vistos.append(valor)
    return vistos


def _referencias(cve):
    urls = []
    for r in cve.get("references") or []:
        url = r.get("url")
        if url and url not in urls:
            urls.append(url)
    return urls


def fila_cve(cve, anio):
    """Convierte un objeto CVE del NVD 2.0 en una fila plana."""
    metrics = cve.get("metrics") or {}
    v40 = _metrica(metrics, "cvssMetricV40")
    v31 = _metrica(metrics, "cvssMetricV31")
    v2 = _metrica(metrics, "cvssMetricV2")
    return {
        "cve_id": cve.get("id"),
        "anio": int(anio),
        "fuente": "nvd",
        "publicado": cve.get("published"),
        "modificado": cve.get("lastModified"),
        "estado": cve.get("vulnStatus"),
        "descripcion": _descripcion(cve),
        "cvss_v40_puntuacion": v40["puntuacion"],
        "cvss_v40_gravedad": v40["gravedad"],
        "cvss_v40_vector": v40["vector"],
        "cvss_v31_puntuacion": v31["puntuacion"],
        "cvss_v31_gravedad": v31["gravedad"],
        "cvss_v31_vector": v31["vector"],
        "cvss_v2_puntuacion": v2["puntuacion"],
        "cvss_v2_gravedad": v2["gravedad"],
        "cvss_v2_vector": v2["vector"],
        "cwe": _cwe(cve),
        "referencias": _referencias(cve),
    }


def _iter_matches(nodes):
    """Recorre cpeMatch, incluidos los nodos hijos (AND/OR anidados)."""
    for nodo in nodes or []:
        for m in nodo.get("cpeMatch") or []:
            yield m, nodo.get("operator"), nodo.get("negate")
        yield from _iter_matches(nodo.get("children"))


def filas_cpe(cve, anio):
    """Una fila por rango CPE afectado de un CVE."""
    filas = []
    for config in cve.get("configurations") or []:
        for m, operador, negado in _iter_matches(config.get("nodes")):
            filas.append({
                "cve_id": cve.get("id"),
                "anio": int(anio),
                "criteria": m.get("criteria"),
                "match_criteria_id": m.get("matchCriteriaId"),
                "vulnerable": m.get("vulnerable"),
                "inicio_incluido": m.get("versionStartIncluding"),
                "inicio_excluido": m.get("versionStartExcluding"),
                "fin_incluido": m.get("versionEndIncluding"),
                "fin_excluido": m.get("versionEndExcluding"),
                "operador": operador,
                "negado": negado,
            })
    return filas


def iter_nvd(ruta):
    """Genera los objetos `cve` de un feed NVD 2.0 sin cargar el JSON entero."""
    try:
        import ijson
    except ImportError as exc:  # pragma: no cover - depende del entorno
        raise RuntimeError("falta ijson: pip install -r ingesta/requirements.txt") from exc
    with gzip.open(ruta, "rb") as f:
        yield from ijson.items(f, "vulnerabilities.item.cve")


def _sink_ndjson(ndjson, destino, schema):
    """NDJSON -> Parquet en streaming."""
    pl.scan_ndjson(str(ndjson), schema=schema).sink_parquet(
        str(destino), compression="zstd")


def normalizar_nvd(log):
    ficheros = sorted(DIR_NVD.glob("nvdcve-2.0-[0-9][0-9][0-9][0-9].json.gz"))
    if not ficheros:
        raise FileNotFoundError(
            f"no hay feeds del NVD en {DIR_NVD.relative_to(RAIZ)}; "
            f"ejecuta antes: python -m ingesta.cve.descargar --nvd")
    DIR_OUT.mkdir(parents=True, exist_ok=True)
    DIR_TMP.mkdir(parents=True, exist_ok=True)

    for ruta in ficheros:
        anio = int(re.search(r"2\.0-(\d{4})\.json", ruta.name).group(1))
        tmp_cve = DIR_TMP / f"cve-{anio}.ndjson"
        tmp_cpe = DIR_TMP / f"cpe-{anio}.ndjson"
        n_cve = n_cpe = 0
        inicio = time.monotonic()
        with open(tmp_cve, "w", encoding="utf-8") as fcve, \
                open(tmp_cpe, "w", encoding="utf-8") as fcpe:
            for cve in iter_nvd(ruta):
                if not cve.get("id"):
                    continue
                fcve.write(json.dumps(fila_cve(cve, anio), ensure_ascii=False) + "\n")
                n_cve += 1
                for fila in filas_cpe(cve, anio):
                    fcpe.write(json.dumps(fila, ensure_ascii=False) + "\n")
                    n_cpe += 1
        if n_cve:
            _sink_ndjson(tmp_cve, DIR_OUT / f"cve-{anio}.parquet", SCHEMA_CVE)
        if n_cpe:
            _sink_ndjson(tmp_cpe, DIR_OUT / f"cpe-{anio}.parquet", SCHEMA_CPE)
        tmp_cve.unlink(missing_ok=True)
        tmp_cpe.unlink(missing_ok=True)
        log.info("NVD anio=%d cves=%d rangos_cpe=%d duracion=%.1fs",
                 anio, n_cve, n_cpe, time.monotonic() - inicio)


# --------------------------------------------------------------- KEV / EPSS
def _ultimo(patron):
    ficheros = sorted(patron.parent.glob(patron.name))
    if not ficheros:
        raise FileNotFoundError(f"no se encontró {patron}")
    return ficheros[-1]


def normalizar_kev(log):
    ruta = _ultimo(DIR_KEV / "known_exploited_vulnerabilities-*.json")
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    filas = [{
        "cve_id": v.get("cveID"),
        "fabricante": v.get("vendorProject"),
        "producto": v.get("product"),
        "nombre": v.get("vulnerabilityName"),
        "fecha_alta": v.get("dateAdded"),
        "descripcion": v.get("shortDescription"),
        "accion_requerida": v.get("requiredAction"),
        "fecha_limite": v.get("dueDate"),
        "ransomware": v.get("knownRansomwareCampaignUse"),
        "notas": v.get("notes"),
        "cwe": v.get("cwes") or [],
    } for v in datos.get("vulnerabilities") or []]
    DIR_OUT.mkdir(parents=True, exist_ok=True)
    pl.DataFrame(filas, infer_schema_length=None).write_parquet(
        DIR_OUT / "kev.parquet", compression="zstd")
    log.info("KEV cves=%d fuente=%s", len(filas), ruta.name)


def normalizar_epss(log):
    ruta = _ultimo(DIR_EPSS / "epss_scores-*.csv.gz")
    with gzip.open(ruta, "rt", encoding="utf-8") as f:
        cabecera = f.readline()
        texto = f.read()
    m = re.search(r"score_date:([^,\s]+)", cabecera)
    fecha = m.group(1) if m else None
    df = pl.read_csv(io.StringIO(texto)).rename(
        {"cve": "cve_id", "epss": "epss", "percentile": "percentil"})
    df = df.with_columns(
        pl.col("epss").cast(pl.Float64),
        pl.col("percentil").cast(pl.Float64),
        pl.lit(fecha).alias("fecha"),
    )
    DIR_OUT.mkdir(parents=True, exist_ok=True)
    df.write_parquet(DIR_OUT / "epss.parquet", compression="zstd")
    log.info("EPSS cves=%d score_date=%s fuente=%s", df.height, fecha, ruta.name)


# ------------------------------------------------------------- combinados
def combinar(log):
    cves = sorted(DIR_OUT.glob("cve-[0-9][0-9][0-9][0-9].parquet"))
    cpes = sorted(DIR_OUT.glob("cpe-[0-9][0-9][0-9][0-9].parquet"))
    if not cves:
        raise FileNotFoundError("no hay particiones cve-<anio>.parquet")
    pl.scan_parquet([str(p) for p in cves]).sink_parquet(
        str(DIR_OUT / "cve.parquet"), compression="zstd")
    if cpes:
        pl.scan_parquet([str(p) for p in cpes]).sink_parquet(
            str(DIR_OUT / "cve_cpe.parquet"), compression="zstd")
    log.info("combinado cve parquet anios=%d rangos_cpe=%d", len(cves), len(cpes))


def enriquecer(log):
    cve = pl.scan_parquet(str(DIR_OUT / "cve.parquet"))
    kev = pl.scan_parquet(str(DIR_OUT / "kev.parquet")).select(
        "cve_id",
        pl.col("fabricante").alias("kev_fabricante"),
        pl.col("producto").alias("kev_producto"),
        pl.col("nombre").alias("kev_nombre"),
        pl.col("fecha_alta").alias("kev_fecha"),
        pl.col("accion_requerida").alias("kev_accion"),
        pl.col("fecha_limite").alias("kev_fecha_limite"),
        pl.col("ransomware").alias("kev_ransomware"),
    )
    epss = pl.scan_parquet(str(DIR_OUT / "epss.parquet")).select(
        "cve_id",
        pl.col("epss").alias("epss"),
        pl.col("percentil").alias("epss_percentil"),
        pl.col("fecha").alias("epss_fecha"),
    )
    enriquecido = (
        cve.join(kev, on="cve_id", how="left")
        .join(epss, on="cve_id", how="left")
        .with_columns(pl.col("kev_fecha").is_not_null().alias("en_kev"))
    )
    enriquecido.sink_parquet(str(DIR_OUT / "cve_enriquecido.parquet"),
                             compression="zstd")
    log.info("enriquecido cve+kev+epss generado")


def escribir_manifiesto(log):
    def contar(patron):
        ficheros = sorted(DIR_OUT.glob(patron))
        if not ficheros:
            return None
        return pl.scan_parquet([str(p) for p in ficheros]).select(
            pl.len()).collect().item()

    resumen = {
        "generado_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cve_total": contar("cve-[0-9][0-9][0-9][0-9].parquet"),
        "cpe_rangos_total": contar("cpe-[0-9][0-9][0-9][0-9].parquet"),
        "kev_total": contar("kev.parquet"),
        "epss_total": contar("epss.parquet"),
        "anios": [p.stem.split("-")[1]
                  for p in sorted(DIR_OUT.glob("cve-[0-9][0-9][0-9][0-9].parquet"))],
        "fuentes": {
            "nvd": [p.name for p in sorted(DIR_NVD.glob("nvdcve-2.0-*.json.gz"))],
            "kev": [p.name for p in sorted(DIR_KEV.glob("*.json"))],
            "epss": [p.name for p in sorted(DIR_EPSS.glob("*.csv.gz"))],
        },
    }
    (DIR_OUT / "_manifest.json").write_text(
        json.dumps(resumen, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    log.info("manifiesto %s", json.dumps(resumen, ensure_ascii=False))


def main():
    ap = argparse.ArgumentParser(description="Normaliza CVE, KEV y EPSS a Parquet")
    ap.add_argument("--todo", action="store_true", help="NVD + KEV + EPSS")
    ap.add_argument("--nvd", action="store_true", help="feeds del NVD")
    ap.add_argument("--kev", action="store_true", help="catálogo KEV")
    ap.add_argument("--epss", action="store_true", help="puntuaciones EPSS")
    args = ap.parse_args()
    if not (args.todo or args.nvd or args.kev or args.epss):
        ap.error("indica --todo, --nvd, --kev o --epss")

    log = configurar_log()
    inicio = time.monotonic()
    if args.todo or args.nvd:
        normalizar_nvd(log)
    if args.todo or args.kev:
        normalizar_kev(log)
    if args.todo or args.epss:
        normalizar_epss(log)
    if any(DIR_OUT.glob("cve-[0-9][0-9][0-9][0-9].parquet")):
        combinar(log)
    if (DIR_OUT / "cve.parquet").exists() and (DIR_OUT / "kev.parquet").exists() \
            and (DIR_OUT / "epss.parquet").exists():
        enriquecer(log)
    escribir_manifiesto(log)
    log.info("fin normalizacion duracion=%.1fs", time.monotonic() - inicio)


if __name__ == "__main__":
    main()
