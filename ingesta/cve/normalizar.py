"""Normaliza los datos crudos de CVE (NVD, KEV y EPSS) a Parquet con Polars.

Entrada (la genera ingesta/cve/descargar.py):

    data/raw/nvd/nvdcve-2.0-<anio>.json.gz
    data/raw/nvd/nvdcve-2.0-recent.json.gz
    data/raw/nvd/nvdcve-2.0-modified.json.gz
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
    data/rechazados/cve.jsonl               filas descartadas por calidad

El NVD se procesa año a año y en streaming (ijson + sink_parquet) para no
cargar en memoria los ficheros de 300-600 MB descomprimidos.

Uso (desde la raíz del repo):

    python -m ingesta.cve.normalizar --todo
    python -m ingesta.cve.normalizar --nvd --kev --epss
"""
import argparse
import gzip
import json
import logging
import math
import re
import time
import uuid
from datetime import date, datetime, timezone
from pathlib import Path

import polars as pl

from ingesta.scrapers.base import RAIZ

DIR_RAW = RAIZ / "data" / "raw"
DIR_NVD = DIR_RAW / "nvd"
DIR_KEV = DIR_RAW / "kev"
DIR_EPSS = DIR_RAW / "epss"
DIR_OUT = RAIZ / "data" / "clean" / "cve"
DIR_RECHAZADOS = RAIZ / "data" / "rechazados"
DIR_TMP = RAIZ / "data" / "tmp"
RUN_ID = uuid.uuid4().hex[:12]

RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CAMPOS_CVSS = (
    "cvss_v40_puntuacion",
    "cvss_v31_puntuacion",
    "cvss_v30_puntuacion",
    "cvss_v2_puntuacion",
)

SCHEMA_REFERENCIA = pl.Struct({
    "url": pl.String,
    "tags": pl.List(pl.String),
})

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
    "cvss_v30_puntuacion": pl.Float64,
    "cvss_v30_gravedad": pl.String,
    "cvss_v30_vector": pl.String,
    "cvss_v2_puntuacion": pl.Float64,
    "cvss_v2_gravedad": pl.String,
    "cvss_v2_vector": pl.String,
    "cwe": pl.List(pl.String),
    "referencias": pl.List(SCHEMA_REFERENCIA),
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
    "config_idx": pl.Int64,
    "node_id": pl.String,
    "modificado": pl.String,
}

SCHEMA_KEV = {
    "cve_id": pl.String,
    "fabricante": pl.String,
    "producto": pl.String,
    "nombre": pl.String,
    "fecha_alta": pl.String,
    "descripcion": pl.String,
    "accion_requerida": pl.String,
    "fecha_limite": pl.String,
    "ransomware": pl.String,
    "notas": pl.String,
    "cwe": pl.List(pl.String),
}

SCHEMA_EPSS = {
    "cve_id": pl.String,
    "epss": pl.Float64,
    "percentil": pl.Float64,
    "fecha": pl.String,
}


class _FormateadorISO(logging.Formatter):
    def formatTime(self, record, datefmt=None):
        return (datetime.fromtimestamp(record.created)
                .astimezone()
                .isoformat(timespec="seconds"))


class _RunIdFilter(logging.Filter):
    def filter(self, record):
        record.run_id = RUN_ID
        return True


def configurar_log():
    log = logging.getLogger("cve.normalizar")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    formato = _FormateadorISO(
        "%(asctime)s %(levelname)s run_id=%(run_id)s %(message)s")
    carpeta = RAIZ / "data" / "logs"
    carpeta.mkdir(parents=True, exist_ok=True)
    for h in (logging.FileHandler(carpeta / "cve-normalizar.log", encoding="utf-8"),
              logging.StreamHandler()):
        h.setFormatter(formato)
        h.addFilter(_RunIdFilter())
        log.addHandler(h)
    return log


# ------------------------------------------------------------ calidad datos
def _es_numero(valor):
    return (isinstance(valor, (int, float)) and not isinstance(valor, bool)
            and math.isfinite(valor))


def _fecha_valida(valor, ahora=None):
    """Valida formato ISO; si se pasa `ahora`, exige que no sea futura."""
    if valor is None:
        return True
    try:
        fecha = datetime.fromisoformat(str(valor).replace("Z", "+00:00"))
    except ValueError:
        return False
    if ahora is None:
        return True
    if fecha.tzinfo is None:
        fecha = fecha.replace(tzinfo=timezone.utc)
    return fecha <= ahora


def _motivos_comunes(fila, ahora, campos_fecha):
    motivos = []
    cve_id = fila.get("cve_id")
    if not isinstance(cve_id, str) or not RE_CVE.fullmatch(cve_id):
        motivos.append(("cve_id_invalido", "cve_id"))
    for campo in CAMPOS_CVSS:
        valor = fila.get(campo)
        if valor is not None and (not _es_numero(valor) or not 0 <= valor <= 10):
            motivos.append(("cvss_fuera_de_rango", campo))
    for campo in campos_fecha:
        if not _fecha_valida(fila.get(campo), ahora):
            motivos.append(("fecha_invalida", campo))
    return motivos


def validar_cve_fila(fila, ahora=None):
    ahora = ahora or datetime.now(timezone.utc)
    return _motivos_comunes(fila, ahora, ("publicado", "modificado"))


def validar_cpe_fila(fila, ahora=None):
    ahora = ahora or datetime.now(timezone.utc)
    motivos = _motivos_comunes(fila, ahora, ("modificado",))
    criteria = fila.get("criteria")
    if criteria is not None and not str(criteria).startswith("cpe:2.3:"):
        motivos.append(("cpe_invalido", "criteria"))
    return motivos


def validar_kev_fila(fila, ahora=None):
    ahora = ahora or datetime.now(timezone.utc)
    motivos = []
    cve_id = fila.get("cve_id")
    if not isinstance(cve_id, str) or not RE_CVE.fullmatch(cve_id):
        motivos.append(("cve_id_invalido", "cve_id"))
    if not _fecha_valida(fila.get("fecha_alta"), ahora):
        motivos.append(("fecha_invalida", "fecha_alta"))
    if not _fecha_valida(fila.get("fecha_limite")):
        motivos.append(("fecha_invalida", "fecha_limite"))
    return motivos


def validar_epss_fila(fila, ahora=None):
    motivos = []
    cve_id = fila.get("cve_id")
    if not isinstance(cve_id, str) or not RE_CVE.fullmatch(cve_id):
        motivos.append(("cve_id_invalido", "cve_id"))
    for campo in ("epss", "percentil"):
        valor = fila.get(campo)
        if not _es_numero(valor) or not 0 <= valor <= 1:
            motivos.append(("probabilidad_fuera_de_rango", campo))
    return motivos


def _escribir_rechazo(f, fuente, fila, motivo, campo):
    registro = {
        "fuente": fuente,
        "motivo": motivo,
        "campo": campo,
        "cve_id": fila.get("cve_id"),
        "anio": fila.get("anio"),
        "fila": fila,
    }
    f.write(json.dumps(registro, ensure_ascii=False, default=str) + "\n")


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
    """Lista de {url, tags} sin duplicados, conservando los tags del NVD."""
    por_url = {}
    for r in cve.get("references") or []:
        url = r.get("url")
        if not url:
            continue
        tags = por_url.setdefault(url, [])
        for tag in r.get("tags") or []:
            if tag and tag not in tags:
                tags.append(tag)
    return [{"url": url, "tags": tags} for url, tags in por_url.items()]


def fila_cve(cve, anio):
    """Convierte un objeto CVE del NVD 2.0 en una fila plana."""
    metrics = cve.get("metrics") or {}
    v40 = _metrica(metrics, "cvssMetricV40")
    v31 = _metrica(metrics, "cvssMetricV31")
    v30 = _metrica(metrics, "cvssMetricV30")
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
        "cvss_v30_puntuacion": v30["puntuacion"],
        "cvss_v30_gravedad": v30["gravedad"],
        "cvss_v30_vector": v30["vector"],
        "cvss_v2_puntuacion": v2["puntuacion"],
        "cvss_v2_gravedad": v2["gravedad"],
        "cvss_v2_vector": v2["vector"],
        "cwe": _cwe(cve),
        "referencias": _referencias(cve),
    }


def _iter_matches(nodes, config_idx, prefijo=""):
    """Recorre cpeMatch, incluidos los nodos hijos (AND/OR anidados)."""
    for i, nodo in enumerate(nodes or []):
        node_id = f"{prefijo}.{i}" if prefijo else str(i)
        for m in nodo.get("cpeMatch") or []:
            yield (m, nodo.get("operator"), nodo.get("negate"),
                   config_idx, node_id)
        yield from _iter_matches(nodo.get("children"), config_idx, node_id)


def filas_cpe(cve, anio):
    """Una fila por rango CPE afectado de un CVE."""
    filas = []
    for config_idx, config in enumerate(cve.get("configurations") or []):
        for m, operador, negado, idx, node_id in _iter_matches(
                config.get("nodes"), config_idx):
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
                "config_idx": idx,
                "node_id": node_id,
                "modificado": cve.get("lastModified"),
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


def _sink_ndjson(ndjson, destino, schema, dedup=False, unique_all=False):
    """NDJSON -> Parquet en streaming, con escritura atómica."""
    lf = pl.scan_ndjson(str(ndjson), schema=schema)
    if dedup:
        lf = (lf.sort("modificado", nulls_last=False)
              .unique(subset=["cve_id"], keep="last", maintain_order=True))
    elif unique_all:
        lf = lf.unique()
    tmp = destino.with_name(destino.name + ".tmp")
    tmp.unlink(missing_ok=True)
    lf.sink_parquet(str(tmp), compression="zstd")
    tmp.replace(destino)


def _anio_defecto(ruta):
    m = re.search(r"2\.0-(\d{4})\.json", ruta.name)
    return int(m.group(1)) if m else date.today().year


def normalizar_nvd(log):
    ficheros = sorted(DIR_NVD.glob("nvdcve-2.0-*.json.gz"))
    if not ficheros:
        raise FileNotFoundError(
            f"no hay feeds del NVD en {DIR_NVD.relative_to(RAIZ)}; "
            f"ejecuta antes: python -m ingesta.cve.descargar --nvd")
    DIR_OUT.mkdir(parents=True, exist_ok=True)
    DIR_TMP.mkdir(parents=True, exist_ok=True)
    DIR_RECHAZADOS.mkdir(parents=True, exist_ok=True)

    handles = {}
    anios_cve = set()
    anios_cpe = set()
    totales = {"cve": 0, "cpe": 0, "rechazados": 0}
    ahora = datetime.now(timezone.utc)

    def handle(anio, tipo):
        clave = (anio, tipo)
        if clave not in handles:
            handles[clave] = open(DIR_TMP / f"{tipo}-{anio}.ndjson",
                                  "w", encoding="utf-8")
        return handles[clave]

    try:
        with open(DIR_RECHAZADOS / "cve.jsonl", "w", encoding="utf-8") as frec:
            for ruta in ficheros:
                anio_defecto = _anio_defecto(ruta)
                inicio = time.monotonic()
                n_cve = n_cpe = n_rech = 0
                for cve in iter_nvd(ruta):
                    fila = fila_cve(cve, anio_defecto)
                    motivos = validar_cve_fila(fila, ahora)
                    if motivos:
                        for motivo, campo in motivos:
                            _escribir_rechazo(frec, "nvd", fila, motivo, campo)
                        n_rech += 1
                        continue
                    anio = int(fila["cve_id"][4:8])
                    fila["anio"] = anio
                    handle(anio, "cve").write(
                        json.dumps(fila, ensure_ascii=False) + "\n")
                    anios_cve.add(anio)
                    n_cve += 1
                    for cpe in filas_cpe(cve, anio):
                        motivos_cpe = validar_cpe_fila(cpe, ahora)
                        if motivos_cpe:
                            for motivo, campo in motivos_cpe:
                                _escribir_rechazo(frec, "nvd_cpe", cpe,
                                                  motivo, campo)
                            n_rech += 1
                            continue
                        handle(anio, "cpe").write(
                            json.dumps(cpe, ensure_ascii=False) + "\n")
                        anios_cpe.add(anio)
                        n_cpe += 1
                totales["cve"] += n_cve
                totales["cpe"] += n_cpe
                totales["rechazados"] += n_rech
                log.info("evento=nvd_feed fichero=%s anio_defecto=%d cves=%d "
                         "rangos_cpe=%d rechazados=%d duracion=%.1fs",
                         ruta.name, anio_defecto, n_cve, n_cpe, n_rech,
                         time.monotonic() - inicio)
    finally:
        for f in handles.values():
            f.close()

    for anio in sorted(anios_cve):
        tmp = DIR_TMP / f"cve-{anio}.ndjson"
        if tmp.exists() and tmp.stat().st_size:
            _sink_ndjson(tmp, DIR_OUT / f"cve-{anio}.parquet", SCHEMA_CVE,
                         dedup=True)
        tmp.unlink(missing_ok=True)
    for anio in sorted(anios_cpe):
        tmp = DIR_TMP / f"cpe-{anio}.ndjson"
        if tmp.exists() and tmp.stat().st_size:
            _sink_ndjson(tmp, DIR_OUT / f"cpe-{anio}.parquet", SCHEMA_CPE,
                         unique_all=True)
        tmp.unlink(missing_ok=True)

    log.info("evento=nvd_total cves=%d rangos_cpe=%d rechazados=%d anios=%d",
             totales["cve"], totales["cpe"], totales["rechazados"],
             len(anios_cve))


# --------------------------------------------------------------- KEV / EPSS
def _ultimo(patron):
    ficheros = sorted(patron.parent.glob(patron.name))
    if not ficheros:
        raise FileNotFoundError(f"no se encontró {patron}")
    return ficheros[-1]


def _write_parquet(df, destino):
    tmp = destino.with_name(destino.name + ".tmp")
    tmp.unlink(missing_ok=True)
    df.write_parquet(tmp, compression="zstd")
    tmp.replace(destino)


def normalizar_kev(log):
    ruta = _ultimo(DIR_KEV / "known_exploited_vulnerabilities-*.json")
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    ahora = datetime.now(timezone.utc)
    filas = []
    rechazados = 0
    DIR_OUT.mkdir(parents=True, exist_ok=True)
    DIR_RECHAZADOS.mkdir(parents=True, exist_ok=True)
    with open(DIR_RECHAZADOS / "kev.jsonl", "w", encoding="utf-8") as frec:
        for v in datos.get("vulnerabilities") or []:
            fila = {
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
            }
            motivos = validar_kev_fila(fila, ahora)
            if motivos:
                for motivo, campo in motivos:
                    _escribir_rechazo(frec, "kev", fila, motivo, campo)
                rechazados += 1
                continue
            filas.append(fila)
    _write_parquet(pl.DataFrame(filas, schema=SCHEMA_KEV), DIR_OUT / "kev.parquet")
    log.info("evento=kev cves=%d rechazados=%d fuente=%s",
             len(filas), rechazados, ruta.name)


def _fecha_epss(ruta):
    with gzip.open(ruta, "rt", encoding="utf-8") as f:
        cabecera = f.readline()
    m = re.search(r"score_date:([^,\s]+)", cabecera)
    return m.group(1) if m else None


def _a_float(valor):
    if isinstance(valor, bool) or valor is None:
        return None
    try:
        numero = float(valor)
    except (TypeError, ValueError):
        return None
    return numero if math.isfinite(numero) else None


def normalizar_epss(log):
    ruta = _ultimo(DIR_EPSS / "epss_scores-*.csv.gz")
    fecha = _fecha_epss(ruta)
    df = pl.read_csv(str(ruta), comment_prefix="#").rename(
        {"cve": "cve_id", "epss": "epss", "percentile": "percentil"})
    filas = []
    rechazados = 0
    DIR_OUT.mkdir(parents=True, exist_ok=True)
    DIR_RECHAZADOS.mkdir(parents=True, exist_ok=True)
    with open(DIR_RECHAZADOS / "epss.jsonl", "w", encoding="utf-8") as frec:
        for registro in df.iter_rows(named=True):
            fila = {
                "cve_id": registro.get("cve_id"),
                "epss": _a_float(registro.get("epss")),
                "percentil": _a_float(registro.get("percentil")),
                "fecha": fecha,
            }
            motivos = validar_epss_fila(fila)
            if motivos:
                for motivo, campo in motivos:
                    _escribir_rechazo(frec, "epss", fila, motivo, campo)
                rechazados += 1
                continue
            filas.append(fila)
    _write_parquet(pl.DataFrame(filas, schema=SCHEMA_EPSS), DIR_OUT / "epss.parquet")
    log.info("evento=epss cves=%d rechazados=%d score_date=%s fuente=%s",
             len(filas), rechazados, fecha, ruta.name)


# ------------------------------------------------------------- combinados
def combinar(log):
    cves = sorted(DIR_OUT.glob("cve-[0-9][0-9][0-9][0-9].parquet"))
    cpes = sorted(DIR_OUT.glob("cpe-[0-9][0-9][0-9][0-9].parquet"))
    if not cves:
        raise FileNotFoundError("no hay particiones cve-<anio>.parquet")

    cve = (pl.scan_parquet([str(p) for p in cves])
           .sort("modificado", nulls_last=False)
           .unique(subset=["cve_id"], keep="last", maintain_order=True))
    tmp = (DIR_OUT / "cve.parquet").with_name("cve.parquet.tmp")
    tmp.unlink(missing_ok=True)
    cve.sink_parquet(str(tmp), compression="zstd")
    tmp.replace(DIR_OUT / "cve.parquet")

    if cpes:
        cve_ref = (pl.scan_parquet(str(DIR_OUT / "cve.parquet"))
                   .select("cve_id",
                           pl.col("modificado").fill_null("").alias("modificado")))
        cpe = (pl.scan_parquet([str(p) for p in cpes])
               .with_columns(pl.col("modificado").fill_null("").alias("modificado"))
               .join(cve_ref, on=["cve_id", "modificado"], how="semi")
               .unique())
        tmp = (DIR_OUT / "cve_cpe.parquet").with_name("cve_cpe.parquet.tmp")
        tmp.unlink(missing_ok=True)
        cpe.sink_parquet(str(tmp), compression="zstd")
        tmp.replace(DIR_OUT / "cve_cpe.parquet")
    log.info("evento=combinado cve_anios=%d rangos_cpe=%d", len(cves), len(cpes))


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
    tmp = (DIR_OUT / "cve_enriquecido.parquet").with_name(
        "cve_enriquecido.parquet.tmp")
    tmp.unlink(missing_ok=True)
    enriquecido.sink_parquet(str(tmp), compression="zstd")
    tmp.replace(DIR_OUT / "cve_enriquecido.parquet")
    log.info("evento=enriquecido cve_kev_epss=ok")


def escribir_manifiesto(log):
    def contar(nombre):
        ruta = DIR_OUT / nombre
        if not ruta.exists():
            return None
        return pl.scan_parquet(str(ruta)).select(pl.len()).collect().item()

    resumen = {
        "generado_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cve_total": contar("cve.parquet"),
        "cpe_rangos_total": contar("cve_cpe.parquet"),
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
    destino = DIR_OUT / "_manifest.json"
    tmp = destino.with_name(destino.name + ".tmp")
    tmp.write_text(json.dumps(resumen, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    tmp.replace(destino)
    log.info("evento=manifiesto %s", json.dumps(resumen, ensure_ascii=False))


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
    log.info("evento=inicio")
    try:
        if args.todo or args.nvd:
            normalizar_nvd(log)
            combinar(log)
        if args.todo or args.kev:
            normalizar_kev(log)
        if args.todo or args.epss:
            normalizar_epss(log)
        if (DIR_OUT / "cve.parquet").exists() \
                and (DIR_OUT / "kev.parquet").exists() \
                and (DIR_OUT / "epss.parquet").exists():
            enriquecer(log)
        escribir_manifiesto(log)
    finally:
        log.info("evento=fin duracion=%.1fs", time.monotonic() - inicio)


if __name__ == "__main__":
    main()
