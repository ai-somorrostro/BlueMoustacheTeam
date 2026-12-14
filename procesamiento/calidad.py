"""Reglas de calidad deterministas y exploración de datasets con Polars."""
from datetime import date, timedelta
from pathlib import Path

import polars as pl

# Formato canónico de identificador CVE según el contrato del proyecto.
PATRON_CVE = r"^CVE-\d{4}-\d{4,}$"
PATRON_CWE = r"^CWE-\d+$"
PATRON_FECHA_ISO = r"^\d{4}-\d{2}-\d{2}"
ESTADOS_CVE_RECHAZADOS = ("rejected", "reject")


def _fecha_iso_expr(col_nombre):
    """Extrae y parsea el prefijo YYYY-MM-DD de una columna de texto ISO 8601."""
    texto = pl.col(col_nombre).cast(pl.String)
    es_iso = texto.str.contains(PATRON_FECHA_ISO)
    fecha = texto.str.slice(0, 10).str.to_date("%Y-%m-%d", strict=False)
    return pl.when(es_iso).then(fecha).otherwise(pl.lit(None, dtype=pl.Date))


def _reglas_fecha(col_nombre, limite, prefijo=""):
    """Reglas (motivo, expr_invalida) para una columna de fecha ISO no futura."""
    texto = pl.col(col_nombre)
    fecha = _fecha_iso_expr(col_nombre)
    return [
        (f"{prefijo}fecha_invalida", texto.is_not_null() & fecha.is_null()),
        (f"{prefijo}fecha_futura", fecha.is_not_null() & (fecha > limite)),
    ]


def _reglas_rango(col_nombre, minimo, maximo, motivo, obligatorio=False):
    """Reglas para un campo numérico finito dentro de [minimo, maximo]."""
    col = pl.col(col_nombre).cast(pl.Float64, strict=False)
    fuera = ~col.is_finite() | (col < minimo) | (col > maximo)
    if obligatorio:
        return [(motivo, pl.col(col_nombre).is_null() | fuera)]
    return [(motivo, pl.col(col_nombre).is_not_null() & fuera)]


def _separar_por_reglas(df, reglas):
    """Divide `df` en `(validos, rechazados)` evaluando `reglas` en orden.

    Cada regla es `(motivo, expr_invalida)`. A cada fila inválida se le asigna
    el primer motivo que incumple en la columna `motivo`.
    """
    if df.is_empty():
        return df, df.with_columns(pl.lit(None, dtype=pl.String).alias("motivo"))

    candidatos = [
        pl.when(cond).then(pl.lit(motivo)).otherwise(pl.lit(None, dtype=pl.String))
        for motivo, cond in reglas
    ]
    con_motivo = df.with_columns(pl.coalesce(candidatos).alias("motivo"))
    validos = con_motivo.filter(pl.col("motivo").is_null()).drop("motivo")
    rechazados = con_motivo.filter(pl.col("motivo").is_not_null())
    return validos, rechazados


def deduplicar_por_clave(df, clave, orden):
    """Deduplica por `clave` conservando el registro más reciente según `orden`."""
    if df.is_empty() or clave not in df.columns:
        return df
    if orden not in df.columns:
        return df.unique(subset=[clave], keep="last", maintain_order=True)
    return (
        df.sort(orden, nulls_last=False, maintain_order=True)
        .unique(subset=[clave], keep="last", maintain_order=True)
    )


def resumir_calidad(df, nombre):
    """Calcula métricas exploratorias (filas, nulos por columna y rangos)."""
    nulos = {
        col: int(df.get_column(col).null_count())
        for col in df.columns
    }
    resumen = {
        "conjunto": nombre,
        "filas": df.height,
        "columnas": len(df.columns),
        "nulos": nulos,
    }
    for col in ("cve_id", "id", "url"):
        if col in df.columns:
            resumen[f"unicos_{col}"] = int(df.get_column(col).n_unique())
    return resumen


def validar_cves(df, hoy=None):
    """Valida CVEs: formato, estado, fechas y rangos de CVSS, gravedad y EPSS."""
    limite = (hoy or date.today()) + timedelta(days=1)
    reglas = [
        (
            "id_ausente",
            pl.col("cve_id").is_null()
            | (pl.col("cve_id").cast(pl.String).str.strip_chars() == ""),
        ),
        (
            "id_invalido",
            ~pl.col("cve_id").cast(pl.String).str.contains(PATRON_CVE),
        ),
    ]
    if "estado" in df.columns:
        reglas.append((
            "estado_rejected",
            pl.col("estado").is_not_null()
            & pl.col("estado")
            .cast(pl.String)
            .str.strip_chars()
            .str.to_lowercase()
            .is_in(ESTADOS_CVE_RECHAZADOS),
        ))
    for col in ("publicado", "modificado"):
        if col in df.columns:
            reglas.extend(_reglas_fecha(col, limite))
    if "publicado" in df.columns and "modificado" in df.columns:
        pub = _fecha_iso_expr("publicado")
        mod = _fecha_iso_expr("modificado")
        reglas.append((
            "fecha_modificacion_anterior",
            pub.is_not_null() & mod.is_not_null() & (mod < pub),
        ))
    for col in (
        "cvss_v40_puntuacion",
        "cvss_v31_puntuacion",
        "cvss_v30_puntuacion",
        "cvss_v2_puntuacion",
    ):
        if col in df.columns:
            reglas.extend(_reglas_rango(col, 0.0, 10.0, "cvss_fuera_de_rango"))
    if "gravedad_num" in df.columns:
        reglas.extend(_reglas_rango("gravedad_num", 0.0, 5.0, "gravedad_fuera_de_rango"))
    if "epss" in df.columns:
        reglas.extend(_reglas_rango("epss", 0.0, 1.0, "epss_fuera_de_rango"))
    return _separar_por_reglas(df, reglas)


def validar_avisos(df, hoy=None):
    """Valida avisos de INCIBE: ID presente, fecha no futura e importancia 1-5."""
    limite = (hoy or date.today()) + timedelta(days=1)
    reglas = [
        (
            "id_ausente",
            pl.col("id").is_null()
            | (pl.col("id").cast(pl.String).str.strip_chars() == ""),
        ),
    ]
    if "fecha" in df.columns:
        reglas.extend(_reglas_fecha("fecha", limite))
    if "importancia_num" in df.columns:
        reglas.extend(
            _reglas_rango("importancia_num", 1.0, 5.0, "importancia_fuera_de_rango")
        )
    return _separar_por_reglas(df, reglas)


def validar_epss(df, hoy=None):
    """Valida puntuaciones EPSS: CVE válido, valores en [0, 1] y fecha no futura."""
    limite = (hoy or date.today()) + timedelta(days=1)
    reglas = [
        (
            "id_ausente",
            pl.col("cve_id").is_null()
            | (pl.col("cve_id").cast(pl.String).str.strip_chars() == ""),
        ),
        (
            "id_invalido",
            ~pl.col("cve_id").cast(pl.String).str.contains(PATRON_CVE),
        ),
        *_reglas_rango("epss", 0.0, 1.0, "epss_fuera_de_rango", obligatorio=True),
    ]
    if "percentil" in df.columns:
        reglas.extend(
            _reglas_rango("percentil", 0.0, 1.0, "percentil_fuera_de_rango")
        )
    if "fecha" in df.columns:
        reglas.extend(_reglas_fecha("fecha", limite))
    return _separar_por_reglas(df, reglas)


def validar_kev(df, hoy=None):
    """Valida entradas del catálogo CISA KEV: CVE válido y fechas no futuras."""
    limite = (hoy or date.today()) + timedelta(days=1)
    reglas = [
        (
            "id_ausente",
            pl.col("cve_id").is_null()
            | (pl.col("cve_id").cast(pl.String).str.strip_chars() == ""),
        ),
        (
            "id_invalido",
            ~pl.col("cve_id").cast(pl.String).str.contains(PATRON_CVE),
        ),
    ]
    if "fecha_alta" in df.columns:
        reglas.extend(_reglas_fecha("fecha_alta", limite))
    return _separar_por_reglas(df, reglas)


def validar_cwe(df, hoy=None):
    """Valida el catálogo CWE: identificador con formato `CWE-NNN`."""
    reglas = [
        (
            "id_ausente",
            pl.col("cwe_id").is_null()
            | (pl.col("cwe_id").cast(pl.String).str.strip_chars() == ""),
        ),
        (
            "id_invalido",
            ~pl.col("cwe_id").cast(pl.String).str.contains(PATRON_CWE),
        ),
    ]
    return _separar_por_reglas(df, reglas)


def escribir_rechazados(df_rechazados, ruta, fuente):
    """Guarda los registros rechazados en NDJSON con su motivo (nunca se borran en silencio)."""
    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    if df_rechazados.is_empty():
        if not ruta.exists():
            ruta.write_text("", encoding="utf-8")
        return 0
    salida = df_rechazados.with_columns(pl.lit(fuente).alias("fuente_procesamiento"))
    tmp = ruta.with_suffix(ruta.suffix + ".tmp")
    salida.write_ndjson(tmp)
    tmp.replace(ruta)
    return salida.height
