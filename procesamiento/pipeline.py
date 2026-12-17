"""Pipeline de procesamiento con Polars: limpia, valida e integra a Parquet.

Lee las salidas disponibles en `data/clean/` (avisos/vulnerabilidades de INCIBE
y, si existen, los Parquet de NVD, KEV y EPSS), aplica los chequeos de calidad
deterministas, guarda rechazados con su motivo en `data/rechazados/` y escribe
el dataset unificado en `data/processed/*.parquet`.

Uso (desde la raíz del repo):
    python -m procesamiento.pipeline
    python -m procesamiento.pipeline --dir-clean data/clean --dir-processed data/processed
"""
import argparse
import json
import logging
from datetime import date, datetime, timezone
from pathlib import Path

import polars as pl

from procesamiento.calidad import (
    deduplicar_por_clave,
    escribir_rechazados,
    resumir_calidad,
    validar_avisos,
    validar_cves,
    validar_cwe,
    validar_epss,
    validar_kev,
)

RAIZ = Path(__file__).resolve().parents[1]


def configurar_log():
    log = logging.getLogger("procesamiento")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    formato = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    h = logging.StreamHandler()
    h.setFormatter(formato)
    log.addHandler(h)
    return log


def escribir_parquet_atomico(df, destino):
    """Escribe un DataFrame a Parquet de forma atómica (.tmp + replace)."""
    destino = Path(destino)
    destino.parent.mkdir(parents=True, exist_ok=True)
    tmp = destino.with_suffix(".parquet.tmp")
    df.write_parquet(tmp, compression="zstd")
    tmp.replace(destino)


def _leer_jsonl_seguro(ruta, corruptas=None):
    """Lee un JSONL línea a línea y devuelve una lista de dicts.

    Una línea corrupta no tumba la carga del fichero entero (un lector NDJSON
    falla con la primera línea mala), pero tampoco se descarta en silencio:
    si se pasa la lista `corruptas`, se añade a ella cada línea rechazada con
    su número, el motivo y el contenido (recortado a 500 caracteres) para
    guardarla después en `data/rechazados/`.
    """
    registros = []
    ruta = Path(ruta)
    if not ruta.exists():
        return registros
    with open(ruta, encoding="utf-8", errors="replace") as f:
        for num, linea in enumerate(f, start=1):
            if not linea.strip():
                continue
            try:
                obj = json.loads(linea)
            except json.JSONDecodeError as e:
                if corruptas is not None:
                    corruptas.append(_linea_rechazada(ruta, num, f"json_invalido: {e.msg}", linea))
                continue
            if isinstance(obj, dict):
                registros.append(obj)
            elif corruptas is not None:
                corruptas.append(
                    _linea_rechazada(ruta, num, f"no_es_objeto: {type(obj).__name__}", linea)
                )
    return registros


def _linea_rechazada(ruta, num, motivo, linea):
    return {
        "fichero": Path(ruta).name,
        "linea": num,
        "motivo": motivo,
        "contenido": linea.rstrip("\n")[:500],
    }


def escribir_lineas_corruptas(corruptas, ruta):
    """Guarda las líneas JSON rechazadas en NDJSON (vacío si no hay ninguna)."""
    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    tmp = ruta.with_suffix(ruta.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        for item in corruptas:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
    tmp.replace(ruta)
    return len(corruptas)


def resumir_calidad_lazy(lf, nombre):
    """Igual que `resumir_calidad`, pero sobre un LazyFrame.

    Solo se materializa una fila con los agregados (filas, nulos por columna y
    únicos de las claves), nunca el conjunto completo.
    """
    columnas = lf.collect_schema().names()
    exprs = [pl.len().alias("__filas")]
    exprs += [pl.col(c).null_count().alias(f"__nulos__{c}") for c in columnas]
    claves = [c for c in ("cve_id", "id", "url") if c in columnas]
    exprs += [pl.col(c).n_unique().alias(f"__unicos__{c}") for c in claves]
    fila = lf.select(exprs).collect(engine="streaming").row(0, named=True)
    resumen = {
        "conjunto": nombre,
        "filas": int(fila["__filas"]),
        "columnas": len(columnas),
        "nulos": {c: int(fila[f"__nulos__{c}"]) for c in columnas},
    }
    for c in claves:
        resumen[f"unicos_{c}"] = int(fila[f"__unicos__{c}"])
    return resumen


def _registrar_corruptas(log, informe, fuente, corruptas, dir_rechazados):
    destino = dir_rechazados / f"lectura_{fuente}.jsonl"
    escribir_lineas_corruptas(corruptas, destino)
    informe["fuentes"].setdefault(fuente, {})["lineas_corruptas"] = len(corruptas)
    if corruptas:
        log.warning(
            "%s: %d líneas JSON corruptas apartadas en %s", fuente, len(corruptas), destino
        )


def cargar_incibe_avisos(ruta, corruptas=None):
    """Carga `incibe_avisos.jsonl` con esquema explícito y deduplicado por URL."""
    filas = _leer_jsonl_seguro(ruta, corruptas)
    if not filas:
        return None
    norm = []
    for r in filas:
        norm.append({
            "fuente": r.get("fuente") or "incibe_avisos",
            "url": r.get("url"),
            "id": r.get("id"),
            "titulo": r.get("titulo"),
            "fecha": r.get("fecha"),
            "importancia_num": r.get("importancia_num"),
            "importancia_texto": r.get("importancia_texto"),
            "recursos_afectados": r.get("recursos_afectados"),
            "descripcion": r.get("descripcion"),
            "solucion": r.get("solucion"),
            "detalle": r.get("detalle"),
            "cve_ids": r.get("cve_ids") or [
                c["id"] for c in (r.get("cves") or []) if isinstance(c, dict) and c.get("id")
            ],
            "etiquetas": r.get("etiquetas") or [],
            "tiene_solucion": bool(r.get("tiene_solucion", False)),
            "tiene_recursos": bool(r.get("tiene_recursos", False)),
            "tiene_cves": bool(r.get("tiene_cves", False)),
            "hash": r.get("hash"),
            "scraped_at": r.get("scraped_at"),
        })
    schema = {
        "fuente": pl.String,
        "url": pl.String,
        "id": pl.String,
        "titulo": pl.String,
        "fecha": pl.String,
        "importancia_num": pl.Int64,
        "importancia_texto": pl.String,
        "recursos_afectados": pl.String,
        "descripcion": pl.String,
        "solucion": pl.String,
        "detalle": pl.String,
        "cve_ids": pl.List(pl.String),
        "etiquetas": pl.List(pl.String),
        "tiene_solucion": pl.Boolean,
        "tiene_recursos": pl.Boolean,
        "tiene_cves": pl.Boolean,
        "hash": pl.String,
        "scraped_at": pl.String,
    }
    df = pl.DataFrame(norm, schema=schema)
    return deduplicar_por_clave(df, "url", "scraped_at")


def cargar_incibe_vulnerabilidades(ruta, corruptas=None):
    """Carga y aplana `incibe_vulnerabilidades.jsonl` al esquema común de CVE."""
    filas = _leer_jsonl_seguro(ruta, corruptas)
    if not filas:
        return None
    norm = []
    for r in filas:
        cvss = r.get("cvss") or {}
        v4 = cvss.get("v4") or {}
        v3 = cvss.get("v3") or {}
        v2 = cvss.get("v2") or {}
        cwe_obj = r.get("cwe") or {}
        cwe_id = cwe_obj.get("id") if isinstance(cwe_obj, dict) else None
        refs = [
            ref.get("url")
            for ref in (r.get("referencias") or [])
            if isinstance(ref, dict) and ref.get("url")
        ]
        norm.append({
            "cve_id": r.get("id"),
            "fuente": r.get("fuente") or "incibe_vulnerabilidades",
            "url_incibe": r.get("url"),
            "publicado": r.get("fecha"),
            "modificado": r.get("fecha_modificacion"),
            "gravedad_incibe": r.get("gravedad"),
            "gravedad_num": r.get("gravedad_num"),
            "descripcion_es": r.get("descripcion"),
            "idioma": r.get("idioma"),
            "cvss_v40_puntuacion": v4.get("puntuacion"),
            "cvss_v40_gravedad": v4.get("gravedad"),
            "cvss_v40_vector": v4.get("vector"),
            "cvss_v31_puntuacion": v3.get("puntuacion"),
            "cvss_v31_gravedad": v3.get("gravedad"),
            "cvss_v31_vector": v3.get("vector"),
            "cvss_v2_puntuacion": v2.get("puntuacion"),
            "cvss_v2_gravedad": v2.get("gravedad"),
            "cvss_v2_vector": v2.get("vector"),
            "cwe": [cwe_id] if cwe_id else [],
            "referencias": refs,
            "tiene_cwe": bool(r.get("tiene_cwe", False)),
            "tiene_referencias": bool(r.get("tiene_referencias", False)),
            "tiene_descripcion": bool(r.get("tiene_descripcion", False)),
            "scraped_at": r.get("scraped_at"),
        })
    schema = {
        "cve_id": pl.String,
        "fuente": pl.String,
        "url_incibe": pl.String,
        "publicado": pl.String,
        "modificado": pl.String,
        "gravedad_incibe": pl.String,
        "gravedad_num": pl.Int64,
        "descripcion_es": pl.String,
        "idioma": pl.String,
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
        "tiene_cwe": pl.Boolean,
        "tiene_referencias": pl.Boolean,
        "tiene_descripcion": pl.Boolean,
        "scraped_at": pl.String,
    }
    df = pl.DataFrame(norm, schema=schema)
    df = deduplicar_por_clave(df, "url_incibe", "scraped_at")
    return deduplicar_por_clave(df, "cve_id", "modificado")


def _contar_motivos(df_rechazados):
    if df_rechazados.is_empty():
        return {}
    conteo = df_rechazados.group_by("motivo").len()
    return {fila["motivo"]: int(fila["len"]) for fila in conteo.iter_rows(named=True)}


def integrar_cves(nvd_df, incibe_df, kev_df, epss_df, cwe_df=None):
    """Une NVD, INCIBE, KEV, EPSS y CWE y calcula `hash_contenido` sin EPSS.

    EPSS cambia a diario para todos los CVEs; excluir sus columnas del hash
    evita reindexar todo el catálogo cuando solo varía la probabilidad diaria.
    """
    if nvd_df is not None and incibe_df is not None:
        incibe_extra = incibe_df.select([
            "cve_id",
            pl.col("url_incibe"),
            pl.col("descripcion_es"),
            pl.col("idioma"),
            pl.col("gravedad_incibe"),
            pl.col("gravedad_num"),
            pl.col("tiene_cwe"),
            pl.col("tiene_referencias"),
            pl.col("tiene_descripcion"),
        ])
        base = nvd_df.join(incibe_extra, on="cve_id", how="left")
    elif nvd_df is not None:
        base = nvd_df
    elif incibe_df is not None:
        base = incibe_df.with_columns(
            pl.col("descripcion_es").alias("descripcion"),
        )
    else:
        return None

    if kev_df is not None:
        kev_sel = kev_df.select([
            "cve_id",
            pl.col("fabricante").alias("kev_fabricante"),
            pl.col("producto").alias("kev_producto"),
            pl.col("nombre").alias("kev_nombre"),
            pl.col("fecha_alta").alias("kev_fecha"),
            pl.col("accion_requerida").alias("kev_accion"),
            pl.col("fecha_limite").alias("kev_fecha_limite"),
            pl.col("ransomware").alias("kev_ransomware"),
        ])
        base = base.join(kev_sel, on="cve_id", how="left").with_columns(
            pl.col("kev_fecha").is_not_null().alias("en_kev")
        )
    else:
        base = base.with_columns(pl.lit(False).alias("en_kev"))

    if epss_df is not None:
        epss_sel = epss_df.select([
            "cve_id",
            pl.col("epss"),
            pl.col("percentil").alias("epss_percentil"),
            pl.col("fecha").alias("epss_fecha"),
        ])
        base = base.join(epss_sel, on="cve_id", how="left")

    if "cwe" in base.columns:
        if cwe_df is not None and "cwe_id" in cwe_df.columns:
            cwe_sel = cwe_df.select(
                "cwe_id", pl.col("nombre").alias("cwe_nombre")
            ).unique(subset=["cwe_id"], keep="last", maintain_order=True)
            cwe_nombres = (
                base.select("cve_id", pl.col("cwe").alias("cwe_id"))
                .explode("cwe_id")
                .drop_nulls()
                .join(cwe_sel, on="cwe_id", how="left")
                .group_by("cve_id", maintain_order=True)
                .agg(pl.col("cwe_nombre").drop_nulls().unique().alias("cwe_nombres"))
            )
            base = base.join(cwe_nombres, on="cve_id", how="left").with_columns(
                pl.col("cwe_nombres").fill_null(
                    pl.lit([], dtype=pl.List(pl.String))
                )
            )
        else:
            base = base.with_columns(
                pl.lit([], dtype=pl.List(pl.String)).alias("cwe_nombres")
            )

    # Columnas estables para el hash: todo menos el EPSS diario.
    cols_estables = [c for c in base.columns if not c.startswith("epss")]

    return base.with_columns(
        pl.struct(cols_estables).hash().cast(pl.String).alias("hash_contenido")
    )


def ejecutar_pipeline(
    dir_clean=None,
    dir_processed=None,
    dir_rechazados=None,
    hoy=None,
):
    """Ejecuta exploración, validación, integración y escritura a Parquet."""
    log = configurar_log()
    hoy = hoy or date.today()
    dir_clean = Path(dir_clean or (RAIZ / "data" / "clean"))
    dir_processed = Path(dir_processed or (RAIZ / "data" / "processed"))
    dir_rechazados = Path(dir_rechazados or (RAIZ / "data" / "rechazados"))
    dir_cve = dir_clean / "cve"

    informe = {
        "generado_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "fuentes": {},
        "salidas": [],
    }

    # 1) Avisos INCIBE
    corruptas = []
    df_avisos = cargar_incibe_avisos(dir_clean / "incibe_avisos.jsonl", corruptas)
    _registrar_corruptas(log, informe, "incibe_avisos", corruptas, dir_rechazados)
    if df_avisos is not None:
        validos, rechazados = validar_avisos(df_avisos, hoy=hoy)
        escribir_rechazados(
            rechazados, dir_rechazados / "procesamiento_incibe_avisos.jsonl", "incibe_avisos"
        )
        destino = dir_processed / "avisos.parquet"
        escribir_parquet_atomico(validos, destino)
        informe["fuentes"]["incibe_avisos"] |= {
            "exploracion": resumir_calidad(df_avisos, "incibe_avisos"),
            "validos": validos.height,
            "rechazados": rechazados.height,
            "motivos_rechazo": _contar_motivos(rechazados),
        }
        informe["salidas"].append(str(destino))

    # 2) Vulnerabilidades INCIBE
    corruptas = []
    df_incibe_vulns = cargar_incibe_vulnerabilidades(
        dir_clean / "incibe_vulnerabilidades.jsonl", corruptas
    )
    _registrar_corruptas(log, informe, "incibe_vulnerabilidades", corruptas, dir_rechazados)
    incibe_validas = None
    if df_incibe_vulns is not None:
        incibe_validas, rechazados = validar_cves(df_incibe_vulns, hoy=hoy)
        escribir_rechazados(
            rechazados,
            dir_rechazados / "procesamiento_incibe_vulnerabilidades.jsonl",
            "incibe_vulnerabilidades",
        )
        destino = dir_processed / "incibe_vulnerabilidades.parquet"
        escribir_parquet_atomico(incibe_validas, destino)
        informe["fuentes"]["incibe_vulnerabilidades"] |= {
            "exploracion": resumir_calidad(df_incibe_vulns, "incibe_vulnerabilidades"),
            "validos": incibe_validas.height,
            "rechazados": rechazados.height,
            "motivos_rechazo": _contar_motivos(rechazados),
        }
        informe["salidas"].append(str(destino))

    # 3) NVD (si existe en data/clean/cve/cve.parquet)
    # Lazy: scan_parquet + deduplicado dentro del plan y un solo collect en
    # streaming. Se materializa una vez porque la validación tiene que escribir
    # los rechazados fila a fila con su motivo.
    nvd_validos = None
    ruta_nvd = dir_cve / "cve.parquet"
    if ruta_nvd.exists():
        lf_nvd = pl.scan_parquet(ruta_nvd)
        if "modificado" in lf_nvd.collect_schema().names():
            lf_nvd = lf_nvd.sort("modificado", nulls_last=False, maintain_order=True)
        df_nvd = lf_nvd.unique(
            subset=["cve_id"], keep="last", maintain_order=True
        ).collect(engine="streaming")
        nvd_validos, rechazados = validar_cves(df_nvd, hoy=hoy)
        escribir_rechazados(
            rechazados, dir_rechazados / "procesamiento_nvd.jsonl", "nvd"
        )
        informe["fuentes"]["nvd"] = {
            "exploracion": resumir_calidad(df_nvd, "nvd"),
            "validos": nvd_validos.height,
            "rechazados": rechazados.height,
            "motivos_rechazo": _contar_motivos(rechazados),
        }

    # 4) Rangos CPE (si existe cve_cpe.parquet)
    ruta_cpe = dir_cve / "cve_cpe.parquet"
    # Es el conjunto más grande (millones de rangos): todo en lazy. El filtro
    # semi-join y la escritura van en streaming con sink_parquet, sin cargar
    # el fichero entero en memoria; la exploración solo materializa agregados.
    if ruta_cpe.exists():
        lf_cpe = pl.scan_parquet(ruta_cpe)
        # Misma calidad que el resto: formato de CVE y de CPE 2.3. Solo se
        # materializan las filas rechazadas (pocas), con su motivo.
        motivo_cpe = (
            pl.when(~pl.col("cve_id").cast(pl.String).str.contains(r"^CVE-\d{4}-\d{4,}$"))
            .then(pl.lit("id_invalido"))
            .when(~pl.col("criteria").cast(pl.String).str.starts_with("cpe:2.3:").fill_null(False))
            .then(pl.lit("cpe_invalido"))
            .otherwise(pl.lit(None, dtype=pl.String))
        )
        lf_cpe = lf_cpe.with_columns(motivo_cpe.fill_null(pl.lit(None, dtype=pl.String)).alias("motivo"))
        rechazados_cpe = lf_cpe.filter(pl.col("motivo").is_not_null()).collect(engine="streaming")
        escribir_rechazados(
            rechazados_cpe, dir_rechazados / "procesamiento_cve_cpe.jsonl", "cve_cpe"
        )
        lf_cpe = lf_cpe.filter(pl.col("motivo").is_null()).drop("motivo")
        if nvd_validos is not None:
            ids_validos = nvd_validos.select("cve_id").unique().lazy()
            lf_cpe = lf_cpe.join(ids_validos, on="cve_id", how="semi")
        destino_cpe = dir_processed / "cve_cpe.parquet"
        destino_cpe.parent.mkdir(parents=True, exist_ok=True)
        tmp_cpe = destino_cpe.with_suffix(".parquet.tmp")
        lf_cpe.sink_parquet(tmp_cpe, compression="zstd")
        tmp_cpe.replace(destino_cpe)
        exploracion_cpe = resumir_calidad_lazy(pl.scan_parquet(destino_cpe), "cve_cpe")
        informe["fuentes"]["cve_cpe"] = {
            "exploracion": exploracion_cpe,
            "validos": exploracion_cpe["filas"],
            "rechazados": rechazados_cpe.height,
            "motivos_rechazo": _contar_motivos(rechazados_cpe),
        }
        informe["salidas"].append(str(destino_cpe))

    # 5) KEV
    kev_validos = None
    ruta_kev = dir_cve / "kev.parquet"
    if ruta_kev.exists():
        df_kev = deduplicar_por_clave(pl.read_parquet(ruta_kev), "cve_id", "fecha_alta")
        kev_validos, rechazados = validar_kev(df_kev, hoy=hoy)
        escribir_rechazados(
            rechazados, dir_rechazados / "procesamiento_kev.jsonl", "kev"
        )
        destino_kev = dir_processed / "kev.parquet"
        escribir_parquet_atomico(kev_validos, destino_kev)
        informe["fuentes"]["kev"] = {
            "exploracion": resumir_calidad(df_kev, "kev"),
            "validos": kev_validos.height,
            "rechazados": rechazados.height,
            "motivos_rechazo": _contar_motivos(rechazados),
        }
        informe["salidas"].append(str(destino_kev))

    # 6) EPSS
    epss_validos = None
    ruta_epss = dir_cve / "epss.parquet"
    if ruta_epss.exists():
        df_epss = deduplicar_por_clave(pl.read_parquet(ruta_epss), "cve_id", "fecha")
        epss_validos, rechazados = validar_epss(df_epss, hoy=hoy)
        escribir_rechazados(
            rechazados, dir_rechazados / "procesamiento_epss.jsonl", "epss"
        )
        destino_epss = dir_processed / "epss.parquet"
        escribir_parquet_atomico(epss_validos, destino_epss)
        informe["fuentes"]["epss"] = {
            "exploracion": resumir_calidad(df_epss, "epss"),
            "validos": epss_validos.height,
            "rechazados": rechazados.height,
            "motivos_rechazo": _contar_motivos(rechazados),
        }
        informe["salidas"].append(str(destino_epss))

    # 6b) Catálogo CWE
    cwe_validos = None
    ruta_cwe = dir_cve / "cwe.parquet"
    if ruta_cwe.exists():
        df_cwe = pl.read_parquet(ruta_cwe).unique(
            subset=["cwe_id"], keep="last", maintain_order=True
        )
        cwe_validos, rechazados = validar_cwe(df_cwe)
        escribir_rechazados(
            rechazados, dir_rechazados / "procesamiento_cwe.jsonl", "cwe"
        )
        destino_cwe = dir_processed / "cwe.parquet"
        escribir_parquet_atomico(cwe_validos, destino_cwe)
        informe["fuentes"]["cwe"] = {
            "exploracion": resumir_calidad(df_cwe, "cwe"),
            "validos": cwe_validos.height,
            "rechazados": rechazados.height,
            "motivos_rechazo": _contar_motivos(rechazados),
        }
        informe["salidas"].append(str(destino_cwe))

    # 7) Dataset integrado final de CVEs
    df_cves_final = integrar_cves(
        nvd_validos, incibe_validas, kev_validos, epss_validos, cwe_validos
    )
    if df_cves_final is not None:
        destino_cves = dir_processed / "cves.parquet"
        escribir_parquet_atomico(df_cves_final, destino_cves)
        informe["cves_final"] = resumir_calidad(df_cves_final, "cves_final")
        informe["salidas"].append(str(destino_cves))

    dir_processed.mkdir(parents=True, exist_ok=True)
    (dir_processed / "_informe.json").write_text(
        json.dumps(informe, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    log.info("pipeline completado salidas=%d", len(informe["salidas"]))
    return informe


def main():
    ap = argparse.ArgumentParser(
        description="Procesamiento, calidad e integración con Polars a data/processed/"
    )
    ap.add_argument("--dir-clean", help="Directorio de entrada (por defecto data/clean)")
    ap.add_argument(
        "--dir-processed", help="Directorio de salida (por defecto data/processed)"
    )
    ap.add_argument(
        "--dir-rechazados", help="Directorio de rechazados (por defecto data/rechazados)"
    )
    args = ap.parse_args()
    ejecutar_pipeline(
        dir_clean=args.dir_clean,
        dir_processed=args.dir_processed,
        dir_rechazados=args.dir_rechazados,
    )


if __name__ == "__main__":
    main()
