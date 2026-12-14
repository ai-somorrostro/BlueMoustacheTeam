"""Conexión, inicialización de tablas y control incremental en PostgreSQL."""
import argparse
from datetime import date, datetime
import hashlib
import json
import logging
from pathlib import Path

import polars as pl

from mensajeria.config import RAIZ
from postgres.config import ConfigPostgres

log = logging.getLogger("postgres.db")

RUTA_ESTRUCTURA_SQL = RAIZ / "infra" / "postgres" / "sql" / "estructura.sql"
RUTA_CVES_VALIDADOS_SQL = Path(__file__).resolve().parent / "sql" / "001_cves_validados.sql"
RUTA_CVES_PARQUET = RAIZ / "data" / "processed" / "cves.parquet"


def conectar(cfg=None):
    """Abre una conexión a PostgreSQL usando `ConfigPostgres`."""
    import psycopg

    config = cfg or ConfigPostgres.desde_entorno()
    return psycopg.connect(**config.parametros_conexion())


def extraer_bloque_tablas_estructura(ruta_sql=None):
    """Extrae las sentencias de creación de tablas/índices de `estructura.sql`."""
    ruta = Path(ruta_sql or RUTA_ESTRUCTURA_SQL)
    texto = ruta.read_text(encoding="utf-8")
    inicio = "SET ROLE bmt_ingesta;"
    fin = "RESET ROLE;"
    if inicio not in texto or fin not in texto:
        raise ValueError(
            f"No se encontró el bloque `{inicio} ... {fin}` en {ruta}."
        )
    return texto.split(inicio, 1)[1].split(fin, 1)[0].strip()


def aplicar_tablas_base(conn, ruta_sql=None):
    """Aplica las tablas e índices de ingesta de forma idempotente."""
    bloque = extraer_bloque_tablas_estructura(ruta_sql=ruta_sql)
    bloque_cves_validados = RUTA_CVES_VALIDADOS_SQL.read_text(encoding="utf-8")
    with conn.cursor() as cur:
        cur.execute(bloque)
        cur.execute(bloque_cves_validados)
    conn.commit()


def _json_canonico(valor):
    """Serializa valores de Polars de forma estable para calcular el hash del mensaje."""
    if isinstance(valor, (date, datetime)):
        return valor.isoformat()
    raise TypeError(f"Tipo no serializable en el contenido CVE: {type(valor).__name__}")


def persistir_cves_validados(conn, topic, df):
    """Guarda un lote ya validado por Polars; confirma PostgreSQL antes del offset Kafka."""
    if df.is_empty():
        return 0

    sql = """
        INSERT INTO cves_validados (
            cve_id, topic, contenido, hash_contenido, gravedad_num, epss, modificado
        )
        VALUES (%s, %s, %s::jsonb, %s, %s, %s, %s)
        ON CONFLICT (cve_id) DO UPDATE
        SET topic = EXCLUDED.topic,
            contenido = EXCLUDED.contenido,
            hash_contenido = EXCLUDED.hash_contenido,
            gravedad_num = EXCLUDED.gravedad_num,
            epss = EXCLUDED.epss,
            modificado = EXCLUDED.modificado,
            validado_at = now()
        WHERE cves_validados.hash_contenido <> EXCLUDED.hash_contenido
    """
    registros = []
    for fila in df.to_dicts():
        cve_id = fila.get("cve_id")
        if not isinstance(cve_id, str) or not cve_id.strip():
            raise ValueError("El lote validado contiene un cve_id vacío o inválido.")
        contenido = json.dumps(
            fila,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
            default=_json_canonico,
        )
        hash_contenido = hashlib.sha256(contenido.encode("utf-8")).hexdigest()
        registros.append((
            cve_id,
            topic,
            contenido,
            hash_contenido,
            fila.get("gravedad_num"),
            fila.get("epss"),
            fila.get("modificado"),
        ))

    try:
        with conn.cursor() as cur:
            cur.executemany(sql, registros)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return len(registros)


def leer_hashes_publicados(conn):
    """Devuelve `{cve_id: hash_contenido}` desde la tabla `cves_publicados`."""
    with conn.cursor() as cur:
        cur.execute("SELECT cve_id, hash_contenido FROM cves_publicados")
        return {cve_id: hash_val for cve_id, hash_val in cur.fetchall()}


def registrar_cves_publicados(conn, pares, tamano_lote=5000):
    """Inserta o actualiza en lote el estado de publicación incremental en Kafka."""
    sql = """
        INSERT INTO cves_publicados (cve_id, hash_contenido, publicado_at)
        VALUES (%s, %s, now())
        ON CONFLICT (cve_id) DO UPDATE
        SET hash_contenido = EXCLUDED.hash_contenido,
            publicado_at = now()
        WHERE cves_publicados.hash_contenido IS DISTINCT FROM EXCLUDED.hash_contenido
    """
    lote = []
    total = 0
    with conn.cursor() as cur:
        for cve_id, hash_contenido in pares:
            if not cve_id or not hash_contenido:
                continue
            lote.append((cve_id, hash_contenido))
            if len(lote) >= tamano_lote:
                cur.executemany(sql, lote)
                total += len(lote)
                lote.clear()
        if lote:
            cur.executemany(sql, lote)
            total += len(lote)
    return total


def sembrar_cves_publicados(conn, ruta_parquet=None, tamano_lote=10000):
    """Siembra `cves_publicados` con los hashes actuales de `cves.parquet`."""
    ruta = Path(ruta_parquet or RUTA_CVES_PARQUET)
    if not ruta.is_file():
        raise FileNotFoundError(f"No existe el fichero Parquet de CVEs: {ruta}")

    lf = pl.scan_parquet(ruta).select(["cve_id", "hash_contenido"])
    offset = 0
    total = 0
    while True:
        lote = lf.slice(offset, tamano_lote).collect()
        if lote.is_empty():
            break
        pares = [
            (cve_id, hash_val)
            for cve_id, hash_val in lote.iter_rows()
            if isinstance(cve_id, str)
            and cve_id.strip()
            and isinstance(hash_val, str)
            and hash_val.strip()
        ]
        total += registrar_cves_publicados(conn, pares, tamano_lote=tamano_lote)
        offset += lote.height
        if lote.height < tamano_lote:
            break
    conn.commit()
    return total


def main():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    ap = argparse.ArgumentParser(description="Utilidades base de PostgreSQL.")
    ap.add_argument(
        "--crear-tablas-base",
        action="store_true",
        help="Crea de forma idempotente las tablas iniciales de estructura.sql",
    )
    ap.add_argument(
        "--sembrar-cves",
        action="store_true",
        help="Siembra cves_publicados desde data/processed/cves.parquet",
    )
    ap.add_argument("--parquet", default=None, help="Ruta alternativa a cves.parquet")
    args = ap.parse_args()

    if not args.crear_tablas_base and not args.sembrar_cves:
        ap.error("Indica --crear-tablas-base y/o --sembrar-cves")

    with conectar() as conn:
        if args.crear_tablas_base:
            aplicar_tablas_base(conn)
            log.info("Tablas base aplicadas en PostgreSQL.")
        if args.sembrar_cves:
            total = sembrar_cves_publicados(conn, ruta_parquet=args.parquet)
            log.info("Sembrados/verificados %d CVEs en cves_publicados.", total)


if __name__ == "__main__":
    main()
