"""Pruebas unitarias de configuración y utilidades base de PostgreSQL."""
import polars as pl
import pytest

from postgres.config import ConfigPostgres
from postgres.db import (
    aplicar_tablas_base,
    extraer_bloque_tablas_estructura,
    leer_hashes_publicados,
    registrar_cves_publicados,
    sembrar_cves_publicados,
)


class _CursorFalso:
    def __init__(self, filas=None):
        self.consultas = []
        self.lotes = []
        self._filas = list(filas or [])

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def execute(self, sql, params=None):
        self.consultas.append((sql, params))

    def executemany(self, sql, seq):
        self.lotes.append((sql, list(seq)))

    def fetchall(self):
        return list(self._filas)


class _ConexionFalsa:
    def __init__(self, filas=None):
        self.cur = _CursorFalso(filas=filas)
        self.commits = 0

    def cursor(self):
        return self.cur

    def commit(self):
        self.commits += 1


def test_config_postgres_desde_env_y_oculta_password(monkeypatch, tmp_path):
    for var in ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(var, raising=False)

    env_file = tmp_path / "postgres-ingesta.env"
    env_file.write_text(
        "\n".join([
            "PGHOST=127.0.0.1",
            "PGPORT=5432",
            "PGDATABASE=vigilante",
            "PGUSER=bmt_ingesta",
            "PGPASSWORD=secreto-pg",
        ]),
        encoding="utf-8",
    )

    cfg = ConfigPostgres.desde_entorno(ruta_env=env_file)
    assert "secreto-pg" not in repr(cfg)
    assert "password=" not in repr(cfg)
    assert cfg.parametros_conexion() == {
        "host": "127.0.0.1",
        "port": 5432,
        "dbname": "vigilante",
        "user": "bmt_ingesta",
        "password": "secreto-pg",
    }


def test_config_postgres_falla_si_falta_password(monkeypatch, tmp_path):
    monkeypatch.setenv("PGUSER", "bmt_ingesta")
    monkeypatch.setenv("PGDATABASE", "vigilante")
    monkeypatch.setenv("PGPASSWORD", "")
    cfg = ConfigPostgres.desde_entorno(ruta_env=tmp_path / "no.env")
    with pytest.raises(ValueError, match="PGPASSWORD"):
        cfg.parametros_conexion()


def test_extraer_bloque_tablas_estructura():
    bloque = extraer_bloque_tablas_estructura()
    assert "CREATE TABLE IF NOT EXISTS activos" in bloque
    assert "CREATE TABLE IF NOT EXISTS inventario" in bloque
    assert "CREATE TABLE IF NOT EXISTS cves_publicados" in bloque
    assert "CREATE TABLE IF NOT EXISTS coincidencias" in bloque
    assert "CREATE TABLE IF NOT EXISTS alertas_kev" in bloque
    assert "idx_inventario_cpe23_gin" in bloque
    assert "idx_coincidencias_en_kev" in bloque
    assert "idx_alertas_kev_detectada" in bloque
    assert "chk_coincidencias_cve_id" in bloque
    assert "chk_alertas_kev_cve_id" in bloque
    assert "^CVE-[0-9]{4}-[0-9]{4,}$" in bloque
    assert "CREATE ROLE" not in bloque

    conn = _ConexionFalsa()
    aplicar_tablas_base(conn)
    assert len(conn.cur.consultas) == 1
    assert conn.commits == 1


def test_sembrar_y_leer_hashes_cves_publicados(tmp_path):
    parquet = tmp_path / "cves.parquet"
    pl.DataFrame({
        "cve_id": ["CVE-2026-0001", "CVE-2026-0002", None],
        "hash_contenido": ["h1", "h2", "h3"],
    }).write_parquet(parquet)

    conn = _ConexionFalsa(filas=[("CVE-2026-0001", "h1"), ("CVE-2026-0002", "h2")])
    total = sembrar_cves_publicados(conn, ruta_parquet=parquet, tamano_lote=1)
    assert total == 2
    assert conn.commits == 1
    insertados = [par for _sql, lote in conn.cur.lotes for par in lote]
    assert insertados == [("CVE-2026-0001", "h1"), ("CVE-2026-0002", "h2")]

    assert registrar_cves_publicados(conn, [("", "x"), ("CVE-2026-0003", "h3")]) == 1
    assert leer_hashes_publicados(conn) == {
        "CVE-2026-0001": "h1",
        "CVE-2026-0002": "h2",
    }
