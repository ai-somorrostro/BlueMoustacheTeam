"""Pruebas sin PostgreSQL real para la persistencia del verificador."""
from datetime import datetime, timezone
import uuid

import pytest

from postgres.config import ConfigPostgres
from postgres.explotabilidad import (
    consultar_ultima_suite,
    insertar_suite,
    validar_suite,
)


def _suite():
    suite_id = str(uuid.uuid4())
    comunes = {
        "suite_id": suite_id,
        "cve": "CVE-2021-44228",
        "motivo": "resultado de prueba",
        "solicitado_por": "u-1234abcd",
        "rol": "admin",
        "ts_inicio": "2026-12-16T10:00:00Z",
        "ts_fin": "2026-12-16T10:04:00Z",
        "duracion_ms": 120000,
        "version_escenario": "log4shell-v1",
        "digests": {"app": "sha256:" + "a" * 64},
        "estado_limpieza": "ok",
        "hash_traza": "b" * 64,
    }
    return [
        {**comunes, "run_id": str(uuid.uuid4()), "perfil_objetivo": "vulnerable",
         "veredicto": "explotable", "ref_evidencia": "a1b2c3d4e5f60718"},
        {**comunes, "run_id": str(uuid.uuid4()), "perfil_objetivo": "mitigado",
         "veredicto": "no_explotable_en_este_escenario", "ref_evidencia": None},
    ]


class _Cursor:
    def __init__(self, conn):
        self.conn = conn
        self.description = None
        self.resultado = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def executemany(self, sql, rows):
        self.conn.operacion = (sql, list(rows))

    def execute(self, sql, params):
        self.conn.operaciones.append((sql, params))
        if sql.lstrip().startswith("INSERT"):
            self.resultado = (1,) if params[0] in self.conn.insertar_ids else None
        else:
            self.resultado = None
            self.description = [
                type("Columna", (), {"name": nombre}) for nombre in self.conn.columnas
            ]

    def fetchall(self):
        return self.conn.existentes or self.conn.filas

    def fetchone(self):
        return self.resultado


class _Conn:
    def __init__(self, columnas=(), filas=(), insertar_ids=None, existentes=()):
        self.columnas = list(columnas)
        self.filas = list(filas)
        self.insertar_ids = set(insertar_ids) if insertar_ids is not None else set()
        self.existentes = list(existentes)
        self.operaciones = []

    @property
    def operacion(self):
        return self.operaciones[-1] if self.operaciones else None

    def cursor(self):
        return _Cursor(self)


def test_validar_suite_exige_los_dos_perfiles_y_completa_estado():
    filas = validar_suite(_suite(), cve_esperado="cve-2021-44228")
    assert {fila["perfil_objetivo"] for fila in filas} == {"vulnerable", "mitigado"}
    assert all(fila["estado_ejecucion"] == "completado" for fila in filas)


def test_validar_suite_rechaza_fila_de_otro_cve_y_perfil_duplicado():
    filas = _suite()
    filas[1]["cve"] = "CVE-2020-1234"
    with pytest.raises(ValueError, match="otro CVE|mismo CVE"):
        validar_suite(filas, cve_esperado="CVE-2021-44228")

    filas = _suite()
    filas[1]["perfil_objetivo"] = "vulnerable"
    with pytest.raises(ValueError, match="perfil vulnerable y otro mitigado"):
        validar_suite(filas)


def test_validar_suite_rechaza_roles_no_admin_y_veredictos_invalidos():
    filas = _suite()
    filas[0]["rol"] = "analista"
    with pytest.raises(ValueError, match="autorizada como admin"):
        validar_suite(filas)

    filas = _suite()
    filas[0]["veredicto"] = "seguro"
    with pytest.raises(ValueError, match="veredicto"):
        validar_suite(filas)


def test_insertar_suite_devuelve_el_numero_real_de_filas_insertadas():
    filas = _suite()
    conn = _Conn(insertar_ids=[fila["run_id"] for fila in filas])
    assert insertar_suite(conn, filas, cve_esperado="CVE-2021-44228") == 2
    sql, parametros = conn.operaciones[0]
    assert "ON CONFLICT (run_id) DO NOTHING" in sql and "RETURNING 1" in sql
    assert "%s::jsonb" in sql
    assert len(conn.operaciones) == 2
    assert parametros[0] == filas[0]["run_id"]
    assert '"app"' in parametros[13]


def test_insertar_suite_rechaza_conflicto_completo_sin_fingir_persistencia():
    filas = _suite()
    with pytest.raises(ValueError, match="no se insertó ninguna fila"):
        insertar_suite(_Conn(insertar_ids=[]), filas)


def test_insertar_suite_rechaza_conflicto_parcial():
    filas = _suite()
    conn = _Conn(insertar_ids=[filas[0]["run_id"]])
    with pytest.raises(ValueError, match="conflicto parcial"):
        insertar_suite(conn, filas)


def test_consultar_ultima_suite_parametriza_cve_y_serializa_fechas():
    columnas = ["run_id", "suite_id", "cve", "perfil_objetivo", "veredicto", "motivo",
                "estado_ejecucion", "solicitado_por", "rol", "ts_inicio", "ts_fin",
                "duracion_ms", "version_escenario", "digests", "ref_evidencia",
                "estado_limpieza", "hash_traza"]
    suite_id, run_id = uuid.uuid4(), uuid.uuid4()
    ahora = datetime(2026, 12, 16, tzinfo=timezone.utc)
    fila = (run_id, suite_id, "CVE-2021-44228", "vulnerable", "explotable", "motivo",
            "completado", "u-1234abcd", "admin", ahora, ahora, 10, "log4shell-v1",
            {"app": "sha256:abc"}, "evidencia", "ok", "c" * 64)
    conn = _Conn(columnas, [fila])
    resultado = consultar_ultima_suite(conn, "cve-2021-44228")
    sql, parametros = conn.operacion
    assert "ORDER BY ts_fin DESC" in sql
    assert "WHERE cve = %s" in sql and parametros == ("CVE-2021-44228", "CVE-2021-44228")
    assert resultado[0]["suite_id"] == str(suite_id)
    assert resultado[0]["ts_fin"].startswith("2026-12-16T00:00:00")


def test_config_postgres_aislada_no_sobrescribe_credenciales_del_proceso(tmp_path, monkeypatch):
    fichero = tmp_path / "postgres-explotabilidad.env"
    fichero.write_text(
        "PGHOST=10.0.0.8\nPGPORT=5433\nPGDATABASE=vigilante\n"
        "PGUSER=bmt_explotabilidad\nPGPASSWORD=secreto\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PGUSER", "bmt_api")
    monkeypatch.setenv("PGPASSWORD", "solo-lectura")
    config = ConfigPostgres.desde_fichero_aislado(fichero)
    assert config.user == "bmt_explotabilidad"
    assert config.password == "secreto"
    assert config.parametros_conexion()["dbname"] == "vigilante"
    assert __import__("os").environ["PGUSER"] == "bmt_api"
