"""Pruebas unitarias de alertas KEV y consultas operativas en PostgreSQL."""
import pytest

from postgres.consultas import (
    generar_alertas_kev,
    listar_activos_no_registrados,
    listar_alertas_kev,
    listar_servicios_indeterminados,
    resumen_operativo,
    resumir_exposicion_por_activo,
)


class _CursorSecuencia:
    def __init__(self, respuestas):
        self._respuestas = list(respuestas)
        self.ejecuciones = []
        self.description = None
        self._filas_actuales = []

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def execute(self, sql, params=None):
        self.ejecuciones.append((sql, params))
        if not self._respuestas:
            self.description = None
            self._filas_actuales = []
            return
        columnas, filas = self._respuestas.pop(0)
        self.description = [(c,) for c in columnas] if columnas else None
        self._filas_actuales = list(filas)

    def fetchall(self):
        return list(self._filas_actuales)

    def fetchone(self):
        return self._filas_actuales[0] if self._filas_actuales else None


class _ConexionSecuencia:
    def __init__(self, respuestas):
        self.cur = _CursorSecuencia(respuestas)
        self.commits = 0

    def cursor(self):
        return self.cur

    def commit(self):
        self.commits += 1


def test_generar_alertas_kev_es_idempotente_y_hace_commit():
    conn_1 = _ConexionSecuencia([
        (["cve_id", "ip", "detectada_at"], [("CVE-2021-40438", "172.30.0.10", "2026-12-09T08:00:00Z")]),
        (["count"], [(4,)]),
    ])
    res_1 = generar_alertas_kev(conn_1)
    assert res_1["total_nuevas"] == 1
    assert res_1["total_alertas"] == 4
    assert res_1["nuevas"][0]["cve_id"] == "CVE-2021-40438"
    assert "ON CONFLICT (cve_id, ip) DO NOTHING" in conn_1.cur.ejecuciones[0][0]
    assert conn_1.commits == 1

    conn_2 = _ConexionSecuencia([
        (["cve_id", "ip", "detectada_at"], []),
        (["count"], [(4,)]),
    ])
    res_2 = generar_alertas_kev(conn_2)
    assert res_2 == {"total_nuevas": 0, "total_alertas": 4, "nuevas": []}
    assert conn_2.commits == 1


def test_listar_alertas_kev_y_validar_limite():
    conn = _ConexionSecuencia([
        (
            ["cve_id", "ip", "detectada_at", "activo", "criticidad", "entorno", "estado", "puertos", "producto", "version", "metodo"],
            [
                ("CVE-2021-40438", "172.30.0.10", "2026-12-09", "intranet-rrhh", "alta", "produccion", "activa", [80], "Apache httpd", "2.4.25", "rango_version"),
                ("CVE-2019-0211", "172.30.0.10", "2026-12-08", "intranet-rrhh", "alta", "produccion", "resuelta", [], None, None, None),
            ],
        )
    ])
    filas = listar_alertas_kev(conn, limite=10)
    assert len(filas) == 2
    assert filas[0]["estado"] == "activa"
    assert filas[1]["estado"] == "resuelta"
    assert filas[1]["puertos"] == []
    sql, params = conn.cur.ejecuciones[0]
    assert "FILTER (WHERE c.puerto IS NOT NULL)" in sql
    assert "ELSE 'resuelta' END AS estado" in sql
    assert params == (10,)

    with pytest.raises(ValueError, match="limite"):
        listar_alertas_kev(conn, limite=0)


def test_consultas_operativas_y_resumen():
    conn = _ConexionSecuencia([
        (["cve_id", "ip"], [("CVE-2019-0211", "172.30.0.10")]),
        (["ip", "activo", "total_cves", "cves_kev"], [("172.30.0.10", "intranet-rrhh", 400, 3)]),
        (["ip", "hostname", "servicios_detectados", "ultimo_escaneo"], [("172.30.0.99", "desconocido", 1, "2026-12-09")]),
        (["escaneo_id", "ip", "puerto", "estado_version"], [("scan-1", "172.30.0.10", 22, "sin_version")]),
    ])
    res = resumen_operativo(conn, limite_alertas=25, escaneo_id="scan-1")
    assert len(res["alertas_kev"]) == 1
    assert res["exposicion_activos"][0]["cves_kev"] == 3
    assert res["activos_no_registrados"][0]["ip"] == "172.30.0.99"
    assert res["servicios_indeterminados"][0]["estado_version"] == "sin_version"
    assert conn.cur.ejecuciones[3][1] == ("scan-1", "scan-1")


def test_consultas_individuales_parametrizadas():
    conn = _ConexionSecuencia([
        (["ip", "total_cves"], [("172.30.0.11", 0)]),
        (["ip", "servicios_detectados"], []),
        (["escaneo_id", "estado_version"], [("scan-1", "no_reconocido")]),
    ])
    assert resumir_exposicion_por_activo(conn) == [{"ip": "172.30.0.11", "total_cves": 0}]
    assert listar_activos_no_registrados(conn) == []
    indet = listar_servicios_indeterminados(conn)
    assert indet == [{"escaneo_id": "scan-1", "estado_version": "no_reconocido"}]
    assert "MAX(fecha_escaneo) AS ultima" in conn.cur.ejecuciones[0][0]
    assert "MAX(fecha_escaneo) AS ultima" in conn.cur.ejecuciones[1][0]
    assert "MAX(fecha_escaneo) AS ultima" in conn.cur.ejecuciones[2][0]
    assert conn.cur.ejecuciones[2][1] == (None, None)
