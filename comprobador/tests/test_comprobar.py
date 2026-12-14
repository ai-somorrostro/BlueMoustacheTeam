"""Pruebas del comprobador de versiones (sin red, sin Elasticsearch y sin PostgreSQL)."""
import pytest

from comprobador.comprobar import (
    comparar_versiones,
    comprobar_servicio,
    en_rango,
    evaluar_rango,
    fabricantes_para,
    guardar,
    unir_por_cve,
    quitar_condicionadas,
    Coincidencia,
)


def _rango(criteria, **kw):
    base = {"cve_id": "CVE-2011-2523", "criteria": criteria, "vulnerable": True, "negado": False}
    base.update(kw)
    return base


@pytest.mark.parametrize("a,b,esperado", [
    ("2.4.25", "2.4.25", 0),
    ("2.4.9", "2.4.25", -1),      # números como números, no como texto
    ("2.4.25", "2.4.3", 1),
    ("5.0.51a", "5.0.51", 1),     # la letra final es posterior
    ("4.7p1", "4.7", 1),
    ("4.7p1", "7.4", -1),
    ("4.7.1", "4.7p1", 1),        # número > letra en la misma posición
    ("1.3.1", "1.3.1rc2", -1),    # limitación documentada: no entiende pre-releases
])
def test_comparar_versiones(a, b, esperado):
    assert comparar_versiones(a, b) == esperado


def test_en_rango_limites_incluidos_y_excluidos():
    assert en_rango("2.2.8", {"inicio_incluido": "2.2.0", "fin_excluido": "2.2.15"})
    assert not en_rango("2.2.15", {"inicio_incluido": "2.2.0", "fin_excluido": "2.2.15"})
    assert en_rango("2.2.15", {"fin_incluido": "2.2.15"})
    assert not en_rango("2.2.0", {"inicio_excluido": "2.2.0"})
    assert not en_rango("2.2.8", {})  # sin límites no se afirma nada


def test_evaluar_rango_exacto_rango_y_descartes():
    assert evaluar_rango("2.3.4", _rango("cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*")) == "cpe_exacto"
    assert evaluar_rango("2.3.5", _rango("cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*")) is None
    # El NVD separa versión y update: openssh:4.7:p1
    assert evaluar_rango("4.7p1", _rango("cpe:2.3:a:openbsd:openssh:4.7:p1:*:*:*:*:*:*")) == "cpe_exacto"
    assert evaluar_rango("4.7p1", _rango("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", fin_excluido="7.4")) == "rango_version"
    assert evaluar_rango("7.4", _rango("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", fin_excluido="7.4")) is None
    # "*" sin límites no dice qué versiones: no cuenta
    assert evaluar_rango("4.7p1", _rango("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*")) is None
    # no vulnerable o negado: no cuenta
    assert evaluar_rango("2.3.4", _rango("cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*", vulnerable=False)) is None
    assert evaluar_rango("2.3.4", _rango("cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*", negado=True)) is None
    # "-" significa "sin versión" en CPE
    assert evaluar_rango("2.3.4", _rango("cpe:2.3:a:vsftpd_project:vsftpd:-:*:*:*:*:*:*:*")) is None


def test_comprobar_servicio_un_cve_una_vez_y_gana_exacto():
    servicio = {"ip": "172.30.0.12", "puerto": 22, "producto": "OpenSSH", "version": "4.7p1"}
    rangos = [
        _rango("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", cve_id="CVE-2008-5161", fin_incluido="5.1"),
        _rango("cpe:2.3:a:openbsd:openssh:4.7:p1:*:*:*:*:*:*", cve_id="CVE-2008-5161"),
        _rango("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", cve_id="cve-2016-0777", fin_excluido="7.1"),
        _rango("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", cve_id="CVE-2023-38408", inicio_incluido="5.5", fin_excluido="9.3"),
    ]
    resultado = {c.cve_id: c.metodo for c in comprobar_servicio(servicio, rangos)}
    assert all(c.configs for c in comprobar_servicio(servicio, rangos))
    assert resultado == {"CVE-2008-5161": "cpe_exacto", "CVE-2016-0777": "rango_version"}


def test_alias_de_fabricante():
    assert fabricantes_para("vsftpd", "vsftpd") == ["beasts", "vsftpd", "vsftpd_project"]
    assert fabricantes_para("mysql", "mysql") == ["mysql", "oracle"]
    assert fabricantes_para("apache", "http_server") == ["apache"]


class _Cursor:
    def __init__(self):
        self.sql = []
        self.sentencias = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, sql, params=None):
        self.sql.append((sql.split()[0], params))
        self.sentencias.append(" ".join(sql.split()))

    def executemany(self, sql, filas):
        self.sql.append((sql.split()[0], list(filas)))


class _Conn:
    def __init__(self):
        self.cur = _Cursor()
        self.commits = 0

    def cursor(self):
        return self.cur

    def commit(self):
        self.commits += 1


def test_guardar_vacia_la_tabla_entera_e_inserta_en_una_transaccion():
    """Revisión de Diego y Sendoa: un puerto cerrado o un servicio sin versión no deja filas viejas."""
    conn = _Conn()
    coincidencias = [Coincidencia("172.30.0.12", 21, "vsftpd", "2.3.4", "CVE-2011-2523", "cpe_exacto", True)]
    guardar(conn, coincidencias)
    assert [a for a, _ in conn.cur.sql] == ["DELETE", "INSERT"]
    assert conn.cur.sentencias[0] == "DELETE FROM coincidencias"  # sin WHERE: foto completa
    assert conn.cur.sql[1][1] == [("172.30.0.12", 21, "vsftpd", "2.3.4", "CVE-2011-2523", "cpe_exacto", True)]
    assert conn.commits == 1


def test_guardar_sin_coincidencias_deja_la_tabla_vacia():
    conn = _Conn()
    guardar(conn, [])
    assert [a for a, _ in conn.cur.sql] == ["DELETE", "INSERT"] and conn.cur.sql[1][1] == []


def test_unir_por_cve_gana_exacto_aunque_llegue_despues():
    """Revisión de Sendoa: con dos CPE del mismo servicio, el orden ya no decide el método."""
    a = Coincidencia("172.30.0.12", 3306, "MySQL", "5.0.51a", "CVE-2009-4019", "rango_version", configs=frozenset({0}))
    b = Coincidencia("172.30.0.12", 3306, "MySQL", "5.0.51a", "CVE-2009-4019", "cpe_exacto", configs=frozenset({1}))
    c = Coincidencia("172.30.0.12", 3306, "MySQL", "5.0.51a", "CVE-2008-0001", "rango_version", configs=frozenset({0}))
    [u1, u2] = unir_por_cve([a, c, b])
    assert (u1.cve_id, u1.metodo) == ("CVE-2008-0001", "rango_version")
    assert (u2.cve_id, u2.metodo, u2.configs) == ("CVE-2009-4019", "cpe_exacto", frozenset({0, 1}))


def test_quitar_condicionadas_por_plataforma():
    """CVE-2026-123158: OpenSSH < 10.6 solo en Alpine Linux (config 1 con plataforma) -> fuera.
    Si además coincide por otra configuración sin plataforma, se queda."""
    solo_alpine = Coincidencia("172.30.0.12", 22, "OpenSSH", "4.7p1", "CVE-2026-123158", "rango_version",
                               configs=frozenset({1}))
    tambien_sin = Coincidencia("172.30.0.12", 22, "OpenSSH", "4.7p1", "CVE-2016-0777", "rango_version",
                               configs=frozenset({0, 1}))
    con_plataforma = {("CVE-2026-123158", 1), ("CVE-2016-0777", 1)}
    quedan, fuera = quitar_condicionadas([solo_alpine, tambien_sin], con_plataforma)
    assert [c.cve_id for c in quedan] == ["CVE-2016-0777"]
    assert [c.cve_id for c in fuera] == ["CVE-2026-123158"]
