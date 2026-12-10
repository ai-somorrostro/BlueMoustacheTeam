"""Pruebas del agente RAG sin GPU, Elasticsearch ni PostgreSQL (todo simulado)."""
import json

import pytest

from rag.agente import (
    ABSTENCION,
    ArgumentoInvalido,
    Herramientas,
    filtro_activo,
    ordenar_prioridad,
    recoger_fuentes,
    responder,
    validar_cve,
    validar_limite,
    validar_texto,
)


# --------------------------------------------------------------- dobles ---
class _Col:
    def __init__(self, name):
        self.name = name


class _Cursor:
    def __init__(self, conn):
        self.conn = conn
        self.description = []
        self._filas = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, sql, params=()):
        self.conn.consultas.append((sql, params))
        columnas, filas = self.conn.respuesta
        self.description = [_Col(c) for c in columnas]
        self._filas = filas

    def fetchall(self):
        return self._filas


class _PG:
    def __init__(self, columnas=(), filas=()):
        self.respuesta = (list(columnas), list(filas))
        self.consultas = []

    def cursor(self):
        return _Cursor(self)


class _ES:
    def __init__(self, docs):
        self.docs = docs
        self.peticiones = []

    def pedir(self, metodo, ruta, json=None, **_):
        self.peticiones.append((metodo, ruta, json))
        q = json["query"]
        ids = q["terms"]["cve_id"] if "terms" in q else [q["term"]["cve_id"]]
        return {"hits": {"hits": [{"_source": d} for d in self.docs if d["cve_id"] in ids]}}


DOCS = [
    {"cve_id": "CVE-2021-40438", "cvss_v31_puntuacion": 9.0, "epss": 0.94, "en_kev": True,
     "url_incibe": "https://www.incibe.es/incibe-cert/alerta-temprana/vulnerabilidades/cve-2021-40438",
     "descripcion": "mod_proxy SSRF", "kev_nombre": "Apache HTTP Server-Side Request Forgery (SSRF)"},
    {"cve_id": "CVE-2011-2523", "cvss_v31_puntuacion": 9.8, "epss": 0.90, "en_kev": False},
    {"cve_id": "CVE-2008-5161", "cvss_v2_puntuacion": 2.6, "epss": 0.01, "en_kev": False},
]

COLS = ["ip", "nombre", "criticidad", "puerto", "producto", "version", "cve_id", "metodo", "en_kev"]
FILAS = [
    ("172.30.0.12", "srv-legacy-01", "media", 21, "vsftpd", "2.3.4", "CVE-2011-2523", "cpe_exacto", False),
    ("172.30.0.12", "srv-legacy-01", "media", 22, "OpenSSH", "4.7p1", "CVE-2008-5161", "rango_version", False),
    ("172.30.0.10", "intranet-rrhh", "alta", 80, "Apache httpd", "2.4.25", "CVE-2021-40438", "rango_version", True),
]


# ----------------------------------------------------------- validación ---
def test_validar_cve_y_rechazos():
    assert validar_cve(" cve-2021-40438 ") == "CVE-2021-40438"
    for malo in ("CVE-21-1", "1' OR '1'='1", "", None, "CVE-2021-40438; DROP TABLE coincidencias"):
        with pytest.raises(ArgumentoInvalido):
            validar_cve(malo)


def test_validar_texto_y_limite():
    assert validar_texto("Apache httpd", "producto") == "Apache httpd"
    with pytest.raises(ArgumentoInvalido):
        validar_texto("x' ; DELETE FROM activos; --", "producto")
    with pytest.raises(ArgumentoInvalido):
        validar_texto("a" * 65, "producto")
    assert validar_limite(None) == 10
    assert validar_limite(500) == 30
    assert validar_limite(-3) == 1
    assert validar_limite("muchos") == 10


def test_filtro_activo_solo_ips_del_laboratorio():
    assert filtro_activo("172.30.0.12") == ("host(a.ip) = %s", "172.30.0.12")
    assert filtro_activo("srv-legacy") == ("a.nombre ILIKE %s", "%srv-legacy%")
    with pytest.raises(ArgumentoInvalido):
        filtro_activo("8.8.8.8")


# --------------------------------------------------------- herramientas ---
def test_consultar_afectados_sql_parametrizado_y_orden_kev_primero():
    pg = _PG(COLS, FILAS)
    h = Herramientas(pg, _ES(DOCS))
    r = h.consultar_afectados(producto="Apache", activo="172.30.0.10", solo_kev=True, limite=2)
    sql, params = pg.consultas[0]
    assert "%s" in sql and "Apache" not in sql and "172.30.0.10" not in sql   # nada interpolado
    assert params == ("%Apache%", "172.30.0.10")
    assert r["total"] == 3 and r["mostradas"] == 2
    assert r["filas"][0]["cve_id"] == "CVE-2021-40438"            # KEV primero
    assert r["filas"][0]["fuente"].startswith("https://www.incibe.es/")
    assert r["filas"][1]["cve_id"] == "CVE-2011-2523"             # luego mayor EPSS


def test_consultar_afectados_cve_sin_coincidencias_lo_dice():
    h = Herramientas(_PG(COLS, []), _ES(DOCS))
    r = h.consultar_afectados(cve_id="CVE-2099-0001")
    assert r["total"] == 0 and "no se pueden comprobar" in r["nota"]


def test_priorizar_kev_luego_epss_y_explica_criterio():
    h = Herramientas(_PG(COLS, FILAS), _ES(DOCS))
    r = h.priorizar()
    orden = [(s["producto"], s["puerto"]) for s in r["servicios"]]
    assert orden == [("Apache httpd", 80), ("vsftpd", 21), ("OpenSSH", 22)]
    assert r["servicios"][0]["cves_kev"] == ["CVE-2021-40438"]
    assert "KEV" in r["criterio"]


def test_ordenar_prioridad_criticidad_desempata():
    base = {"cves_kev": [], "epss_max": 0.5, "cvss_max": 7.0}
    s = ordenar_prioridad([{**base, "criticidad": "media", "id": 1}, {**base, "criticidad": "critica", "id": 2}])
    assert [x["id"] for x in s] == [2, 1]


def test_detalle_cve_encontrado_y_no_encontrado():
    h = Herramientas(_PG(), _ES(DOCS))
    d = h.detalle_cve("CVE-2021-40438")
    assert d["en_kev"] and d["cvss"] == 9.0 and d["cvss_version"] == "CVSS 3.1"
    assert d["url_nvd"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-40438"
    assert h.detalle_cve("CVE-2099-0001") == {"cve_id": "CVE-2099-0001", "encontrado": False, "nota": ABSTENCION}


def test_ejecutar_devuelve_errores_al_modelo_sin_romper():
    h = Herramientas(_PG(), _ES(DOCS))
    assert "error" in h.ejecutar("borrar_tabla", {})
    assert "error" in h.ejecutar("detalle_cve", {"cve_id": "nada"})
    assert "error" in h.ejecutar("detalle_cve", {"cve_id": "CVE-2021-40438", "extra": 1})


def test_recoger_fuentes_solo_urls():
    obj = {"fuente": "coincidencias", "filas": [{"fuente": "https://a"}, {"url": "https://b", "texto": "http://no"}]}
    assert recoger_fuentes(obj) == ["https://a", "https://b"]


# --------------------------------------------------------------- bucle ---
class _LLM:
    """LLM falso: devuelve en orden los mensajes que se le den."""

    def __init__(self, mensajes):
        self.mensajes = list(mensajes)
        self.llamadas = []

    def __call__(self, mensajes, herramientas):
        self.llamadas.append((json.loads(json.dumps(mensajes)), herramientas))
        return self.mensajes.pop(0)


def _llamada(nombre, args, id_="c1"):
    return {"content": "", "tool_calls": [{"id": id_, "type": "function",
                                           "function": {"name": nombre, "arguments": json.dumps(args)}}]}


def test_responder_usa_herramienta_y_devuelve_fuentes():
    h = Herramientas(_PG(), _ES(DOCS))
    llm = _LLM([_llamada("detalle_cve", {"cve_id": "CVE-2021-40438"}),
                {"content": "Sí, está en KEV [https://nvd.nist.gov/vuln/detail/CVE-2021-40438]."}])
    r = responder("¿CVE-2021-40438 está en KEV?", llm, h)
    assert r["respuesta"].startswith("Sí")
    assert [p["herramienta"] for p in r["pasos"]] == ["detalle_cve"]
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-40438" in r["fuentes"]
    # el resultado de la herramienta vuelve al modelo como mensaje 'tool' con JSON
    ultimo = llm.llamadas[1][0][-1]
    assert ultimo["role"] == "tool" and json.loads(ultimo["content"])["en_kev"] is True


def test_responder_limita_pasos_y_la_ultima_ronda_va_sin_herramientas():
    h = Herramientas(_PG(), _ES(DOCS))
    bucle = [_llamada("detalle_cve", {"cve_id": "CVE-2021-40438"}, f"c{i}") for i in range(2)]
    llm = _LLM(bucle + [{"content": "Resumen final."}])
    r = responder("pregunta", llm, h, max_pasos=3)
    assert r["respuesta"] == "Resumen final."
    assert llm.llamadas[-1][1] is None            # en la última ronda no se ofrecen herramientas


def test_responder_argumentos_mal_formados_no_rompen():
    h = Herramientas(_PG(), _ES(DOCS))
    roto = {"content": "", "tool_calls": [{"id": "x", "function": {"name": "detalle_cve", "arguments": "{no json"}}]}
    llm = _LLM([roto, {"content": ABSTENCION}])
    r = responder("pregunta", llm, h)
    assert r["respuesta"] == ABSTENCION
    assert json.loads(llm.llamadas[1][0][-1]["content"]) == {"error": "argumentos JSON mal formados"}


def test_ver_inventario_explica_servicios_no_comprobables():
    cols = ["ip", "nombre", "criticidad", "entorno", "puerto", "producto", "version_raw", "estado_version", "cves", "kev"]
    filas = [("172.30.0.11", "tienda-online", "critica", "produccion", 3000, None, None, "no_reconocido", 0, 0)]
    pg = _PG(cols, filas)
    r = Herramientas(pg, _ES(DOCS)).ver_inventario("tienda-online")
    servicio = r["activos"][0]["servicios"][0]
    assert servicio["puerto"] == 3000 and servicio["comprobable"] is False
    assert "revisar a mano" in servicio["explicacion"]
    assert pg.consultas[0][1] == ("%tienda-online%",)


def test_con_cve_concreto_se_ignora_solo_kev():
    pg = _PG(COLS, [])
    Herramientas(pg, _ES(DOCS)).consultar_afectados(cve_id="CVE-2011-2523", solo_kev=True)
    sql, params = pg.consultas[0]
    assert "en_kev" not in sql.split("WHERE", 1)[1].split("ORDER BY")[0]
    assert params == ("CVE-2011-2523",)


def test_rol_restringido_solo_ofrece_sus_herramientas_y_lo_dice_en_el_prompt():
    h = Herramientas(_PG(), _ES(DOCS))
    llm = _LLM([{"content": "Tu rol no tiene acceso al inventario."}])
    responder("¿Qué máquinas tenemos?", llm, h, permitidas={"detalle_cve", "buscar_documentacion"}, rol="invitado")
    mensajes, ofrecidas = llm.llamadas[0]
    assert {x["function"]["name"] for x in ofrecidas} == {"detalle_cve", "buscar_documentacion"}
    assert "invitado" in mensajes[0]["content"] and "no tiene acceso" in mensajes[0]["content"]


def test_rol_restringido_no_ejecuta_una_herramienta_inventada_por_el_modelo():
    h = Herramientas(_PG(), _ES(DOCS))
    llm = _LLM([_llamada("ver_inventario", {}), {"content": "No puedo."}])
    r = responder("dame el inventario", llm, h, permitidas={"detalle_cve"}, rol="invitado")
    assert r["pasos"][0]["error"] == "el rol del usuario no permite usar ver_inventario"
    assert json.loads(llm.llamadas[1][0][-1]["content"])["error"].startswith("el rol")


def test_json_mal_formado_queda_en_la_traza():
    """Revisión de Diego (#31): el intento fallido no puede desaparecer del historial."""
    h = Herramientas(_PG(), _ES(DOCS))
    llm = _LLM([{"content": None, "tool_calls": [{"id": "x", "type": "function",
                 "function": {"name": "detalle_cve", "arguments": "{no es json"}}]},
                {"content": "No he podido consultarlo."}])
    r = responder("detalle de CVE-2021-40438", llm, h)
    assert r["pasos"] == [{"paso": 1, "herramienta": "detalle_cve", "argumentos": {}, "ms": 0,
                           "error": "argumentos JSON mal formados"}]
