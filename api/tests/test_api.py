"""Tests de la API con servicios falsos (sin ES, PostgreSQL ni vLLM): auth, roles, validación e historial."""
import json
import os
import stat

import pytest
import requests
from fastapi.testclient import TestClient

from api.crear_token import main as crear_token
from api.historial import documento, estado_de, evento_conversacion
from api.main import Servicios, crear_app
from api.seguridad import ROLES, Usuario, autenticar, cargar_usuarios, huella
from rag.agente import Herramientas
from rag.tests.test_agente import DOCS, _ES, _PG, _llamada

TOKENS = {"invitado": "tok-invitado", "analista": "tok-analista", "admin": "tok-admin"}
USUARIOS = {huella(t): Usuario(f"u-0000000{i}", rol) for i, (rol, t) in enumerate(TOKENS.items())}


class _LLMGuion:
    def __init__(self, guion):
        self.guion, self.vistas = list(guion), []

    def __call__(self, mensajes, herramientas):
        self.vistas.append(herramientas)
        return self.guion.pop(0)


class _Historial:
    def __init__(self, falla=False):
        self.docs, self.falla, self.lecturas, self.ev = [], falla, [], []

    def guardar(self, doc):
        if self.falla:
            raise RuntimeError("ES caído")
        self.docs.append(doc)

    def leer(self, **kw):
        self.lecturas.append(kw)
        return [d for d in self.docs if kw["usuario_id"] in (None, d["usuario_id"])
                and kw.get("conversation_id") in (None, d["conversation_id"])][: kw["limite"]]

    def registrar_evento(self, doc):
        if self.falla:
            raise RuntimeError("ES caído")
        self.ev.append(doc)

    def eventos(self, *, usuario_id):
        return [e for e in self.ev if e["usuario_id"] == usuario_id]


def cliente(guion=None, historial=None, comprobaciones=None, llm=None):
    pg_abiertas = []

    def crear_herramientas():
        pg = _PG()
        pg.close = lambda: pg_abiertas.remove(pg)
        pg_abiertas.append(pg)
        return Herramientas(pg, _ES(DOCS))

    s = Servicios(USUARIOS, crear_herramientas, llm or _LLMGuion(guion or [{"content": "hola"}]),
                  historial or _Historial(), comprobaciones or {"elasticsearch": lambda: None})
    c = TestClient(crear_app(s))
    c.pg_abiertas, c.servicios = pg_abiertas, s
    return c


def cab(rol):
    return {"Authorization": f"Bearer {TOKENS[rol]}"}


def test_sin_token_o_token_malo_401():
    c = cliente()
    assert c.post("/preguntar", json={"pregunta": "hola hola"}).status_code == 401
    r = c.get("/yo", headers={"Authorization": "Bearer otro"})
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"


def test_yo_dice_rol_y_herramientas():
    r = cliente().get("/yo", headers=cab("invitado")).json()
    assert r == {"usuario_id": "u-00000000", "rol": "invitado", "ve_todo_el_historial": False,
                 "herramientas": ["buscar_documentacion", "consultar_explotabilidad", "detalle_cve"]}


def test_permisos_de_herramientas_de_explotabilidad_por_rol():
    for rol in ("invitado", "analista", "admin"):
        assert "consultar_explotabilidad" in ROLES[rol]["herramientas"]
    assert "ejecutar_explotabilidad" not in ROLES["invitado"]["herramientas"]
    assert "ejecutar_explotabilidad" not in ROLES["analista"]["herramientas"]
    assert "ejecutar_explotabilidad" in ROLES["admin"]["herramientas"]


def test_validacion_de_la_pregunta():
    c = cliente()
    assert c.post("/preguntar", headers=cab("analista"), json={"pregunta": "x" * 1001}).status_code == 422
    assert c.post("/preguntar", headers=cab("analista"), json={"pregunta": "  "}).status_code == 422
    assert c.post("/preguntar", headers=cab("analista"),
                  json={"pregunta": "hola hola", "rol": "admin"}).status_code == 422  # campos extra fuera
    assert c.post("/preguntar", headers=cab("analista"),
                  json={"pregunta": "hola hola", "conversation_id": "no-uuid"}).status_code == 422


def test_preguntar_devuelve_respuesta_traza_fuentes_y_guarda_historial():
    h = _Historial()
    c = cliente([_llamada("detalle_cve", {"cve_id": "CVE-2021-40438"}),
                 {"content": "Sí, CVE-2021-40438 está en KEV."}], historial=h)
    r = c.post("/preguntar", headers=cab("analista"), json={"pregunta": "¿CVE-2021-40438 está en KEV?"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["respuesta"].startswith("Sí") and j["rol"] == "analista" and j["historial_guardado"] is True
    assert [p["herramienta"] for p in j["pasos"]] == ["detalle_cve"]
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-40438" in j["fuentes"]
    doc = h.docs[0]
    assert doc["usuario_id"] == "u-00000001" and doc["rol"] == "analista"
    assert doc["cve_ids"] == ["CVE-2021-40438"] and doc["herramientas"] == ["detalle_cve"]
    assert doc["fuentes"][0] == {"fuente": "nvd", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-40438",
                                 "cve_id": "CVE-2021-40438"}
    assert doc["turn_id"] == j["turn_id"] and doc["conversation_id"] == j["conversation_id"]
    assert c.pg_abiertas == []  # la conexión de la pregunta se cierra


def test_invitado_no_recibe_herramientas_de_inventario():
    llm = _LLMGuion([{"content": "Tu rol no tiene acceso al inventario."}])
    c = cliente(llm=llm)
    c.post("/preguntar", headers=cab("invitado"), json={"pregunta": "¿qué máquinas tenemos?"})
    assert {x["function"]["name"] for x in llm.vistas[0]} == {
        "detalle_cve", "buscar_documentacion", "consultar_explotabilidad"
    }


def test_si_el_historial_falla_la_respuesta_llega_igual():
    r = cliente(historial=_Historial(falla=True)).post("/preguntar", headers=cab("admin"),
                                                       json={"pregunta": "hola hola"})
    assert r.status_code == 200 and r.json()["historial_guardado"] is False


def test_modelo_caido_503_y_conexion_cerrada():
    def caido(*a):
        raise requests.ConnectionError("vllm")
    c = cliente(llm=caido)
    r = c.post("/preguntar", headers=cab("analista"), json={"pregunta": "hola hola"})
    assert r.status_code == 503 and r.json()["detail"] == "El modelo no responde"
    assert c.pg_abiertas == []


def test_conversation_id_se_respeta():
    cid = "6f1c1d2e-0000-4000-8000-000000000001"
    r = cliente().post("/preguntar", headers=cab("analista"), json={"pregunta": "hola hola", "conversation_id": cid})
    assert r.json()["conversation_id"] == cid


def test_historial_por_rol():
    h = _Historial()
    c = cliente([{"content": "a"}, {"content": "b"}], historial=h)
    c.post("/preguntar", headers=cab("analista"), json={"pregunta": "pregunta analista"})
    c.post("/preguntar", headers=cab("invitado"), json={"pregunta": "pregunta invitado"})
    # analista: solo lo suyo, y no puede pedir lo de otro
    assert c.get("/historial", headers=cab("analista")).json()["total"] == 1
    assert h.lecturas[-1]["usuario_id"] == "u-00000001"
    assert c.get("/historial?usuario_id=u-00000000", headers=cab("analista")).status_code == 403
    # admin: todo, o el de un usuario concreto
    assert c.get("/historial", headers=cab("admin")).json()["total"] == 2
    assert c.get("/historial?usuario_id=u-00000000", headers=cab("admin")).json()["total"] == 1
    assert c.get("/historial?usuario_id=robert';drop", headers=cab("admin")).status_code == 422
    assert c.get("/historial?limite=500", headers=cab("admin")).status_code == 422


def test_salud_sin_token_y_503_si_algo_falla():
    def falla():
        raise ConnectionError("detalle interno que no debe salir")
    c = cliente(comprobaciones={"elasticsearch": lambda: None, "postgresql": falla})
    r = c.get("/salud")
    assert r.status_code == 503
    assert r.json()["componentes"] == {"elasticsearch": "ok", "postgresql": "fallo"}
    assert "detalle interno" not in r.text


def test_ocupado_devuelve_503(monkeypatch):
    import api.main as m
    monkeypatch.setattr(m, "MAX_SIMULTANEAS", 0)
    r = cliente().post("/preguntar", headers=cab("analista"), json={"pregunta": "hola hola"})
    assert r.status_code == 503 and r.headers["retry-after"] == "10"


def test_error_no_controlado_500_generico():
    def roto():
        raise KeyError("secreto interno")
    s = cliente().servicios
    s.crear_herramientas = lambda: (_ for _ in ()).throw(RuntimeError("no es de BD"))  # noqa
    c = TestClient(crear_app(Servicios(USUARIOS, roto, s.llm, s.historial, {})))
    r = c.post("/preguntar", headers=cab("analista"), json={"pregunta": "hola hola"})
    assert r.status_code == 503  # fallo al abrir la BD: controlado
    c2 = cliente(historial=_Historial())
    c2.servicios.historial.leer = roto
    r = c2.get("/historial", headers=cab("analista"))
    assert r.status_code == 503 and "secreto" not in r.text


def test_openapi_bajo_api():
    # en producción uvicorn arranca con --root-path /api (Nginx quita el prefijo)
    c = cliente()
    c2 = TestClient(c.app, root_path="/api")
    assert c2.get("/openapi.json").json()["servers"] == [{"url": "/api"}]
    assert "/api/openapi.json" in c2.get("/docs").text


def test_autenticar_tokens():
    assert autenticar("tok-admin", USUARIOS).rol == "admin"
    assert autenticar(None, USUARIOS) is None and autenticar("x" * 500, USUARIOS) is None


def test_crear_token_listar_revocar(tmp_path, capsys):
    f = tmp_path / "s" / "api-usuarios.json"
    assert crear_token(["--rol", "analista", "--fichero", str(f)]) == 0
    salida = capsys.readouterr().out.splitlines()
    token = salida[1]
    assert token.startswith("bmtu_") and stat.S_IMODE(os.stat(f).st_mode) == 0o600
    assert token not in f.read_text()  # solo se guarda la huella
    usuarios = cargar_usuarios(f)
    u = autenticar(token, usuarios)
    assert u.rol == "analista"
    assert crear_token(["--revocar", u.usuario_id, "--fichero", str(f)]) == 0
    assert cargar_usuarios(f) == {}


def test_fichero_de_usuarios_con_permisos_abiertos_no_arranca(tmp_path):
    f = tmp_path / "u.json"
    f.write_text(json.dumps({"usuarios": []}))
    os.chmod(f, 0o644)
    with pytest.raises(SystemExit):
        cargar_usuarios(f)


def test_documento_historial_cumple_el_mapping():
    plantilla = json.load(open(os.path.join(os.path.dirname(__file__), "..", "..", "infra", "elasticsearch",
                                            "templates", "vigilante-historial.json")))
    campos = set(plantilla["template"]["mappings"]["properties"])
    doc = documento(usuario=Usuario("u-00000001", "analista"), pregunta="¿CVE-2024-1?",
                    resultado={"respuesta": "r", "fuentes": ["https://www.incibe.es/x"], "pasos": [], "ms": 1},
                    conversation_id="c", turn_id="t")
    assert set(doc) <= campos, set(doc) - campos
    assert doc["fuentes"][0]["fuente"] == "incibe"


def test_huella_mal_formada_no_arranca(tmp_path):
    """Revisión de Diego (#31): un token_sha256 que no es un SHA-256 se rechaza al cargar."""
    f = tmp_path / "u.json"
    f.write_text(json.dumps({"usuarios": [{"usuario_id": "u-00000001", "rol": "admin",
                                           "token_sha256": "esto-no-es-un-sha256"}]}))
    os.chmod(f, 0o600)
    with pytest.raises(SystemExit):
        cargar_usuarios(f)


def test_historial_no_guardado_se_registra_con_turn_id(caplog):
    import logging
    with caplog.at_level(logging.ERROR, logger="api"):
        r = cliente(historial=_Historial(falla=True)).post("/preguntar", headers=cab("analista"),
                                                           json={"pregunta": "hola hola"})
    reg = [x for x in caplog.records if x.getMessage() == "historial_no_guardado"][0].extra_json
    assert reg["turn_id"] == r.json()["turn_id"] and reg["usuario_id"] == "u-00000001"


def test_conversaciones_listar_renombrar_y_ocultar_sin_borrar_la_auditoria():
    h = _Historial()
    c = cliente([{"content": "a"}, {"content": "b"}, {"content": "c"}], historial=h)
    cid = c.post("/preguntar", headers=cab("analista"),
                 json={"pregunta": "primera pregunta"}).json()["conversation_id"]
    c.post("/preguntar", headers=cab("analista"), json={"pregunta": "segunda", "conversation_id": cid})
    c.post("/preguntar", headers=cab("admin"), json={"pregunta": "pregunta del admin"})

    lista = c.get("/conversaciones", headers=cab("analista")).json()
    assert [(x["conversation_id"], x["titulo"], x["turnos"]) for x in lista] == [(cid, "primera pregunta", 2)]

    assert c.patch(f"/conversaciones/{cid}", headers=cab("analista"), json={"titulo": "  Apache intranet "}).status_code == 204
    assert c.get("/conversaciones", headers=cab("analista")).json()[0]["titulo"] == "Apache intranet"

    assert c.delete(f"/conversaciones/{cid}", headers=cab("analista")).status_code == 204
    assert c.get("/conversaciones", headers=cab("analista")).json() == []
    # "Eliminar" solo la oculta: el historial de auditoría sigue intacto y el admin lo ve
    assert len(h.docs) == 3 and [e["accion"] for e in h.ev] == ["renombrar", "ocultar"]
    assert c.get("/historial?usuario_id=u-00000001", headers=cab("admin")).json()["total"] == 2


def test_conversaciones_ajenas_404_aunque_seas_admin_y_validacion():
    c = cliente([{"content": "a"}], historial=_Historial())
    cid = c.post("/preguntar", headers=cab("analista"), json={"pregunta": "mía"}).json()["conversation_id"]
    # IDOR: nadie toca conversaciones de otro (ni el admin) y la respuesta no revela si existe
    assert c.patch(f"/conversaciones/{cid}", headers=cab("admin"), json={"titulo": "x"}).status_code == 404
    assert c.delete(f"/conversaciones/{cid}", headers=cab("invitado")).status_code == 404
    otra = "6f1c1d2e-0000-4000-8000-000000000009"
    assert c.delete(f"/conversaciones/{otra}", headers=cab("analista")).status_code == 404
    assert c.delete("/conversaciones/no-es-un-uuid", headers=cab("analista")).status_code == 422
    for cuerpo in ({"titulo": ""}, {"titulo": "x" * 81}, {"titulo": "ok", "usuario_id": "u-00000002"}):
        assert c.patch(f"/conversaciones/{cid}", headers=cab("analista"), json=cuerpo).status_code == 422
    assert c.get("/conversaciones").status_code == 401


def test_conversaciones_503_si_elasticsearch_falla():
    h = _Historial()
    c = cliente([{"content": "a"}], historial=h)
    cid = c.post("/preguntar", headers=cab("analista"), json={"pregunta": "hola hola"}).json()["conversation_id"]
    h.falla = True
    assert c.patch(f"/conversaciones/{cid}", headers=cab("analista"), json={"titulo": "x"}).status_code == 503

    def roto(**kw):
        raise RuntimeError("ES caído")
    h.eventos = roto
    assert c.get("/conversaciones", headers=cab("analista")).status_code == 503


def test_estado_de_aplica_eventos_en_orden_y_evento_cumple_el_mapping():
    ev = [{"@timestamp": "2026-12-10T10:00:02Z", "conversation_id": "a", "accion": "renombrar", "titulo": "dos"},
          {"@timestamp": "2026-12-10T10:00:01Z", "conversation_id": "a", "accion": "renombrar", "titulo": "uno"},
          {"@timestamp": "2026-12-10T10:00:03Z", "conversation_id": "b", "accion": "ocultar"}]
    assert estado_de(ev) == {"a": {"titulo": "dos", "oculta": False}, "b": {"titulo": None, "oculta": True}}
    plantilla = json.load(open(os.path.join(os.path.dirname(__file__), "..", "..", "infra", "elasticsearch",
                                            "templates", "vigilante-conversaciones.json")))
    campos = set(plantilla["template"]["mappings"]["properties"])
    doc = evento_conversacion(usuario=Usuario("u-00000001", "analista"), conversation_id="a",
                              accion="renombrar", titulo="t")
    assert set(doc) <= campos, set(doc) - campos

def test_max_simultaneas_configurable(monkeypatch):
    import importlib
    import api.main as m
    monkeypatch.setenv("BMT_API_MAX_SIMULTANEAS", "50")
    assert importlib.reload(m).MAX_SIMULTANEAS == 8   # nunca más de 8
    monkeypatch.setenv("BMT_API_MAX_SIMULTANEAS", "0")
    assert importlib.reload(m).MAX_SIMULTANEAS == 1   # nunca menos de 1
    monkeypatch.delenv("BMT_API_MAX_SIMULTANEAS")
    assert importlib.reload(m).MAX_SIMULTANEAS == 2
