"""Pruebas aisladas de las herramientas del verificador."""
import uuid

import requests

from rag.agente import Herramientas


def _suite():
    suite_id = str(uuid.uuid4())
    comunes = {
        "suite_id": suite_id,
        "cve": "CVE-2021-44228",
        "motivo": "control de prueba",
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


class _Response:
    status_code = 200
    ok = True

    def __init__(self, cuerpo):
        self.cuerpo = cuerpo

    def json(self):
        return self.cuerpo


class _PG:
    def cursor(self):
        raise AssertionError("la herramienta de ejecución no debe consultar con el usuario lector")


class _ES:
    pass


def test_ejecutar_explotabilidad_persiste_las_dos_filas(monkeypatch):
    filas = _suite()
    llamadas = []
    guardadas = []

    def http(url, **kwargs):
        llamadas.append((url, kwargs))
        return _Response({
            "ok": True,
            "suite": filas,
            "writeups": {"vulnerable": "# Writeup"},
            "trazas": {"vulnerable": [{"paso": "disparar_exploit"}]},
        })

    def persistir(resultado, cve_esperado=None):
        guardadas.extend(resultado)
        assert cve_esperado == "CVE-2021-44228"
        return 2

    monkeypatch.setenv("EJECUTOR_TOKEN_ADMIN", "token-de-prueba")
    herramientas = Herramientas(_PG(), _ES(), ejecutar_http=http,
                                persistir_suite_fn=persistir, solicitante="u-1234abcd")
    resultado = herramientas.ejecutar_explotabilidad("cve-2021-44228")

    assert resultado["ok"] is True and resultado["persistido"] is True
    assert resultado["writeups"] == {"vulnerable": "# Writeup"}
    assert resultado["trazas"] == {"vulnerable": [{"paso": "disparar_exploit"}]}
    assert len(guardadas) == 2
    url, argumentos = llamadas[0]
    assert url == "http://127.0.0.1:8099/ejecutar"
    assert argumentos["headers"] == {"Authorization": "Bearer token-de-prueba"}
    assert argumentos["json"] == {
        "cve_id": "CVE-2021-44228", "solicitante": "u-1234abcd"
    }
    assert argumentos["timeout"] > 900


def test_rol_impide_ejecucion_si_la_herramienta_no_esta_permitida(monkeypatch):
    monkeypatch.setenv("EJECUTOR_TOKEN_ADMIN", "token-de-prueba")
    llamadas = []
    herramientas = Herramientas(
        _PG(), _ES(), ejecutar_http=lambda *args, **kwargs: llamadas.append(args)
    )
    resultado = herramientas.ejecutar(
        "ejecutar_explotabilidad", {"cve_id": "CVE-2021-44228"},
        permitidas={"consultar_explotabilidad"},
    )
    assert "no permite" in resultado["error"]
    assert llamadas == []


def test_no_persiste_si_el_ejecutor_no_confirma_la_suite(monkeypatch):
    monkeypatch.setenv("EJECUTOR_TOKEN_ADMIN", "token-de-prueba")
    persistencias = []
    herramientas = Herramientas(
        _PG(), _ES(), ejecutar_http=lambda *args, **kwargs: _Response({"ok": False, "suite": _suite()}),
        persistir_suite_fn=lambda *args, **kwargs: persistencias.append(args),
    )
    resultado = herramientas.ejecutar_explotabilidad("CVE-2021-44228")
    assert "no se guardaron" in resultado["error"]
    assert persistencias == []


def test_no_afirma_persistencia_si_postgres_no_confirma_dos_inserts(monkeypatch):
    monkeypatch.setenv("EJECUTOR_TOKEN_ADMIN", "token-de-prueba")
    herramientas = Herramientas(
        _PG(), _ES(),
        ejecutar_http=lambda *args, **kwargs: _Response({"ok": True, "suite": _suite()}),
        persistir_suite_fn=lambda *args, **kwargs: 1,
    )
    resultado = herramientas.ejecutar_explotabilidad("CVE-2021-44228")
    assert "no se pudo guardar" in resultado["error"]
    assert "persistido" not in resultado


def test_timeout_no_reintenta_ni_persiste(monkeypatch):
    monkeypatch.setenv("EJECUTOR_TOKEN_ADMIN", "token-de-prueba")
    persistencias = []

    def timeout(*args, **kwargs):
        raise requests.Timeout()

    herramientas = Herramientas(
        _PG(), _ES(), ejecutar_http=timeout,
        persistir_suite_fn=lambda *args, **kwargs: persistencias.append(args),
    )
    resultado = herramientas.ejecutar_explotabilidad("CVE-2021-44228")
    assert "podría haber terminado" in resultado["error"]
    assert persistencias == []


def test_no_permite_otro_cve(monkeypatch):
    monkeypatch.setenv("EJECUTOR_TOKEN_ADMIN", "token-de-prueba")
    llamadas = []
    herramientas = Herramientas(
        _PG(), _ES(), ejecutar_http=lambda *args, **kwargs: llamadas.append(args)
    )
    resultado = herramientas.ejecutar(
        "ejecutar_explotabilidad", {"cve_id": "CVE-2021-40438"},
        permitidas={"ejecutar_explotabilidad"},
    )
    assert "solo está disponible" in resultado["error"]
    assert llamadas == []
