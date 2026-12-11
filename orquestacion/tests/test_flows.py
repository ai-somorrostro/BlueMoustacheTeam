"""Pruebas unitarias de los flows de Prefect y recuperación tras fallo."""
import logging
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace

# Aísla el directorio home de Prefect en /tmp antes de importar prefect
_PREFECT_TMP = Path(tempfile.mkdtemp(prefix="prefect-test-"))
os.environ.setdefault("PREFECT_HOME", str(_PREFECT_TMP))

import pytest
from prefect.testing.utilities import prefect_test_harness

from orquestacion import flows


@pytest.fixture(scope="module", autouse=True)
def _prefect_harness():
    with prefect_test_harness():
        yield


def test_flow_incibe_avisos_encadena_tareas(monkeypatch):
    llamadas = []

    monkeypatch.setattr(
        flows,
        "_ejecutar_modulo",
        lambda modulo, args=None, timeout_s=None: llamadas.append((modulo, list(args or []))) or "ok",
    )
    monkeypatch.setattr(
        flows,
        "ejecutar_pipeline",
        lambda **_kwargs: llamadas.append(("polars", [])) or {"salidas": ["avisos.parquet"]},
    )

    class _ProdMock:
        pass

    monkeypatch.setattr(
        flows.ConfigKafka,
        "desde_entorno",
        classmethod(
            lambda cls: SimpleNamespace(
                topic_incibe_avisos="vigilante.incibe.avisos",
                topic_incibe_vulnerabilidades="vigilante.incibe.vulnerabilidades",
                topic_cves="vigilante.cves",
            )
        ),
    )
    monkeypatch.setattr(flows, "crear_productor", lambda _cfg: _ProdMock())
    monkeypatch.setattr(
        flows,
        "publicar_jsonl",
        lambda _p, _c, ruta, _topic, clave, limite=None: llamadas.append(
            ("kafka_jsonl", [Path(ruta).name, clave])
        ) or {"enviados": 1, "confirmados": 1, "dlq": 0, "errores": 0},
    )
    monkeypatch.setattr(
        flows,
        "publicar_logs",
        lambda _p, _c, limite=None: llamadas.append(("kafka_logs", []))
        or {"enviados": 1, "confirmados": 1, "errores": 0},
    )

    res = flows.flow_incibe_avisos(max_paginas=1, publicar_kafka=True)
    assert res["informe"]["salidas"] == ["avisos.parquet"]
    assert res["kafka"]["avisos"]["enviados"] == 1
    assert [c[0] for c in llamadas] == [
        "ingesta.ejecutar",
        "polars",
        "kafka_jsonl",
        "kafka_logs",
    ]


def test_flow_cve_masiva_sin_kafka(monkeypatch):
    llamadas = []
    monkeypatch.setattr(
        flows,
        "_ejecutar_modulo",
        lambda modulo, args=None, timeout_s=None: llamadas.append((modulo, list(args or []))) or "ok",
    )
    monkeypatch.setattr(
        flows,
        "ejecutar_pipeline",
        lambda **_kwargs: llamadas.append(("polars", [])) or {"salidas": ["cves.parquet"]},
    )

    res = flows.flow_cve_masiva(fuentes=["kev"], publicar_kafka=False)
    assert res["kafka"] is None
    assert llamadas == [
        ("ingesta.cve.descargar", ["--kev"]),
        ("ingesta.cve.normalizar", ["--kev"]),
        ("polars", []),
    ]


def test_demo_fallo_recuperacion_reintenta_y_recupera():
    res = flows.flow_demo_fallo_recuperacion(fallos_simulados=2)
    assert res == {"intentos_totales": 3, "estado": "recuperado"}


def test_ejecutar_modulo_lanza_runtime_error_en_timeout(monkeypatch):
    def _timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd=["python", "-m", "ingesta.ejecutar"], timeout=5)

    monkeypatch.setattr(flows.subprocess, "run", _timeout)
    with pytest.raises(RuntimeError, match="Timeout"):
        flows._ejecutar_modulo("ingesta.ejecutar", ["incibe_avisos"], timeout_s=5)


def test_tarea_publicar_kafka_falla_si_quedan_pendientes(monkeypatch):
    monkeypatch.setattr(flows, "get_run_logger", lambda: logging.getLogger("test"))
    monkeypatch.setattr(
        flows.ConfigKafka,
        "desde_entorno",
        classmethod(lambda cls: SimpleNamespace(topic_cves="vigilante.cves")),
    )
    monkeypatch.setattr(flows, "crear_productor", lambda _cfg: object())
    monkeypatch.setattr(
        flows,
        "publicar_cves",
        lambda *_args, **_kwargs: {
            "enviados": 10,
            "confirmados": 8,
            "dlq": 0,
            "errores": 0,
            "pendientes": 2,
        },
    )
    with pytest.raises(RuntimeError, match="sin confirmar"):
        flows.tarea_publicar_kafka.fn(["cves"])


def test_tarea_scrapear_incibe_usa_timeout_largo_en_completa(monkeypatch):
    timeouts = []
    monkeypatch.setattr(flows, "get_run_logger", lambda: logging.getLogger("test"))
    monkeypatch.setattr(
        flows,
        "_ejecutar_modulo",
        lambda _mod, _args=None, timeout_s=None: timeouts.append(timeout_s) or "ok",
    )

    flows.tarea_scrapear_incibe.fn("incibe_avisos", completa=False)
    flows.tarea_scrapear_incibe.fn("incibe_avisos", completa=True)
    assert timeouts == [1800, 10800]


def test_tarea_publicar_kafka_propaga_solo_modificados(monkeypatch):
    recibidos = []
    monkeypatch.setattr(flows, "get_run_logger", lambda: logging.getLogger("test"))
    monkeypatch.setattr(
        flows.ConfigKafka,
        "desde_entorno",
        classmethod(lambda cls: SimpleNamespace(topic_cves="vigilante.cves")),
    )
    monkeypatch.setattr(flows, "crear_productor", lambda _cfg: object())
    monkeypatch.setattr(
        flows,
        "publicar_cves",
        lambda _p, _c, limite=None, solo_modificados=False: recibidos.append(
            (limite, solo_modificados)
        )
        or {"enviados": 1, "confirmados": 1, "dlq": 0, "errores": 0, "pendientes": 0},
    )

    flows.tarea_publicar_kafka.fn(["cves"], limite=5, solo_modificados=True)
    assert recibidos == [(5, True)]


def test_tarea_scrapear_incibe_usa_timeout_largo_con_forzar_o_muchas_paginas(monkeypatch):
    llamadas = []
    monkeypatch.setattr(flows, "get_run_logger", lambda: logging.getLogger("test"))
    monkeypatch.setattr(
        flows,
        "_ejecutar_modulo",
        lambda _mod, args=None, timeout_s=None: llamadas.append((list(args or []), timeout_s)) or "ok",
    )

    flows.tarea_scrapear_incibe.fn("incibe_vulnerabilidades", dias=3, max_paginas=100, forzar=True)
    flows.tarea_scrapear_incibe.fn("incibe_vulnerabilidades", dias=2, max_paginas=25, forzar=False)
    assert llamadas == [
        (["incibe_vulnerabilidades", "--max-paginas", "100", "--dias", "3", "--forzar"], 10800),
        (["incibe_vulnerabilidades", "--max-paginas", "25", "--dias", "2"], 10800),
    ]


def test_tarea_scrapear_incibe_usa_timeout_largo_con_dias_2_sin_max_paginas(monkeypatch):
    llamadas = []
    monkeypatch.setattr(flows, "get_run_logger", lambda: logging.getLogger("test"))
    monkeypatch.setattr(
        flows,
        "_ejecutar_modulo",
        lambda _mod, args=None, timeout_s=None: llamadas.append((list(args or []), timeout_s)) or "ok",
    )

    flows.tarea_scrapear_incibe.fn("incibe_vulnerabilidades", dias=2)
    assert llamadas == [
        (["incibe_vulnerabilidades", "--dias", "2"], 10800),
    ]


def test_main_propaga_forzar_a_incibe_vulnerabilidades(monkeypatch):
    recibido = {}

    def _fake_flow(**kwargs):
        recibido.update(kwargs)
        return {"ok": True}

    monkeypatch.setattr(flows, "flow_incibe_vulnerabilidades", _fake_flow)
    monkeypatch.setattr(
        "sys.argv",
        [
            "orquestacion.flows",
            "--flow",
            "incibe-vulnerabilidades",
            "--dias",
            "3",
            "--max-paginas",
            "100",
            "--forzar",
        ],
    )
    flows.main()
    assert recibido == {
        "dias": 3,
        "max_paginas": 100,
        "forzar": True,
        "publicar_kafka": True,
        "limite_kafka": None,
    }


def test_flow_alertas_kev_ejecuta_tarea(monkeypatch):
    class _Ctx:
        def __enter__(self):
            return object()

        def __exit__(self, *_exc):
            return False

    monkeypatch.setattr(flows, "conectar", lambda: _Ctx())
    monkeypatch.setattr(
        flows,
        "generar_alertas_kev",
        lambda _conn: {
            "total_nuevas": 2,
            "total_alertas": 4,
            "nuevas": [{"cve_id": "CVE-2021-40438", "ip": "172.30.0.10"}],
        },
    )

    res = flows.flow_alertas_kev()
    assert res["total_nuevas"] == 2
    assert res["total_alertas"] == 4


def test_main_invoca_flow_alertas_kev(monkeypatch):
    llamado = []
    monkeypatch.setattr(
        flows,
        "flow_alertas_kev",
        lambda: llamado.append(True) or {"total_nuevas": 0, "total_alertas": 4},
    )
    monkeypatch.setattr("sys.argv", ["orquestacion.flows", "--flow", "alertas-kev"])
    flows.main()
    assert llamado == [True]


def test_tarea_comprobar_versiones_parsea_json_y_pasa_seco(monkeypatch):
    llamadas = []
    monkeypatch.setattr(flows, "get_run_logger", lambda: logging.getLogger("test"))
    monkeypatch.setattr(
        flows,
        "_ejecutar_modulo",
        lambda mod, args=None, timeout_s=None: llamadas.append((mod, list(args or []), timeout_s))
        or '{"servicios": 6, "coincidencias": 481, "en_kev": 4}',
    )

    res = flows.tarea_comprobar_versiones.fn(seco=True)
    assert res == {"servicios": 6, "coincidencias": 481, "en_kev": 4}
    assert llamadas == [("comprobador.comprobar", ["--seco"], 1800)]


def test_flow_ejecucion_diaria_encadena_ingesta_comprobador_y_alertas(monkeypatch):
    orden = []

    monkeypatch.setattr(
        flows,
        "_ejecutar_modulo",
        lambda modulo, args=None, timeout_s=None: orden.append((modulo, list(args or [])))
        or '{"servicios": 6, "coincidencias": 481}',
    )
    monkeypatch.setattr(
        flows,
        "ejecutar_pipeline",
        lambda **_kwargs: orden.append(("polars", [])) or {"salidas": ["cves.parquet"]},
    )
    monkeypatch.setattr(
        flows.ConfigKafka,
        "desde_entorno",
        classmethod(
            lambda cls: SimpleNamespace(
                topic_incibe_avisos="vigilante.incibe.avisos",
                topic_incibe_vulnerabilidades="vigilante.incibe.vulnerabilidades",
                topic_cves="vigilante.cves",
            )
        ),
    )
    monkeypatch.setattr(flows, "crear_productor", lambda _cfg: object())
    monkeypatch.setattr(
        flows,
        "publicar_jsonl",
        lambda _p, _c, ruta, _t, _k, limite=None: orden.append(("kafka_jsonl", Path(ruta).name))
        or {"enviados": 1, "confirmados": 1, "dlq": 0, "errores": 0},
    )
    monkeypatch.setattr(
        flows,
        "publicar_cves",
        lambda _p, _c, limite=None, solo_modificados=False: orden.append(("kafka_cves", solo_modificados))
        or {"enviados": 1, "confirmados": 1, "dlq": 0, "errores": 0},
    )
    monkeypatch.setattr(
        flows,
        "publicar_logs",
        lambda _p, _c, limite=None: orden.append(("kafka_logs", True))
        or {"enviados": 1, "confirmados": 1, "errores": 0},
    )

    class _Ctx:
        def __enter__(self):
            return object()

        def __exit__(self, *_exc):
            return False

    monkeypatch.setattr(flows, "conectar", lambda: _Ctx())
    monkeypatch.setattr(
        flows,
        "generar_alertas_kev",
        lambda _conn: orden.append(("alertas_kev", True))
        or {"total_nuevas": 0, "total_alertas": 4, "nuevas": []},
    )

    res = flows.flow_ejecucion_diaria(max_paginas_avisos=1, dias_vulns=1)
    assert res["comprobador"] == {"servicios": 6, "coincidencias": 481}
    assert res["alertas_kev"]["total_alertas"] == 4
    assert ("ingesta.cve.descargar", ["--nvd", "--kev", "--epss"]) in orden
    assert ("ingesta.cve.normalizar", ["--nvd", "--kev", "--epss"]) in orden
    modulos = [x[0] for x in orden]
    assert modulos.index("polars") < modulos.index("kafka_cves")
    assert modulos.index("kafka_cves") < modulos.index("comprobador.comprobar")
    assert modulos.index("comprobador.comprobar") < modulos.index("alertas_kev")
    assert ("kafka_cves", True) in orden

    orden.clear()
    res_seco = flows.flow_ejecucion_diaria(
        max_paginas_avisos=1,
        dias_vulns=1,
        fuentes_cve=["kev"],
        publicar_kafka=False,
        comprobar_seco=True,
    )
    assert res_seco["kafka"] is None
    assert res_seco["alertas_kev"] is None
    assert ("comprobador.comprobar", ["--seco"]) in orden


def test_main_invoca_flow_diario_con_seco(monkeypatch):
    recibido = {}
    monkeypatch.setattr(
        flows,
        "flow_ejecucion_diaria",
        lambda **kwargs: recibido.update(kwargs) or {"ok": True},
    )
    monkeypatch.setattr(
        "sys.argv",
        ["orquestacion.flows", "--flow", "diario", "--sin-kafka", "--seco"],
    )
    flows.main()
    assert recibido == {
        "max_paginas_avisos": 2,
        "dias_vulns": 2,
        "publicar_kafka": False,
        "limite_kafka": None,
        "solo_modificados": True,
        "comprobar_seco": True,
    }
