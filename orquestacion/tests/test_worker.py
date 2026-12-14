"""Pruebas unitarias de orquestacion.worker (work pool, deployment y arranque)."""
import os
from types import SimpleNamespace

import pytest

from orquestacion import worker


def test_configurar_entorno_prefect_fija_sin_telemetria(monkeypatch):
    monkeypatch.delenv("PREFECT_API_URL", raising=False)
    url = worker.configurar_entorno_prefect("http://127.0.0.1:4299/api")
    assert url == "http://127.0.0.1:4299/api"
    assert os.environ["DO_NOT_TRACK"] == "1"
    assert os.environ["PREFECT_SERVER_ANALYTICS_ENABLED"] == "false"


def test_asegurar_work_pool_crea_solo_si_no_existe(monkeypatch):
    llamadas = []

    def _run_existe(cmd, **_kwargs):
        llamadas.append(cmd[1:] if cmd[1:3] == ["-m", "prefect"] else cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(worker, "_comando_prefect", lambda args: ["prefect", *args])
    monkeypatch.setattr(worker.subprocess, "run", _run_existe)
    assert worker.asegurar_work_pool("vigilante-pool") is False
    assert llamadas == [["prefect", "work-pool", "inspect", "vigilante-pool"]]

    llamadas.clear()

    def _run_falta(cmd, **_kwargs):
        llamadas.append(cmd)
        code = 1 if "inspect" in cmd else 0
        return SimpleNamespace(returncode=code, stdout="", stderr="no existe")

    monkeypatch.setattr(worker.subprocess, "run", _run_falta)
    assert worker.asegurar_work_pool("vigilante-pool") is True
    assert llamadas == [
        ["prefect", "work-pool", "inspect", "vigilante-pool"],
        ["prefect", "work-pool", "create", "vigilante-pool", "--type", "process"],
    ]


def test_desplegar_flujo_diario_y_arranque_worker(monkeypatch):
    registrado = {}

    class _FakeFlow:
        def deploy(self, **kwargs):
            registrado.update(kwargs)
            return "dep-uuid-123"

    import prefect
    import prefect.schedules

    monkeypatch.setattr(worker, "asegurar_work_pool", lambda **_kwargs: True)
    monkeypatch.setattr(
        prefect.Flow,
        "from_source",
        classmethod(lambda cls, source, entrypoint: registrado.update({"source": source, "entrypoint": entrypoint}) or _FakeFlow()),
    )
    monkeypatch.setattr(
        prefect.schedules,
        "Cron",
        lambda expr, timezone=None: ("cron", expr, timezone),
    )

    info = worker.desplegar_flujo_diario(
        nombre_pool="vigilante-pool",
        cron="0 4 * * *",
        timezone="Europe/Madrid",
        pausado=True,
        api_url="http://127.0.0.1:4200/api",
    )
    assert info["deployment"] == "ejecucion-diaria/diario"
    assert info["deployment_id"] == "dep-uuid-123"
    assert registrado["entrypoint"] == "orquestacion/flows.py:flow_ejecucion_diaria"
    assert registrado["schedules"] == [("cron", "0 4 * * *", "Europe/Madrid")]
    assert registrado["build"] is False
    assert registrado["push"] is False
    assert registrado["paused"] is True

    lanzados = []
    monkeypatch.setattr(worker, "_comando_prefect", lambda args: ["prefect", *args])
    monkeypatch.setattr(
        worker.subprocess,
        "run",
        lambda cmd, **_kwargs: lanzados.append(cmd) or SimpleNamespace(returncode=0),
    )
    assert worker.iniciar_worker("vigilante-pool", limite=1) == 0
    assert lanzados == [["prefect", "worker", "start", "--pool", "vigilante-pool", "--limit", "1"]]


def test_iniciar_worker_falla_si_codigo_distinto_de_cero(monkeypatch):
    monkeypatch.setattr(worker, "_comando_prefect", lambda args: ["prefect", *args])
    monkeypatch.setattr(
        worker.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=2),
    )
    with pytest.raises(RuntimeError, match="código 2"):
        worker.iniciar_worker("vigilante-pool")
