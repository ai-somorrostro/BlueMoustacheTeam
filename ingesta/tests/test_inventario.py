"""Pruebas unitarias del cargador de activos e inventario hacia PostgreSQL."""
import json

import pytest

from ingesta.inventario.cargar import (
    SQL_INSERT_INVENTARIO,
    SQL_UPSERT_ACTIVO,
    cargar_activos_csv,
    cargar_inventario_jsonl,
    normalizar_activo,
    normalizar_servicio,
)


class _CursorFalso:
    def __init__(self, rowcount_fn=None):
        self.lotes = []
        self.rowcount = -1
        self._rowcount_fn = rowcount_fn

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def executemany(self, sql, seq):
        items = list(seq)
        self.lotes.append((sql, items))
        if self._rowcount_fn is not None:
            self.rowcount = self._rowcount_fn(items)
        else:
            self.rowcount = len(items)


class _ConexionFalsa:
    def __init__(self, rowcount_fn=None):
        self.cur = _CursorFalso(rowcount_fn=rowcount_fn)
        self.commits = 0

    def cursor(self):
        return self.cur

    def commit(self):
        self.commits += 1


def test_normalizar_activo_valido_y_rechazo_criticidad():
    tupla = normalizar_activo({
        "ip": "172.30.0.10",
        "nombre": "Intranet de empleados",
        "criticidad": "ALTA",
        "entorno": "produccion",
    })
    assert tupla == ("172.30.0.10", "Intranet de empleados", "alta", "produccion", None)

    with pytest.raises(ValueError, match="criticidad"):
        normalizar_activo({
            "ip": "172.30.0.10",
            "nombre": "Test",
            "criticidad": "extrema",
            "entorno": "lab",
        })


def test_normalizar_servicio_con_campos_anulables():
    tupla = normalizar_servicio({
        "escaneo_id": "scan-001",
        "fecha_escaneo": "2026-11-24T23:18:08+00:00",
        "ip": "172.30.0.10",
        "hostname": None,
        "puerto": 80,
        "protocolo": "TCP",
        "servicio": "http",
        "producto": None,
        "version_raw": None,
        "version": None,
        "estado_version": "indeterminada",
        "confianza": 8,
        "cpe23": None,
    })
    assert tupla == (
        "scan-001",
        "2026-11-24T23:18:08+00:00",
        "172.30.0.10",
        None,
        80,
        "tcp",
        "http",
        None,
        None,
        None,
        "indeterminada",
        8,
        [],
    )

    with pytest.raises(ValueError, match="puerto"):
        normalizar_servicio({
            "escaneo_id": "scan-001",
            "fecha_escaneo": "2026-11-24T23:18:08+00:00",
            "ip": "172.30.0.10",
            "puerto": 70000,
            "protocolo": "tcp",
            "estado_version": "confirmada",
        })

    with pytest.raises(ValueError, match="fecha_escaneo"):
        normalizar_servicio({
            "escaneo_id": "scan-001",
            "fecha_escaneo": "no-es-fecha",
            "ip": "172.30.0.10",
            "puerto": 80,
            "protocolo": "tcp",
            "estado_version": "confirmada",
        })


def test_cargar_activos_csv_aisla_filas_invalidas(tmp_path):
    csv_path = tmp_path / "activos.csv"
    csv_path.write_text(
        "ip,nombre,criticidad,entorno\n"
        "172.30.0.10,Intranet,alta,produccion\n"
        "no-es-ip,Roto,baja,lab\n"
        "172.30.0.20,BD,critica,produccion\n",
        encoding="utf-8",
    )
    conn = _ConexionFalsa()
    res = cargar_activos_csv(conn, csv_path, tamano_lote=1)

    assert res == {"leidos": 3, "validos": 2, "invalidos": 1}
    assert conn.commits == 1
    assert len(conn.cur.lotes) == 2
    assert conn.cur.lotes[0][0] == SQL_UPSERT_ACTIVO


def test_cargar_inventario_jsonl_usa_on_conflict_do_nothing(tmp_path):
    jsonl = tmp_path / "inventario.jsonl"
    reg1 = {
        "escaneo_id": "2026-12-06T10:00:00Z",
        "fecha_escaneo": "2026-12-06T10:00:00+00:00",
        "ip": "172.30.0.10",
        "hostname": "dvwa",
        "puerto": 80,
        "protocolo": "tcp",
        "servicio": "http",
        "producto": "Apache httpd",
        "version_raw": "2.4.25",
        "version": "2.4.25",
        "estado_version": "confirmada",
        "confianza": 10,
        "cpe23": ["cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*"],
    }
    reg2 = dict(reg1, puerto=443, cpe23=[])
    jsonl.write_text(
        json.dumps(reg1) + "\n{roto\n" + json.dumps(reg2) + "\n",
        encoding="utf-8",
    )

    # Simula 1 fila nueva insertada y 1 duplicada omitida por ON CONFLICT DO NOTHING
    conn = _ConexionFalsa(rowcount_fn=lambda items: len(items) - 1)
    res = cargar_inventario_jsonl(conn, jsonl, tamano_lote=10)

    assert res == {
        "leidos": 3,
        "validos": 2,
        "invalidos": 1,
        "insertados": 1,
        "omitidos": 1,
    }
    assert conn.commits == 1
    assert conn.cur.lotes[0][0] == SQL_INSERT_INVENTARIO
    assert len(conn.cur.lotes[0][1]) == 2
