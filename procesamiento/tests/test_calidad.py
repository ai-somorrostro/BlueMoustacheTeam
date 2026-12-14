"""Pruebas unitarias de las reglas de calidad deterministas en Polars."""
from datetime import date

import polars as pl
import pytest

from procesamiento.calidad import (
    deduplicar_por_clave,
    escribir_rechazados,
    resumir_calidad,
    validar_avisos,
    validar_cves,
    validar_cwe,
    validar_epss,
    validar_kev,
)

HOY = date(2026, 12, 1)


def test_validar_cves_acepta_validos_y_limites():
    df = pl.DataFrame({
        "cve_id": ["CVE-2026-0001", "CVE-2026-123456"],
        "publicado": ["2026-11-30T10:00:00Z", "2026-12-02"],
        "modificado": ["2026-12-01T12:00:00Z", "2026-12-02"],
        "cvss_v31_puntuacion": [0.0, 10.0],
        "gravedad_num": [0, 5],
        "epss": [0.0, 1.0],
    })
    validos, rechazados = validar_cves(df, hoy=HOY)
    assert validos.height == 2
    assert rechazados.is_empty()


@pytest.mark.parametrize("fila, motivo", [
    ({"cve_id": None}, "id_ausente"),
    ({"cve_id": "  "}, "id_ausente"),
    ({"cve_id": "CVE-26-1234"}, "id_invalido"),
    ({"cve_id": "CVE-2026-123"}, "id_invalido"),
    ({"cve_id": "INCIBE-2026-955"}, "id_invalido"),
    ({"publicado": "30/11/2026"}, "fecha_invalida"),
    ({"publicado": "2026-02-30"}, "fecha_invalida"),
    ({"publicado": "2026-12-03"}, "fecha_futura"),
    ({"modificado": "2026-11-29"}, "fecha_modificacion_anterior"),
    ({"cvss_v31_puntuacion": -0.1}, "cvss_fuera_de_rango"),
    ({"cvss_v31_puntuacion": 10.1}, "cvss_fuera_de_rango"),
    ({"cvss_v31_puntuacion": float("nan")}, "cvss_fuera_de_rango"),
    ({"cvss_v31_puntuacion": float("inf")}, "cvss_fuera_de_rango"),
    ({"gravedad_num": 6}, "gravedad_fuera_de_rango"),
    ({"gravedad_num": -1}, "gravedad_fuera_de_rango"),
    ({"epss": 1.5}, "epss_fuera_de_rango"),
    ({"epss": -0.1}, "epss_fuera_de_rango"),
    ({"epss": float("nan")}, "epss_fuera_de_rango"),
    ({"epss": float("inf")}, "epss_fuera_de_rango"),
    ({"epss": float("-inf")}, "epss_fuera_de_rango"),
    ({"estado": "Rejected"}, "estado_rejected"),
    ({"estado": "REJECTED"}, "estado_rejected"),
    ({"estado": "reject"}, "estado_rejected"),
    ({"estado": " Rejected "}, "estado_rejected"),
])
def test_validar_cves_rechaza_invalidos_con_motivo(fila, motivo):
    base = {
        "cve_id": "CVE-2026-1000",
        "estado": "Analyzed",
        "publicado": "2026-11-30",
        "modificado": "2026-12-01",
        "cvss_v31_puntuacion": 7.5,
        "gravedad_num": 4,
        "epss": 0.3,
    }
    base.update(fila)
    df = pl.DataFrame(
        [base],
        schema={
            "cve_id": pl.String,
            "estado": pl.String,
            "publicado": pl.String,
            "modificado": pl.String,
            "cvss_v31_puntuacion": pl.Float64,
            "gravedad_num": pl.Int64,
            "epss": pl.Float64,
        },
    )
    validos, rechazados = validar_cves(df, hoy=HOY)
    assert validos.is_empty()
    assert rechazados.height == 1
    assert rechazados["motivo"][0] == motivo


def test_validar_cves_acepta_epss_nulo_opcional():
    df = pl.DataFrame(
        {"cve_id": ["CVE-2026-1000"], "epss": [None]},
        schema={"cve_id": pl.String, "epss": pl.Float64},
    )

    validos, rechazados = validar_cves(df, hoy=HOY)

    assert validos["cve_id"].to_list() == ["CVE-2026-1000"]
    assert rechazados.is_empty()


def test_validar_avisos_reglas():
    df = pl.DataFrame(
        [
            {"id": "INCIBE-2026-1", "fecha": "2026-12-01", "importancia_num": 3},
            {"id": None, "fecha": "2026-12-01", "importancia_num": 3},
            {"id": "INCIBE-2026-2", "fecha": "2026-12-05", "importancia_num": 3},
            {"id": "INCIBE-2026-3", "fecha": "2026-12-01", "importancia_num": 6},
        ],
        schema={"id": pl.String, "fecha": pl.String, "importancia_num": pl.Int64},
    )
    validos, rechazados = validar_avisos(df, hoy=HOY)
    assert validos["id"].to_list() == ["INCIBE-2026-1"]
    assert rechazados["motivo"].to_list() == [
        "id_ausente",
        "fecha_futura",
        "importancia_fuera_de_rango",
    ]


def test_validar_epss_y_kev():
    df_epss = pl.DataFrame(
        [
            {"cve_id": "CVE-2026-0001", "epss": 0.42, "percentil": 0.9, "fecha": "2026-12-01"},
            {"cve_id": "CVE-2026-0002", "epss": 1.2, "percentil": 0.9, "fecha": "2026-12-01"},
            {"cve_id": "CVE-2026-0003", "epss": None, "percentil": 0.5, "fecha": "2026-12-01"},
            {"cve_id": "MAL", "epss": 0.1, "percentil": 0.2, "fecha": "2026-12-01"},
        ],
        schema={"cve_id": pl.String, "epss": pl.Float64, "percentil": pl.Float64, "fecha": pl.String},
    )
    val_e, rech_e = validar_epss(df_epss, hoy=HOY)
    assert val_e["cve_id"].to_list() == ["CVE-2026-0001"]
    assert rech_e["motivo"].to_list() == ["epss_fuera_de_rango", "epss_fuera_de_rango", "id_invalido"]

    df_kev = pl.DataFrame(
        [
            {"cve_id": "CVE-2026-0001", "fecha_alta": "2026-11-30"},
            {"cve_id": "CVE-2026-0002", "fecha_alta": "2026-12-05"},
        ],
    )
    val_k, rech_k = validar_kev(df_kev, hoy=HOY)
    assert val_k["cve_id"].to_list() == ["CVE-2026-0001"]
    assert rech_k["motivo"].to_list() == ["fecha_futura"]


def test_validar_cwe_reglas():
    df = pl.DataFrame([
        {"cwe_id": "CWE-79", "nombre": "XSS"},
        {"cwe_id": "79", "nombre": "Sin prefijo"},
        {"cwe_id": None, "nombre": "Nulo"},
    ])
    validos, rechazados = validar_cwe(df)
    assert validos["cwe_id"].to_list() == ["CWE-79"]
    assert rechazados["motivo"].to_list() == ["id_invalido", "id_ausente"]


def test_deduplicar_y_resumen_y_rechazados(tmp_path):
    df = pl.DataFrame({
        "url": ["https://a", "https://a", "https://b"],
        "scraped_at": ["2026-11-30T10:00:00+00:00", "2026-12-01T10:00:00+00:00", None],
        "titulo": ["viejo", "nuevo", "unico"],
    })
    dedup = deduplicar_por_clave(df, "url", "scraped_at").sort("url")
    assert dedup["titulo"].to_list() == ["nuevo", "unico"]

    resumen = resumir_calidad(dedup, "prueba")
    assert resumen["filas"] == 2
    assert resumen["unicos_url"] == 2
    assert resumen["nulos"]["scraped_at"] == 1

    ruta_rech = tmp_path / "rechazados.jsonl"
    n = escribir_rechazados(dedup.with_columns(pl.lit("prueba").alias("motivo")), ruta_rech, "test")
    assert n == 2
    assert len(ruta_rech.read_text(encoding="utf-8").splitlines()) == 2
