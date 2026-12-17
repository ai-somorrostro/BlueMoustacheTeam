"""Pruebas de integración del pipeline Polars hacia data/processed/*.parquet."""
import json
from datetime import date

import polars as pl

from procesamiento.pipeline import ejecutar_pipeline, integrar_cves

HOY = date(2026, 12, 1)


def _escribir_jsonl(ruta, filas):
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with open(ruta, "w", encoding="utf-8") as f:
        for item in filas:
            if isinstance(item, str):
                f.write(item + "\n")
            else:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")


def test_pipeline_completo_a_parquet_y_rechazados(tmp_path):
    dir_clean = tmp_path / "clean"
    dir_cve = dir_clean / "cve"
    dir_processed = tmp_path / "processed"
    dir_rech = tmp_path / "rechazados"
    dir_cve.mkdir(parents=True, exist_ok=True)

    # 1) Avisos INCIBE con URL duplicada (gana el último scraped_at), 1 inválido y línea corrupta
    _escribir_jsonl(dir_clean / "incibe_avisos.jsonl", [
        "{linea_corrupta",
        {
            "fuente": "incibe_avisos",
            "url": "https://incibe.es/a1",
            "id": "INCIBE-2026-1",
            "titulo": "Viejo",
            "fecha": "2026-11-30",
            "importancia_num": 3,
            "cve_ids": ["CVE-2026-0001"],
            "etiquetas": ["XSS"],
            "tiene_solucion": True,
            "tiene_recursos": True,
            "tiene_cves": True,
            "hash": "h1",
            "scraped_at": "2026-11-30T10:00:00+00:00",
        },
        {
            "fuente": "incibe_avisos",
            "url": "https://incibe.es/a1",
            "id": "INCIBE-2026-1",
            "titulo": "Nuevo",
            "fecha": "2026-11-30",
            "importancia_num": 4,
            "cve_ids": ["CVE-2026-0001"],
            "etiquetas": ["XSS"],
            "tiene_solucion": True,
            "tiene_recursos": True,
            "tiene_cves": True,
            "hash": "h2",
            "scraped_at": "2026-12-01T10:00:00+00:00",
        },
        {
            "fuente": "incibe_avisos",
            "url": "https://incibe.es/a2",
            "id": "INCIBE-2026-2",
            "titulo": "Invalido",
            "fecha": "2026-12-01",
            "importancia_num": 9,
            "scraped_at": "2026-12-01T10:00:00+00:00",
        },
    ])

    # 2) Vulnerabilidades INCIBE (1 válida + 1 con ID inválido)
    _escribir_jsonl(dir_clean / "incibe_vulnerabilidades.jsonl", [
        {
            "fuente": "incibe_vulnerabilidades",
            "url": "https://incibe.es/v1",
            "id": "CVE-2026-0001",
            "fecha": "2026-11-30",
            "fecha_modificacion": "2026-12-01",
            "gravedad": "ALTA",
            "gravedad_num": 4,
            "cwe": {"id": "CWE-79"},
            "descripcion": "Descripción en español",
            "cvss": {"v4": {}, "v3": {"puntuacion": 7.5, "gravedad": "ALTA", "vector": "V3"}, "v2": {}},
            "referencias": [{"texto": "ref", "url": "https://example.com"}],
            "idioma": "Español",
            "tiene_cwe": True,
            "tiene_referencias": True,
            "tiene_descripcion": True,
            "scraped_at": "2026-12-01T10:00:00+00:00",
        },
        {
            "fuente": "incibe_vulnerabilidades",
            "url": "https://incibe.es/v2",
            "id": "CVE-26-99",
            "fecha": "2026-11-30",
            "fecha_modificacion": "2026-12-01",
            "cvss": {},
            "scraped_at": "2026-12-01T10:00:00+00:00",
        },
    ])

    # 3) Salidas NVD/CPE/KEV/EPSS simuladas en data/clean/cve/
    pl.DataFrame({
        "cve_id": ["CVE-2026-0001", "CVE-2026-0002", "CVE-BAD-1", "CVE-2026-0003"],
        "anio": [2026, 2026, 2026, 2026],
        "fuente": ["nvd", "nvd", "nvd", "nvd"],
        "publicado": ["2026-11-30T00:00:00", "2026-11-30T00:00:00", "2026-11-30T00:00:00", "2026-11-30T00:00:00"],
        "modificado": ["2026-12-01T00:00:00", "2026-12-01T00:00:00", "2026-12-01T00:00:00", "2026-12-01T00:00:00"],
        "estado": ["Analyzed", "Analyzed", "Analyzed", "Rejected"],
        "descripcion": ["Desc EN 1", "Desc EN 2", "Bad", "** REJECT **"],
        "cvss_v40_puntuacion": [None, None, None, None],
        "cvss_v40_gravedad": [None, None, None, None],
        "cvss_v40_vector": [None, None, None, None],
        "cvss_v31_puntuacion": [7.5, 9.8, 5.0, None],
        "cvss_v31_gravedad": ["HIGH", "CRITICAL", "MEDIUM", None],
        "cvss_v31_vector": ["V3", "V3", "V3", None],
        "cvss_v2_puntuacion": [None, None, None, None],
        "cvss_v2_gravedad": [None, None, None, None],
        "cvss_v2_vector": [None, None, None, None],
        "cwe": [["CWE-79"], ["CWE-89"], [], []],
        "referencias": [["https://nvd.nist.gov"], [], [], []],
    }).write_parquet(dir_cve / "cve.parquet")

    pl.DataFrame({
        "cve_id": ["CVE-2026-0001", "CVE-BAD-1", "CVE-2026-0003", "CVE-2026-0001"],
        "anio": [2026, 2026, 2026, 2026],
        "criteria": [
            "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:bad:bad:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:rej:rej:*:*:*:*:*:*:*:*",
            "cpe:/a:formato_viejo",
        ],
    }).write_parquet(dir_cve / "cve_cpe.parquet")

    pl.DataFrame({
        "cve_id": ["CVE-2026-0001"],
        "fabricante": ["Acme"],
        "producto": ["App"],
        "nombre": ["RCE"],
        "fecha_alta": ["2026-11-30"],
        "accion_requerida": ["Parchear"],
        "fecha_limite": ["2026-12-20"],
        "ransomware": ["Known"],
    }).write_parquet(dir_cve / "kev.parquet")

    pl.DataFrame({
        "cve_id": ["CVE-2026-0001", "CVE-2026-0002"],
        "epss": [0.85, 0.02],
        "percentil": [0.99, 0.15],
        "fecha": ["2026-12-01", "2026-12-01"],
    }).write_parquet(dir_cve / "epss.parquet")

    pl.DataFrame({
        "cwe_id": ["CWE-79", "CWE-89", "MAL"],
        "nombre": ["XSS", "SQLi", "Inválido"],
        "descripcion": ["Cross-site scripting", "SQL injection", None],
        "abstraccion": ["Base", "Base", None],
        "estructura": ["Simple", "Simple", None],
        "estado": ["Stable", "Stable", None],
        "padres": [["CWE-20"], ["CWE-20"], []],
    }).write_parquet(dir_cve / "cwe.parquet")

    informe = ejecutar_pipeline(
        dir_clean=dir_clean,
        dir_processed=dir_processed,
        dir_rechazados=dir_rech,
        hoy=HOY,
    )

    avisos = pl.read_parquet(dir_processed / "avisos.parquet")
    assert avisos.height == 1
    assert avisos["titulo"][0] == "Nuevo"

    cves = pl.read_parquet(dir_processed / "cves.parquet").sort("cve_id")
    assert cves["cve_id"].to_list() == ["CVE-2026-0001", "CVE-2026-0002"]
    assert cves["en_kev"].to_list() == [True, False]
    assert cves["descripcion_es"][0] == "Descripción en español"
    assert cves["epss"].to_list() == [0.85, 0.02]
    assert cves["cwe_nombres"].to_list() == [["XSS"], ["SQLi"]]

    cwe = pl.read_parquet(dir_processed / "cwe.parquet")
    assert cwe["cwe_id"].to_list() == ["CWE-79", "CWE-89"]
    assert informe["fuentes"]["cwe"]["rechazados"] == 1

    # El CPE del CVE inválido y el del Rejected deben quedar filtrados por el semi-join
    cpes = pl.read_parquet(dir_processed / "cve_cpe.parquet")
    assert cpes["cve_id"].to_list() == ["CVE-2026-0001"]

    assert informe["fuentes"]["nvd"]["rechazados"] == 2
    assert informe["fuentes"]["nvd"]["motivos_rechazo"] == {
        "id_invalido": 1,
        "estado_rejected": 1,
    }
    assert (dir_processed / "_informe.json").exists()
    assert (dir_rech / "procesamiento_incibe_avisos.jsonl").exists()
    ruta_rech_nvd = dir_rech / "procesamiento_nvd.jsonl"
    assert ruta_rech_nvd.exists()
    rech_nvd = [
        json.loads(linea)
        for linea in ruta_rech_nvd.read_text(encoding="utf-8").splitlines()
        if linea.strip()
    ]
    motivos_por_id = {fila["cve_id"]: fila["motivo"] for fila in rech_nvd}
    assert motivos_por_id == {
        "CVE-BAD-1": "id_invalido",
        "CVE-2026-0003": "estado_rejected",
    }

    # La línea JSON corrupta no se descarta en silencio: queda apartada con
    # su número de línea, el motivo y el contenido, y contada en el informe.
    ruta_corruptas = dir_rech / "lectura_incibe_avisos.jsonl"
    corruptas = [
        json.loads(linea)
        for linea in ruta_corruptas.read_text(encoding="utf-8").splitlines()
        if linea.strip()
    ]
    assert len(corruptas) == 1
    assert corruptas[0]["linea"] == 1
    assert corruptas[0]["motivo"].startswith("json_invalido")
    assert corruptas[0]["contenido"] == "{linea_corrupta"
    assert informe["fuentes"]["incibe_avisos"]["lineas_corruptas"] == 1
    assert informe["fuentes"]["incibe_vulnerabilidades"]["lineas_corruptas"] == 0

    # La exploración del CPE se calcula en lazy, sin materializar el conjunto
    assert informe["fuentes"]["cve_cpe"]["exploracion"]["filas"] == 1
    assert informe["fuentes"]["cve_cpe"]["validos"] == 1
    assert informe["fuentes"]["cve_cpe"]["motivos_rechazo"] == {
        "id_invalido": 1,
        "cpe_invalido": 1,
    }


def test_hash_contenido_excluye_epss_diario():
    nvd = pl.DataFrame({
        "cve_id": ["CVE-2026-0001"],
        "descripcion": ["Fallo crítico"],
    })
    epss_dia1 = pl.DataFrame({
        "cve_id": ["CVE-2026-0001"],
        "epss": [0.10],
        "percentil": [0.50],
        "fecha": ["2026-12-01"],
    })
    epss_dia2 = pl.DataFrame({
        "cve_id": ["CVE-2026-0001"],
        "epss": [0.95],
        "percentil": [0.99],
        "fecha": ["2026-12-02"],
    })

    h1 = integrar_cves(nvd, None, None, epss_dia1)["hash_contenido"][0]
    h2 = integrar_cves(nvd, None, None, epss_dia2)["hash_contenido"][0]
    assert h1 == h2

    nvd_cambiado = pl.DataFrame({
        "cve_id": ["CVE-2026-0001"],
        "descripcion": ["Fallo crítico actualizado"],
    })
    h3 = integrar_cves(nvd_cambiado, None, None, epss_dia2)["hash_contenido"][0]
    assert h3 != h1
