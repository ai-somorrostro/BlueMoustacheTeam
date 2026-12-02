"""Pruebas de la normalización de CVE del NVD (sin red ni ficheros externos)."""
import gzip
import json
import logging
import math
import sys
from datetime import datetime, timedelta, timezone

import polars as pl
import pytest

from ingesta.cve import normalizar as n

CVE = {
    "id": "CVE-2024-12345",
    "published": "2024-02-01T10:00:00.000",
    "lastModified": "2024-03-01T10:00:00.000",
    "vulnStatus": "Analyzed",
    "descriptions": [
        {"lang": "es", "value": "Descripción en español"},
        {"lang": "en", "value": "English description"},
    ],
    "metrics": {
        "cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"baseScore": 5.0,
                                               "baseSeverity": "MEDIUM",
                                               "vectorString": "CVSS:3.1/SECONDARY"}},
            {"type": "Primary", "cvssData": {"baseScore": 7.5,
                                             "baseSeverity": "HIGH",
                                             "vectorString": "CVSS:3.1/PRIMARY"}},
        ],
        "cvssMetricV30": [
            {"type": "Primary", "cvssData": {"baseScore": 6.1,
                                             "baseSeverity": "MEDIUM",
                                             "vectorString": "CVSS:3.0/X"}},
        ],
        "cvssMetricV40": [
            {"type": "Primary", "cvssData": {"baseScore": 8.0,
                                             "baseSeverity": "HIGH",
                                             "vectorString": "CVSS:4.0/X"}},
        ],
    },
    "weaknesses": [
        {"description": [{"lang": "en", "value": "CWE-79"},
                         {"lang": "en", "value": "CWE-79"},
                         {"lang": "en", "value": "NVD-CWE-Other"}]},
        {"description": [{"lang": "en", "value": "CWE-89"}]},
    ],
    "references": [
        {"url": "https://a.example", "tags": ["Patch"]},
        {"url": "https://a.example", "tags": ["Vendor Advisory"]},
        {"url": "https://b.example"},
    ],
    "configurations": [{
        "nodes": [{
            "operator": "OR",
            "negate": False,
            "cpeMatch": [{
                "vulnerable": True,
                "criteria": "cpe:2.3:a:acme:product:*:*:*:*:*:*:*:*",
                "matchCriteriaId": "ABC",
                "versionStartIncluding": "1.0",
                "versionEndExcluding": "2.0",
            }],
            "children": [{
                "operator": "AND",
                "negate": False,
                "cpeMatch": [{
                    "vulnerable": True,
                    "criteria": "cpe:2.3:o:acme:os:*:*:*:*:*:*:*:*",
                    "matchCriteriaId": "DEF",
                    "versionEndIncluding": "3.0",
                }],
            }],
        }],
    }],
}


def _fila_valida():
    return n.fila_cve(CVE, 2024)


def _escribir_nvd(ruta, cves):
    with gzip.open(ruta, "wt", encoding="utf-8") as f:
        json.dump({"vulnerabilities": [{"cve": c} for c in cves]}, f)


def test_fila_cve_prefiere_ingles_y_metrica_primary():
    r = _fila_valida()
    assert r["cve_id"] == "CVE-2024-12345"
    assert r["anio"] == 2024
    assert r["descripcion"] == "English description"
    assert r["cvss_v31_puntuacion"] == 7.5
    assert r["cvss_v31_gravedad"] == "HIGH"
    assert r["cvss_v30_puntuacion"] == 6.1
    assert r["cvss_v40_puntuacion"] == 8.0
    assert r["cvss_v2_puntuacion"] is None
    assert r["cwe"] == ["CWE-79", "CWE-89"]
    assert r["referencias"] == [
        {"url": "https://a.example", "tags": ["Patch", "Vendor Advisory"]},
        {"url": "https://b.example", "tags": []},
    ]


def test_filas_cpe_incluye_nodos_hijos_rangos_y_jerarquia():
    filas = n.filas_cpe(CVE, 2024)
    assert len(filas) == 2
    a, o = filas
    assert a["criteria"].startswith("cpe:2.3:a:acme:product")
    assert (a["inicio_incluido"], a["fin_excluido"]) == ("1.0", "2.0")
    assert (a["config_idx"], a["node_id"]) == (0, "0")
    assert o["criteria"].startswith("cpe:2.3:o:acme:os")
    assert o["fin_incluido"] == "3.0"
    assert (o["config_idx"], o["node_id"]) == (0, "0.0")


def test_metrica_vacia_y_cwe_sin_duplicados():
    assert n._metrica({}, "cvssMetricV31") == {
        "puntuacion": None, "gravedad": None, "vector": None}
    assert n._cwe({"weaknesses": []}) == []


def test_validaciones_deterministas_rechazan_datos_invalidos():
    ahora = datetime.now(timezone.utc)
    fila = _fila_valida()
    assert n.validar_cve_fila(fila, ahora) == []

    invalidas = [
        {**fila, "cve_id": "CVE-24-1"},
        {**fila, "cvss_v31_puntuacion": True},
        {**fila, "cvss_v31_puntuacion": math.nan},
        {**fila, "cvss_v31_puntuacion": 11.0},
        {**fila, "publicado": (ahora + timedelta(days=1)).isoformat()},
        {**fila, "modificado": "no-es-fecha"},
    ]
    motivos = [n.validar_cve_fila(f, ahora) for f in invalidas]
    assert all(m for m in motivos)
    assert motivos[0][0][0] == "cve_id_invalido"
    assert motivos[2][0][0] == "cvss_fuera_de_rango"

    assert n.validar_epss_fila(
        {"cve_id": "CVE-2024-0001", "epss": 2.0, "percentil": 0.5})[0][0] == \
        "probabilidad_fuera_de_rango"
    assert n.validar_kev_fila({
        "cve_id": "CVE-2024-0001", "fecha_alta": "2024-01-01",
        "fecha_limite": "2099-01-01"}) == []
    assert n.validar_epss_fila(
        {"cve_id": "CVE-2024-0001", "epss": 0.5, "percentil": 0.5}) == []


def test_normalizar_nvd_dedup_recent_modified_y_rechazos(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    salida = tmp_path / "clean"
    temporales = tmp_path / "tmp"
    rechazados = tmp_path / "rechazados"
    nvd = raw / "nvd"
    nvd.mkdir(parents=True)
    monkeypatch.setattr(n, "DIR_NVD", nvd)
    monkeypatch.setattr(n, "DIR_OUT", salida)
    monkeypatch.setattr(n, "DIR_TMP", temporales)
    monkeypatch.setattr(n, "DIR_RECHAZADOS", rechazados)

    viejo = {
        **CVE,
        "lastModified": "2024-01-01T00:00:00.000",
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{
            "vulnerable": True,
            "criteria": "cpe:2.3:a:acme:product:1.0:*:*:*:*:*:*:*",
        }]}]}],
    }
    nuevo = {
        **CVE,
        "lastModified": "2024-05-01T00:00:00.000",
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{
            "vulnerable": True,
            "criteria": "cpe:2.3:a:acme:product:2.0:*:*:*:*:*:*:*",
        }]}]}],
    }
    otro_anio = {**CVE, "id": "CVE-2023-9999",
                 "lastModified": "2023-05-01T00:00:00.000",
                 "configurations": []}
    invalido = {**CVE, "id": "NO-ES-UN-CVE"}

    _escribir_nvd(nvd / "nvdcve-2.0-2024.json.gz", [viejo, invalido])
    _escribir_nvd(nvd / "nvdcve-2.0-modified.json.gz", [nuevo, otro_anio])
    _escribir_nvd(nvd / "nvdcve-2.0-recent.json.gz", [nuevo])

    log = logging.getLogger("test.cve.normalizar")
    n.normalizar_nvd(log)

    particion = pl.read_parquet(salida / "cve-2024.parquet")
    assert particion.height == 1
    assert particion["modificado"][0] == "2024-05-01T00:00:00.000"
    assert particion["cvss_v30_puntuacion"][0] == 6.1
    assert particion["referencias"].to_list()[0] == [
        {"url": "https://a.example", "tags": ["Patch", "Vendor Advisory"]},
        {"url": "https://b.example", "tags": []},
    ]
    assert (salida / "cve-2023.parquet").exists()
    assert "NO-ES-UN-CVE" in (rechazados / "cve.jsonl").read_text(encoding="utf-8")

    n.combinar(log)
    assert pl.read_parquet(salida / "cve.parquet").height == 2
    cpe = pl.read_parquet(salida / "cve_cpe.parquet")
    assert cpe.height == 1
    assert cpe["criteria"][0] == "cpe:2.3:a:acme:product:2.0:*:*:*:*:*:*:*"
    assert not list(salida.glob("*.tmp"))


def test_normalizar_kev_epss_enriquecer_y_rechazos(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    salida = tmp_path / "clean"
    rechazados = tmp_path / "rechazados"
    kev_dir = raw / "kev"
    epss_dir = raw / "epss"
    kev_dir.mkdir(parents=True)
    epss_dir.mkdir(parents=True)
    salida.mkdir(parents=True)
    monkeypatch.setattr(n, "DIR_KEV", kev_dir)
    monkeypatch.setattr(n, "DIR_EPSS", epss_dir)
    monkeypatch.setattr(n, "DIR_OUT", salida)
    monkeypatch.setattr(n, "DIR_RECHAZADOS", rechazados)

    (kev_dir / "known_exploited_vulnerabilities-2024-01-01.json").write_text(
        json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2024-12345", "vendorProject": "Acme",
             "product": "Product", "vulnerabilityName": "X",
             "dateAdded": "2024-01-01", "shortDescription": "D",
             "requiredAction": "A", "dueDate": "2024-02-01",
             "knownRansomwareCampaignUse": "Unknown", "notes": "",
             "cwes": ["CWE-79"]},
            {"cveID": "INVALIDO", "dateAdded": "2024-01-01"},
        ]}), encoding="utf-8")

    with gzip.open(epss_dir / "epss_scores-2024-01-01.csv.gz", "wt",
                   encoding="utf-8") as f:
        f.write("#score_date:2024-01-01T00:00:00Z\n")
        f.write("cve,epss,percentile\n")
        f.write("CVE-2024-12345,0.5,0.9\n")
        f.write("CVE-2024-00002,2.0,0.9\n")
        f.write("INVALIDO,0.1,0.1\n")

    fila = _fila_valida()
    pl.DataFrame([fila], schema=n.SCHEMA_CVE).write_parquet(
        salida / "cve-2024.parquet")

    log = logging.getLogger("test.cve.normalizar")
    n.combinar(log)
    n.normalizar_kev(log)
    n.normalizar_epss(log)
    n.enriquecer(log)

    assert pl.read_parquet(salida / "kev.parquet").height == 1
    assert pl.read_parquet(salida / "epss.parquet").height == 1
    enriquecido = pl.read_parquet(salida / "cve_enriquecido.parquet")
    assert enriquecido["en_kev"][0] is True
    assert enriquecido["epss"][0] == 0.5
    assert "INVALIDO" in (rechazados / "kev.jsonl").read_text(encoding="utf-8")
    assert "CVE-2024-00002" in (rechazados / "epss.jsonl").read_text(
        encoding="utf-8")


def test_main_solo_kev_no_recalcula_nvd(tmp_path, monkeypatch):
    monkeypatch.setattr(n, "DIR_OUT", tmp_path)
    llamadas = []

    def fallo(_log):
        raise AssertionError("no debería ejecutarse")

    monkeypatch.setattr(n, "configurar_log", lambda: logging.getLogger("test"))
    monkeypatch.setattr(n, "normalizar_nvd", fallo)
    monkeypatch.setattr(n, "combinar", fallo)
    monkeypatch.setattr(n, "normalizar_kev", lambda log: llamadas.append("kev"))
    monkeypatch.setattr(n, "normalizar_epss", lambda log: llamadas.append("epss"))
    monkeypatch.setattr(n, "escribir_manifiesto", lambda log: None)
    monkeypatch.setattr(sys, "argv", ["normalizar", "--kev"])

    n.main()
    assert llamadas == ["kev"]
