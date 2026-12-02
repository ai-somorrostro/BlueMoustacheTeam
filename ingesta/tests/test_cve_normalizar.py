"""Pruebas de la normalización de CVE del NVD (sin red ni ficheros externos)."""
import gzip
import io
import json
import logging
import math
import sys
import zipfile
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


CVE5 = {
    "cveMetadata": {
        "cveId": "CVE-2024-12345",
        "state": "PUBLISHED",
        "datePublished": "2024-02-01T10:00:00.000Z",
        "dateUpdated": "2024-05-01T10:00:00.000Z",
    },
    "containers": {"cna": {
        "descriptions": [
            {"lang": "es", "value": "Descripción en español"},
            {"lang": "en", "value": "English description"},
        ],
        "metrics": [{"cvssV3_1": {"baseScore": "9.8", "baseSeverity": "CRITICAL",
                                  "vectorString": "CVSS:3.1/X"}}],
        "problemTypes": [{"descriptions": [
            {"cweId": "CWE-79"}, {"cweId": "CWE-79"}]}],
        "references": [
            {"url": "https://a.example", "tags": ["Patch"]},
            {"url": "https://a.example", "tags": ["Vendor Advisory"]},
        ],
    }},
}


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


def test_normalizar_kev_epss_y_rechazos(tmp_path, monkeypatch):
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

    assert pl.read_parquet(salida / "kev.parquet").height == 1
    assert pl.read_parquet(salida / "epss.parquet").height == 1
    assert not (salida / "cve_enriquecido.parquet").exists()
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


def test_fila_cvelistv5_extrae_metricas_cwe_y_referencias():
    r = n.fila_cvelistv5(CVE5, 2024)
    assert r["cve_id"] == "CVE-2024-12345"
    assert r["fuente"] == "cvelistv5"
    assert r["modificado"] == "2024-05-01T10:00:00.000Z"
    assert r["descripcion"] == "English description"
    assert r["cvss_v31_puntuacion"] == 9.8
    assert r["cvss_v31_gravedad"] == "CRITICAL"
    assert r["cwe"] == ["CWE-79"]
    assert r["referencias"] == [{
        "url": "https://a.example", "tags": ["Patch", "Vendor Advisory"]}]
    assert n.validar_cve_fila(r) == []


def test_normalizar_cvelistv5_dedup_y_rechazos(tmp_path, monkeypatch):
    raw = tmp_path / "raw" / "cvelistv5"
    salida = tmp_path / "clean"
    temporales = tmp_path / "tmp"
    rechazados = tmp_path / "rechazados"
    raw.mkdir(parents=True)
    monkeypatch.setattr(n, "DIR_CVELISTV5", raw)
    monkeypatch.setattr(n, "DIR_OUT", salida)
    monkeypatch.setattr(n, "DIR_TMP", temporales)
    monkeypatch.setattr(n, "DIR_RECHAZADOS", rechazados)

    viejo = {**CVE5, "cveMetadata": {
        **CVE5["cveMetadata"], "dateUpdated": "2024-01-01T00:00:00.000Z"}}
    interno = io.BytesIO()
    with zipfile.ZipFile(interno, "w") as z:
        z.writestr("cves/2024/12xxx/CVE-2024-12345.json", json.dumps(viejo))
        z.writestr("cves/2024/12xxx/CVE-2024-12345-dup.json",
                   json.dumps(CVE5))
        z.writestr("cves/2024/12xxx/NO-CVE.json",
                   json.dumps({**CVE5, "cveMetadata": {"cveId": "NO-CVE"}}))
        z.writestr("cves/delta.json", json.dumps([{"cveMetadata": {}}]))
    with zipfile.ZipFile(raw / "2024-06-01_all_CVEs_at_midnight.zip", "w") as z:
        z.writestr("cves.zip", interno.getvalue())

    n.normalizar_cvelistv5(logging.getLogger("test.cve.normalizar"))

    df = pl.read_parquet(salida / "cvelistv5.parquet")
    assert df.height == 1
    assert df["modificado"][0] == "2024-05-01T10:00:00.000Z"
    assert df["fuente"][0] == "cvelistv5"
    assert "NO-CVE" in (rechazados / "cvelistv5.jsonl").read_text(
        encoding="utf-8")
    assert not list(salida.glob("*.tmp"))


def test_combinar_prefiere_nvd_en_empate(tmp_path, monkeypatch):
    salida = tmp_path / "clean"
    salida.mkdir()
    monkeypatch.setattr(n, "DIR_OUT", salida)
    nvd = {**_fila_valida(), "modificado": "2024-05-01T00:00:00.000",
           "descripcion": "NVD"}
    cve5 = {**n.fila_cvelistv5(CVE5, 2024),
            "modificado": "2024-05-01T00:00:00.000", "descripcion": "CVE5"}
    pl.DataFrame([nvd], schema=n.SCHEMA_CVE).write_parquet(
        salida / "cve-2024.parquet")
    pl.DataFrame([cve5], schema=n.SCHEMA_CVE).write_parquet(
        salida / "cvelistv5.parquet")

    n.combinar(logging.getLogger("test.cve.normalizar"))

    df = pl.read_parquet(salida / "cve.parquet")
    assert df.height == 1
    assert df["fuente"][0] == "nvd"
    assert df["descripcion"][0] == "NVD"


def test_combinar_conserva_cpe_si_gana_cvelistv5(tmp_path, monkeypatch):
    salida = tmp_path / "clean"
    salida.mkdir()
    monkeypatch.setattr(n, "DIR_OUT", salida)
    nvd = {**_fila_valida(), "modificado": "2024-04-01T00:00:00.000"}
    cve5 = {**n.fila_cvelistv5(CVE5, 2024),
            "modificado": "2024-05-01T00:00:00.000"}
    pl.DataFrame([nvd], schema=n.SCHEMA_CVE).write_parquet(
        salida / "cve-2024.parquet")
    pl.DataFrame([cve5], schema=n.SCHEMA_CVE).write_parquet(
        salida / "cvelistv5.parquet")
    pl.DataFrame([{
        "cve_id": "CVE-2024-12345", "anio": 2024,
        "criteria": "cpe:2.3:a:acme:product:*:*:*:*:*:*:*:*",
        "match_criteria_id": "ABC", "vulnerable": True,
        "inicio_incluido": "1.0", "inicio_excluido": None,
        "fin_incluido": None, "fin_excluido": "2.0", "operador": "OR",
        "negado": False, "config_idx": 0, "node_id": "0",
        "modificado": "2024-04-01T00:00:00.000",
    }], schema=n.SCHEMA_CPE).write_parquet(salida / "cpe-2024.parquet")

    n.combinar(logging.getLogger("test.cve.normalizar"))

    assert pl.read_parquet(salida / "cve.parquet")["fuente"][0] == "cvelistv5"
    assert pl.read_parquet(salida / "cve_cpe.parquet").height == 1


def test_normalizar_cwe_con_jerarquia(tmp_path, monkeypatch):
    raw = tmp_path / "raw" / "cwe"
    salida = tmp_path / "clean"
    raw.mkdir(parents=True)
    monkeypatch.setattr(n, "DIR_CWE", raw)
    monkeypatch.setattr(n, "DIR_OUT", salida)

    xml = """<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8">
      <Weaknesses>
        <Weakness ID="79" Name="XSS" Abstraction="Base" Structure="Simple"
                  Status="Draft">
          <Description>Cross-site scripting</Description>
          <Related_Weaknesses>
            <Related_Weakness Nature="ChildOf" CWE_ID="20" Ordinal="Primary"/>
            <Related_Weakness Nature="PeerOf" CWE_ID="116"/>
          </Related_Weaknesses>
        </Weakness>
      </Weaknesses>
    </Weakness_Catalog>"""
    with zipfile.ZipFile(raw / "cwec-2024-01-01.xml.zip", "w") as z:
        z.writestr("cwec_v5.0.xml", xml)

    n.normalizar_cwe(logging.getLogger("test.cve.normalizar"))

    df = pl.read_parquet(salida / "cwe.parquet")
    assert df.height == 1
    assert df["cwe_id"][0] == "CWE-79"
    assert df["nombre"][0] == "XSS"
    assert df["descripcion"][0] == "Cross-site scripting"
    assert df["padres"].to_list()[0] == ["CWE-20"]
