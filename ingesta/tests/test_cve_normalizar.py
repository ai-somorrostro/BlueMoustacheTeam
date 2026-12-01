"""Pruebas de la normalización de CVE del NVD (sin red ni ficheros externos)."""
from ingesta.cve.normalizar import _cwe, _metrica, fila_cve, filas_cpe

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
    "references": [{"url": "https://a.example"}, {"url": "https://a.example"},
                   {"url": "https://b.example"}],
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


def test_fila_cve_prefiere_ingles_y_metrica_primary():
    r = fila_cve(CVE, 2024)
    assert r["cve_id"] == "CVE-2024-12345"
    assert r["anio"] == 2024
    assert r["descripcion"] == "English description"
    assert r["cvss_v31_puntuacion"] == 7.5
    assert r["cvss_v31_gravedad"] == "HIGH"
    assert r["cvss_v40_puntuacion"] == 8.0
    assert r["cvss_v2_puntuacion"] is None
    assert r["cwe"] == ["CWE-79", "CWE-89"]
    assert r["referencias"] == ["https://a.example", "https://b.example"]


def test_filas_cpe_incluye_nodos_hijos_y_rangos():
    filas = filas_cpe(CVE, 2024)
    assert len(filas) == 2
    a, o = filas
    assert a["criteria"].startswith("cpe:2.3:a:acme:product")
    assert (a["inicio_incluido"], a["fin_excluido"]) == ("1.0", "2.0")
    assert o["criteria"].startswith("cpe:2.3:o:acme:os")
    assert o["fin_incluido"] == "3.0"


def test_metrica_vacia_y_cwe_sin_duplicados():
    assert _metrica({}, "cvssMetricV31") == {
        "puntuacion": None, "gravedad": None, "vector": None}
    assert _cwe({"weaknesses": []}) == []
