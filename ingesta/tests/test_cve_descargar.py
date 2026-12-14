"""Pruebas de la descarga masiva de CVE sin red ni ficheros externos."""
import gzip
import hashlib
import json
import logging
import zipfile

import pytest
import requests

from ingesta.cve import descargar as d

CFG = {
    "timeout_segundos": 10,
    "pausa_segundos": 0,
    "user_agent": "test",
}


class Respuesta:
    def __init__(self, datos=b"", status=200, texto="", json_data=None):
        self.datos = datos
        self.status_code = status
        self.text = texto
        self.json_data = json_data or {}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size):
        yield self.datos

    def json(self):
        return self.json_data


class Sesion:
    def __init__(self, respuesta=None):
        self.respuesta = respuesta or Respuesta()
        self.llamadas = []

    def get(self, url, **kwargs):
        self.llamadas.append(url)
        return self.respuesta


def _gzip_json(objeto):
    return gzip.compress(json.dumps(objeto).encode("utf-8"))


def test_descargar_verifica_sha_sobre_part_antes_de_mover(tmp_path, monkeypatch):
    monkeypatch.setattr(d, "MANIFIESTO", tmp_path / "_descargas.json")
    monkeypatch.setattr(d, "RAIZ", tmp_path)
    destino = tmp_path / "nvd" / "nvdcve-2.0-2024.json.gz"
    sesion = Sesion(Respuesta(_gzip_json({"vulnerabilities": []})))

    with pytest.raises(RuntimeError):
        d.descargar(sesion, CFG, "https://example.test/x", destino,
                    sha_esperado="0" * 64)

    assert not destino.exists()
    assert not destino.with_name(destino.name + ".part").exists()
    assert not d.MANIFIESTO.exists()


def test_descargar_es_atomica_y_anota_manifiesto(tmp_path, monkeypatch):
    monkeypatch.setattr(d, "MANIFIESTO", tmp_path / "cve" / "_descargas.json")
    monkeypatch.setattr(d, "RAIZ", tmp_path)
    origen = {"vulnerabilities": []}
    dato = _gzip_json(origen)
    esperado = hashlib.sha256(json.dumps(origen).encode("utf-8")).hexdigest().upper()
    destino = tmp_path / "nvd" / "nvdcve-2.0-2024.json.gz"
    sesion = Sesion(Respuesta(dato))

    assert d.descargar(sesion, CFG, "https://example.test/x", destino,
                       sha_esperado=esperado)
    assert destino.read_bytes() == dato
    assert not destino.with_name(destino.name + ".part").exists()
    manifiesto = json.loads(d.MANIFIESTO.read_text(encoding="utf-8"))
    assert manifiesto[0]["ruta"] == "nvd/nvdcve-2.0-2024.json.gz"


def test_descargar_sin_forzar_no_pide_la_url(tmp_path, monkeypatch):
    monkeypatch.setattr(d, "RAIZ", tmp_path)
    destino = tmp_path / "x.json.gz"
    destino.write_bytes(b"ya existe")
    sesion = Sesion()
    assert d.descargar(sesion, CFG, "https://example.test/x", destino) is False
    assert sesion.llamadas == []


def test_nvd_sin_meta_no_redescarga_lo_existente(tmp_path, monkeypatch):
    monkeypatch.setattr(d, "DIR_RAW", tmp_path)
    monkeypatch.setattr(d, "_sha256_meta", lambda *args: None)
    llamado = []
    monkeypatch.setattr(d, "descargar", lambda *args, **kwargs: llamado.append(1))

    destino = tmp_path / "nvd" / "nvdcve-2.0-2024.json.gz"
    destino.parent.mkdir(parents=True)
    destino.write_bytes(b"existente")
    cfg = {"nvd": {"url_base": "https://example.test", "ficheros_extra": []}}
    d.descargar_nvd(Sesion(), cfg, 2024, 2024, False,
                    logging.getLogger("test.cve.descargar"))
    assert llamado == []


def test_pausa_entre_peticiones(monkeypatch):
    dormido = []
    monkeypatch.setattr(d.time, "monotonic", lambda: 10.0)
    monkeypatch.setattr(d.time, "sleep", lambda s: dormido.append(s))
    sesion = Sesion()
    sesion._cve_ultima_peticion = 9.0
    d._pausar(sesion, {"pausa_segundos": 2})
    assert dormido == [1.0]


def test_validar_kev_y_epss(tmp_path):
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-1"}]}),
                   encoding="utf-8")
    d.validar_kev(kev)

    kev.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    with pytest.raises(ValueError):
        d.validar_kev(kev)

    epss = tmp_path / "epss.csv.gz"
    with gzip.open(epss, "wt", encoding="utf-8") as f:
        f.write("#score_date:2024-01-01T00:00:00Z\n")
        f.write("cve,epss,percentile\nCVE-2024-1,0.5,0.9\n")
    d.validar_epss(epss)

    with gzip.open(epss, "wt", encoding="utf-8") as f:
        f.write("#score_date:2024-01-01T00:00:00Z\n")
        f.write("cve,otra\nCVE-2024-1,0.5\n")
    with pytest.raises(ValueError):
        d.validar_epss(epss)


def test_validar_zips_cvelistv5_y_cwe(tmp_path):
    import io

    cve = tmp_path / "cves.zip"
    interno = io.BytesIO()
    with zipfile.ZipFile(interno, "w") as z:
        z.writestr("cves/2024/CVE-2024-1.json", json.dumps({"cveMetadata": {}}))
    with zipfile.ZipFile(cve, "w") as z:
        z.writestr("cves.zip", interno.getvalue())
    d.validar_cvelistv5(cve)

    cve.write_bytes(b"no es un zip")
    with pytest.raises(ValueError):
        d.validar_cvelistv5(cve)

    cwe = tmp_path / "cwe.zip"
    with zipfile.ZipFile(cwe, "w") as z:
        z.writestr("cwec_v5.0.xml", "<Weakness_Catalog/>")
    d.validar_cwe(cwe)

    with zipfile.ZipFile(cwe, "w") as z:
        z.writestr("leeme.txt", "sin xml")
    with pytest.raises(ValueError):
        d.validar_cwe(cwe)


def test_asset_cvelistv5_elige_el_baseline(monkeypatch):
    cfg = {
        "timeout_segundos": 10,
        "cvelistv5": {
            "url_api": "https://api.example/releases/latest",
            "patron_asset": "_all_CVEs_at_midnight.zip",
        },
    }
    resp = Respuesta(json_data={"assets": [
        {"name": "delta.zip", "browser_download_url": "https://x/delta.zip"},
        {"name": "2026-12-02_all_CVEs_at_midnight.zip.zip",
         "browser_download_url": "https://x/baseline.zip"},
    ]})
    url, nombre = d._asset_cvelistv5(
        Sesion(resp), cfg, logging.getLogger("test.cve.descargar"))
    assert url == "https://x/baseline.zip"
    assert nombre == "2026-12-02_all_CVEs_at_midnight.zip.zip"
