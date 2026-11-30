"""Pruebas del scraper de vulnerabilidades con HTML guardado (sin internet)."""
import logging
from pathlib import Path

import pytest
from bs4 import BeautifulSoup

# El feed de INCIBE es un RSS no estándar con HTML en crudo dentro: se parsea
# a propósito con el parser de HTML, así que se silencia el aviso de bs4.
pytestmark = pytest.mark.filterwarnings("ignore::bs4.XMLParsedAsHTMLWarning")

from ingesta.scrapers import base
from ingesta.scrapers.incibe_vulnerabilidades import (
    IncibeVulnerabilidades,
    parsear_detalle,
    parsear_listado,
)

FIXTURES = Path(__file__).parent / "fixtures" / "incibe"
BASE = "https://www.incibe.es/incibe-cert/alerta-temprana/vulnerabilidades"
CFG = {
    "url_base": BASE,
    "pausa_segundos": 0,
    "timeout_segundos": 1,
    "max_paginas_por_defecto": 2,
    "user_agent": "pruebas",
}


def leer(nombre):
    return (FIXTURES / nombre).read_text(encoding="utf-8", errors="ignore")


def fuente(monkeypatch, **extra):
    """Instancia la fuente sin crear ficheros de log ni usar la red."""
    monkeypatch.setattr(base, "configurar_log", lambda: logging.getLogger("pruebas"))
    return IncibeVulnerabilidades({**CFG, **extra})


# --------------------------------------------------------------------- listado
def test_listado_trae_los_doce_cve_de_la_pagina():
    urls, ultima, meta = parsear_listado(leer("vulnerabilidades_listado.html"), BASE)
    assert len(urls) == 12
    assert len(meta) == 12
    assert all(u.startswith(BASE + "/cve-") for u in urls)
    assert urls[0].endswith("cve-2026-138358")
    assert ultima == 35858


def test_listado_descarta_enlaces_de_menu_y_no_cve():
    urls, _, _ = parsear_listado(leer("vulnerabilidades_listado.html"), BASE)
    prohibidos = ("asignacion-publicacion-cve", "avisos-cna", "cna-participantes",
                  "cve-coordinados", "/feed")
    assert not any(prohibido in url for url in urls for prohibido in prohibidos)
    assert all("cve-" in u for u in urls)


def test_listado_pagina_2_no_repite_la_pagina_1():
    p1, _, _ = parsear_listado(leer("vulnerabilidades_listado.html"), BASE)
    p2, ultima, _ = parsear_listado(leer("vulnerabilidades_listado_p2.html"), BASE)
    assert len(p2) == 12
    assert not set(p1) & set(p2)
    assert ultima == 35858
    assert p2[0].endswith("cve-2026-124303")


def test_tope_por_defecto_y_max_paginas(monkeypatch):
    f = fuente(monkeypatch)
    pedidas = []

    def descargar_falso(url, cache=False):
        pedidas.append(url)
        return leer("vulnerabilidades_listado.html")

    f.descargar = descargar_falso
    assert len(list(f.listar())) == 2  # tope de fuentes.yml
    assert pedidas[-1].endswith("page=1")
    assert len(list(f.listar(max_paginas=1))) == 1  # --max-paginas manda


# --------------------------------------------------------------------- detalle
def test_detalle_identificacion_y_fechas():
    r = parsear_detalle(leer("vulnerabilidades_detalle.html"))
    assert r["id"] == "CVE-2026-138335"
    assert r["fecha"] == "2026-11-30"
    assert r["fecha_modificacion"] == "2026-11-30"
    assert r["gravedad"] == "MEDIA"
    assert r["gravedad_num"] == 3


def test_detalle_cwe():
    r = parsear_detalle(leer("vulnerabilidades_detalle.html"))
    assert r["cwe"]["id"] == "CWE-22"
    assert r["cwe"]["url"] == "https://cwe.mitre.org/data/definitions/22.html"
    assert r["cwe"]["nombre"].startswith("Limitación incorrecta de nombre de ruta")


def test_detalle_las_tres_versiones_cvss():
    cvss = parsear_detalle(leer("vulnerabilidades_detalle.html"))["cvss"]
    assert cvss["v4"]["vector"].startswith("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N")
    assert cvss["v4"]["puntuacion"] == 5.5
    assert cvss["v4"]["gravedad"] == "MEDIA"
    assert cvss["v3"]["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"
    assert cvss["v3"]["puntuacion"] == 7.3
    assert cvss["v3"]["gravedad"] == "ALTA"
    assert cvss["v2"]["vector"] == "AV:N/AC:L/Au:N/C:P/I:P/A:P"
    assert cvss["v2"]["puntuacion"] == 7.5
    assert cvss["v2"]["gravedad"] == "ALTA"


def test_detalle_metricas_por_etiqueta():
    cvss = parsear_detalle(leer("vulnerabilidades_detalle.html"))["cvss"]
    assert cvss["v4"]["metricas"] == {
        "AV": "A través de red", "AC": "Bajo", "AT": "Ninguno", "PR": "Ninguno",
        "UI": "Ninguno", "VC": "Bajo", "VI": "Bajo", "VA": "Bajo",
        "SC": "Ninguno", "SI": "Ninguno", "SA": "Ninguno", "E": "POC",
    }
    assert cvss["v3"]["metricas"]["S"] == "Sin modificar"
    assert set(cvss["v3"]["metricas"]) == {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    assert cvss["v2"]["metricas"]["Au"] == "Ninguno"
    assert set(cvss["v2"]["metricas"]) == {"AV", "AC", "Au", "C", "I", "A"}


def test_detalle_descripcion_y_referencias():
    r = parsear_detalle(leer("vulnerabilidades_detalle.html"))
    assert r["descripcion"].startswith("*** Pendiente de traducción *** A flaw has been found")
    assert len(r["referencias"]) >= 9
    assert all(ref["url"].startswith("https://") for ref in r["referencias"])
    assert any("cshum/imagor" in ref["url"] for ref in r["referencias"])


def test_detalle_incluye_idioma_del_listado(monkeypatch):
    urls, _, meta = parsear_listado(leer("vulnerabilidades_listado.html"), BASE)
    url = next(u for u in urls if u.endswith("cve-2026-138335"))
    f = fuente(monkeypatch)
    f.meta.update(meta)
    assert f.parsear(leer("vulnerabilidades_detalle.html"), url)["idioma"] == "Inglés"


# ------------------------------------------------------------------------ feed
def test_feed_replica_los_diez_primeros_del_listado():
    """El feed no es RSS estándar: no trae <item>, sino 10 <article> en crudo.

    Este test fija el formato del fixture. El parser del feed no se implementa
    en el scraper hasta que se apruebe la estrategia de actualización.
    """
    feed = BeautifulSoup(leer("vulnerabilidades_feed.xml"), "lxml")
    assert feed.select("item") == []
    articulos = feed.select("article.node--type-vulnerabilidad")
    assert len(articulos) == 10

    cves = [a.select_one(".field--name-title").get_text(strip=True) for a in articulos]
    p1, _, _ = parsear_listado(leer("vulnerabilidades_listado.html"), BASE)
    assert cves == [u.rsplit("/", 1)[-1].upper() for u in p1[:10]]

    primero = articulos[0]
    assert primero.select_one(".field--name-field-vul-publication-date time")["datetime"] == "2026-11-30"
    assert primero.select_one(".field--name-field-vul-last-modification time")["datetime"] == "2026-11-30"
    assert primero.select_one(".field--name-field-vulnerability-type .field__item").get_text(strip=True) == "CWE-77"
    assert primero.select_one(".field--name-field-vul-severity-40 .field__item").get_text(strip=True) == "8.60"
    assert len(primero.select(".field--name-field-vul-referencias a[href]")) == 6
