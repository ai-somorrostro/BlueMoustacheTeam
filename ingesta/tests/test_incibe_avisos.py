"""Pruebas del scraper de avisos con HTML guardado (no usan internet)."""
import json
import logging
from datetime import date
from pathlib import Path

import pytest

from ingesta.scrapers import base
from ingesta.scrapers.base import calcular_hash, parsear_robots
from ingesta.scrapers.incibe_avisos import (
    IncibeAvisos,
    _importancia,
    parsear_detalle,
    parsear_listado,
)

FIXTURES = Path(__file__).parent / "fixtures" / "incibe"
BASE = "https://www.incibe.es/incibe-cert/alerta-temprana/avisos"
HOY = date(2026, 12, 1)
CFG = {
    "url_base": BASE,
    "pausa_segundos": 0,
    "timeout_segundos": 1,
    "user_agent": "pruebas",
}


def leer(nombre):
    return (FIXTURES / nombre).read_text(encoding="utf-8", errors="ignore")


def test_listado_devuelve_nueve_avisos_y_ultima_pagina():
    urls, ultima = parsear_listado(leer("listado_avisos.html"), BASE)
    assert len(urls) == 9
    assert all(u.startswith(BASE + "/") for u in urls)
    assert ultima is not None and ultima > 100


def test_detalle_campos_principales():
    r = parsear_detalle(leer("aviso_detalle.html"))
    assert r["id"] == "INCIBE-2026-955"
    assert r["titulo"].startswith("Cross-Site Scripting almacenado")
    assert r["fecha"] == "2026-11-26"
    assert (r["importancia_num"], r["importancia_texto"]) == (3, "Media")
    assert "2025.1.11" in r["recursos_afectados"]
    assert "2025.1.14" in r["solucion"]
    assert r["detalle"].startswith("CVE-2026-135899: ")


def test_detalle_tabla_cve_referencias_y_etiquetas():
    r = parsear_detalle(leer("aviso_detalle.html"))
    assert r["cves"] == [{"id": "CVE-2026-135899", "severidad": "Media",
                          "explotacion": "No", "fabricante": "JOBROUTER"}]
    assert r["cve_ids"] == ["CVE-2026-135899"]
    assert any("jobrouter.com" in ref["url"] for ref in r["referencias"])
    assert "XSS" in r["etiquetas"] and "+" not in r["etiquetas"] and "-" not in r["etiquetas"]


def test_detalle_cve_ids_sin_duplicados_y_vacio():
    from bs4 import BeautifulSoup
    html = leer("aviso_detalle.html")
    soup = BeautifulSoup(html, "lxml")
    tbody = soup.select_one(".field--name-field-cve-table tbody")
    fila_orig = tbody.select_one("tr")
    # Duplicamos la fila existente y añadimos otra distinta
    tbody.append(BeautifulSoup(str(fila_orig), "lxml").tr)
    extra = BeautifulSoup(
        "<tr><td>CVE-2026-999999</td><td>Alta</td><td>Sí</td><td>ACME</td></tr>",
        "lxml",
    ).tr
    tbody.append(extra)

    r_dup = parsear_detalle(str(soup))
    assert len(r_dup["cves"]) == 3
    assert r_dup["cve_ids"] == ["CVE-2026-135899", "CVE-2026-999999"]

    html_sin_cves = html.replace("field--name-field-cve-table", "field--name-otra-tabla")
    r_vacio = parsear_detalle(html_sin_cves)
    assert r_vacio["cves"] == []
    assert r_vacio["cve_ids"] == []
    assert r_vacio["tiene_cves"] is False


def test_hash_estable_y_sensible_a_cambios():
    r = parsear_detalle(leer("aviso_detalle.html"))
    assert calcular_hash(r) == calcular_hash(dict(r, scraped_at="otro"))  # ignora scraped_at
    assert calcular_hash(r) != calcular_hash(dict(r, solucion="otra"))


def test_robots_permite_avisos_y_bloquea_busqueda():
    rp = parsear_robots(leer("robots.txt"))
    ua = "BlueMustacheTeam-Educativo/1.0"
    assert rp.can_fetch(ua, BASE + "?page=3")
    assert rp.can_fetch(ua, BASE + "/uso-de-credenciales-codificadas-en-bizum-pay-para-android")
    assert not rp.can_fetch(ua, "https://www.incibe.es/search?keys=cve")
    assert not rp.can_fetch(ua, "https://www.incibe.es/solr-search")

# ----------------------------------------------------------------- campos derivados y validación
def aviso(**cambios):
    """Registro del fixture con los cambios indicados."""
    return {**parsear_detalle(leer("aviso_detalle.html")), **cambios}


def fuente(monkeypatch, **extra):
    """Instancia la fuente sin crear ficheros de log ni usar la red."""
    monkeypatch.setattr(base, "configurar_log", lambda: logging.getLogger("pruebas"))
    f = IncibeAvisos({**CFG, **extra})
    f.hoy = HOY
    return f


def test_items_por_pagina_de_avisos():
    assert IncibeAvisos.ITEMS_POR_PAGINA == 9


def test_campos_tiene_marcan_las_secciones_del_fixture():
    r = parsear_detalle(leer("aviso_detalle.html"))
    assert r["tiene_solucion"] is True
    assert r["tiene_recursos"] is True
    assert r["tiene_cves"] is True


def test_validar_acepta_el_aviso_del_fixture(monkeypatch):
    assert fuente(monkeypatch).validar(aviso()) == (True, "")


@pytest.mark.parametrize("cambios, motivo", [
    ({"id": None}, "id_ausente"),
    ({"id": ""}, "id_ausente"),
    ({"fecha": "26/11/2026"}, "fecha_invalida"),
    ({"fecha": "2026-02-31"}, "fecha_invalida"),
    ({"fecha": "2026-12-03"}, "fecha_futura"),
    ({"importancia_num": 0}, "importancia_fuera_de_rango"),
    ({"importancia_num": 6}, "importancia_fuera_de_rango"),
    ({"importancia_num": "3"}, "importancia_fuera_de_rango"),
])
def test_validar_rechaza_lo_objetivamente_invalido(monkeypatch, cambios, motivo):
    assert fuente(monkeypatch).validar(aviso(**cambios)) == (False, motivo)


def test_validar_tolera_un_dia_de_margen_por_la_zona_horaria(monkeypatch):
    f = fuente(monkeypatch)
    assert f.validar(aviso(fecha="2026-12-02")) == (True, "")  # hoy + 1
    assert f.validar(aviso(fecha="2026-12-03")) == (False, "fecha_futura")


def test_hoy_se_puede_inyectar_por_parametro(monkeypatch):
    f = fuente(monkeypatch)
    assert f.validar(aviso(fecha="2026-11-26"), hoy=date(2026, 11, 27)) == (True, "")
    assert f.validar(aviso(fecha="2026-11-26"), hoy=date(2026, 11, 20)) == \
           (False, "fecha_futura")


@pytest.mark.parametrize("cambios", [
    {"solucion": None, "tiene_solucion": False},
    {"recursos_afectados": None, "tiene_recursos": False},
    {"cves": [], "tiene_cves": False},
    {"fecha": None},
    {"importancia_num": None},
])
def test_validar_no_rechaza_campos_que_faltan(monkeypatch, cambios):
    """Lo que falta solo se marca con tiene_*; nunca es motivo de rechazo."""
    assert fuente(monkeypatch).validar(aviso(**cambios)) == (True, "")


def test_un_rechazo_de_validacion_acaba_en_rechazados(monkeypatch, tmp_path):
    """Un registro inválido no llega a data/clean: se anota en data/rechazados."""
    monkeypatch.setattr(base, "RAIZ", tmp_path)
    f = fuente(monkeypatch)
    f.hoy = date(2025, 1, 1)  # el aviso del fixture (2026-11-26) sería futuro
    f.listar = lambda max_paginas=None: iter([[BASE + "/aviso-de-prueba"]])
    f.descargar = lambda url, cache=False: leer("aviso_detalle.html")
    f._cargar_robots = lambda url: setattr(
        f, "robots", type("R", (), {"can_fetch": lambda *a, **k: True})())

    f.ejecutar()

    assert f.salida.exists() and f.salida.read_text(encoding="utf-8") == ""

    rechazados = f.salida_rechazados.read_text(encoding="utf-8").strip().splitlines()
    assert len(rechazados) == 1
    r = json.loads(rechazados[0])
    assert (r["tipo"], r["motivo"]) == ("validacion", "fecha_futura")
    assert r["url"] == BASE + "/aviso-de-prueba"
    assert f.salida_rechazados == tmp_path / "data" / "rechazados" / f"{f.nombre}.jsonl"


def test_total_estimado_de_avisos_sale_del_paginador(monkeypatch, tmp_path):
    """listar() fija self.ultima_pagina y base.py calcula (ultima + 1) * 9."""
    monkeypatch.setattr(base, "RAIZ", tmp_path)
    _, ultima = parsear_listado(leer("listado_avisos.html"), BASE)
    assert ultima is not None

    f = fuente(monkeypatch)
    f._cargar_robots = lambda url: setattr(
        f, "robots", type("R", (), {"can_fetch": lambda *a, **k: True})())
    f.descargar = lambda url, cache=False: (
        leer("listado_avisos.html") if "page=" in url else leer("aviso_detalle.html")
    )

    stats = f.ejecutar(max_paginas=1)
    assert f.ultima_pagina == ultima
    assert stats["total_fuente_estimado"] == (ultima + 1) * 9


def test_importancia_varias_cifras_y_malformada(monkeypatch):
    assert _importancia("3 - Media") == (3, "Media")
    assert _importancia("10 - Crítica") == (10, "Crítica")
    assert _importancia("Crítica") == (None, "Crítica")
    assert _importancia("3 -   ") == (None, "3 -   ")
    assert _importancia("") == (None, "")
    assert _importancia(None) == (None, None)

    f = fuente(monkeypatch)
    assert f.validar(aviso(importancia_num=10)) == (False, "importancia_fuera_de_rango")
    assert f.validar(aviso(importancia_num=True)) == (False, "importancia_fuera_de_rango")

    html_10 = leer("aviso_detalle.html").replace("3 - Media", "10 - Crítica")
    reg = parsear_detalle(html_10)
    assert reg["importancia_num"] == 10
    assert reg["importancia_texto"] == "Crítica"
    assert f.validar(reg) == (False, "importancia_fuera_de_rango")
