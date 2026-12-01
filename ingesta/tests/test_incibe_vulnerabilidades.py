"""Pruebas del scraper de vulnerabilidades con HTML guardado (sin internet)."""
import json
import logging
from datetime import date, timedelta
from pathlib import Path

import pytest
from bs4 import BeautifulSoup

from ingesta.scrapers import base
from ingesta.scrapers.incibe_vulnerabilidades import (
    IncibeVulnerabilidades,
    construir_url,
    estimar,
    parsear_detalle,
    parsear_listado,
)

FIXTURES = Path(__file__).parent / "fixtures" / "incibe"
BASE = "https://www.incibe.es/incibe-cert/alerta-temprana/vulnerabilidades"
HOY = date(2026, 11, 30)  # fecha fija para los tests de --dias
CFG = {
    "url_base": BASE,
    "pausa_segundos": 0,
    "timeout_segundos": 1,
    "max_paginas_por_defecto": 2,
    "max_paginas_ventana": 100,
    "max_dias_ventana": 3,
    "user_agent": "pruebas",
}


def leer(nombre):
    return (FIXTURES / nombre).read_text(encoding="utf-8", errors="ignore")


def fuente(monkeypatch, **extra):
    """Instancia la fuente sin crear ficheros de log ni usar la red."""
    monkeypatch.setattr(base, "configurar_log", lambda: logging.getLogger("pruebas"))
    return IncibeVulnerabilidades({**CFG, **extra})


# --------------------------------------------------------------------- URL y estimación
def test_construir_url_sin_ventana():
    assert construir_url(BASE, 2) == f"{BASE}?field_vul_product=&page=2"


def test_construir_url_con_ventana():
    url = construir_url(BASE, 0, "2026-11-23", "2026-11-30")
    assert "field_vul_publication_date%5Bmin%5D=2026-11-23" in url
    assert "field_vul_publication_date%5Bmax%5D=2026-11-30" in url
    assert "field_vul_product=&page=0" in url


def test_estimar_cota_superior():
    e = estimar(267, 2.5)
    assert e == {"paginas": 267, "cves": 3204, "peticiones": 3472, "segundos": 8680}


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


# --------------------------------------------------------------------- ventana de fechas (fixtures del filtro)
def test_ultima_pagina_desde_la_primera_con_filtro():
    urls, ultima, _ = parsear_listado(
        leer("vulnerabilidades_filtro_fecha.html"), BASE, pagina=0)
    assert len(urls) == 12
    assert ultima == 266


def test_ultima_pagina_trae_nueve_y_sus_fechas():
    urls, ultima, _ = parsear_listado(
        leer("vulnerabilidades_filtro_fecha_ultima.html"), BASE, pagina=266)
    assert len(urls) == 9
    assert ultima == 266
    s = BeautifulSoup(leer("vulnerabilidades_filtro_fecha_ultima.html"), "lxml")
    def _tx(n):
        return " ".join(n.get_text(" ", strip=True).split()) if n else None
    for tarjeta in s.select(".node-vulnerabilities-teaser"):
        pub = _tx(tarjeta.select_one(".field-publication-date .date"))
        assert pub == "23/11/2026"
    mod_28 = [t.select_one(".node-title").get_text(strip=True)
              for t in s.select(".node-vulnerabilities-teaser")
              if _tx(t.select_one(".field-last-mod .date")) == "28/11/2026"]
    assert set(mod_28) == {"CVE-2026-134782", "CVE-2026-134735", "CVE-2026-134731"}


def test_ultima_pagina_no_necesita_la_267():
    """En la última página no hay 'Última página' ni 'Siguiente', así que
    parsear_listado con pagina=266 debe devolver ultima=266."""
    _, ultima, _ = parsear_listado(
        leer("vulnerabilidades_filtro_fecha_ultima.html"), BASE, pagina=266)
    assert ultima == 266


def test_configurar_ventana_dias(monkeypatch):
    f = fuente(monkeypatch)
    assert f.configurar_ventana(dias=1, hoy=HOY) == ("2026-11-30", "2026-11-30")
    assert f.configurar_ventana(dias=2, hoy=HOY) == ("2026-11-29", "2026-11-30")
    assert f.configurar_ventana(dias=3, hoy=HOY) == ("2026-11-28", "2026-11-30")


def test_configurar_ventana_desde_hasta(monkeypatch):
    f = fuente(monkeypatch)
    # ventana de 3 días (respeta max_dias_ventana=3)
    assert f.configurar_ventana(desde="2026-11-28", hasta="2026-11-30") == \
           ("2026-11-28", "2026-11-30")
    # con --forzar se permite cualquier ventana
    f.forzar = True
    assert f.configurar_ventana(desde="2026-11-23", hasta="2026-11-30", forzar=True) == \
           ("2026-11-23", "2026-11-30")


def test_configurar_ventana_errores(monkeypatch):
    f = fuente(monkeypatch)
    with pytest.raises(ValueError, match="usa --dias o --desde"):
        f.configurar_ventana(dias=2, desde="2026-11-23")
    with pytest.raises(ValueError, match="--dias debe ser al menos 1"):
        f.configurar_ventana(dias=0)
    with pytest.raises(ValueError, match="las fechas deben ser AAAA-MM-DD"):
        f.configurar_ventana(desde="23/11/2026", hasta="2026-11-30")
    with pytest.raises(ValueError, match="--desde no puede ser posterior"):
        f.configurar_ventana(desde="2026-11-30", hasta="2026-11-23")


def test_aborta_si_supera_max_paginas_ventana(monkeypatch):
    """Con max_paginas_ventana=10, una ventana de 267 páginas debe abortar
    tras la página 0, sin descargar ningún detalle. Usamos max_dias_ventana
    alto para que no falle el chequeo de días."""
    cfg = {**CFG, "max_paginas_ventana": 10, "max_dias_ventana": 100}
    f = fuente(monkeypatch, **cfg)
    f.configurar_ventana(desde="2026-11-23", hasta="2026-11-30")
    f.descargar = lambda url, cache=False: leer("vulnerabilidades_filtro_fecha.html")

    with pytest.raises(RuntimeError, match="superan max_paginas_ventana=10"):
        list(f.listar())


def test_aborta_si_supera_max_dias_ventana(monkeypatch):
    cfg = {**CFG, "max_dias_ventana": 3}
    f = fuente(monkeypatch, **cfg)
    with pytest.raises(ValueError, match="supera max_dias_ventana=3"):
        f.configurar_ventana(desde="2026-11-20", hasta="2026-11-30")


def test_forzar_ignora_los_limites(monkeypatch):
    """Con forzar=True no debe lanzar por límite de páginas.
    Mock: página 0 tiene 12 CVE y ultima=266; página 1+ no tienen CVE ni pager."""
    from bs4 import BeautifulSoup
    cfg = {**CFG, "max_paginas_ventana": 10}
    f = fuente(monkeypatch, **cfg)
    f.configurar_ventana(desde="2026-11-23", hasta="2026-11-30", forzar=True)

    html_p0 = leer("vulnerabilidades_filtro_fecha.html")
    # HTML vacío: sin teasers y sin pager
    s = BeautifulSoup(html_p0, "lxml")
    for t in s.select(".node-vulnerabilities-teaser"):
        t.decompose()
    for p in s.select(".pager"):
        p.decompose()
    html_vacio = str(s)

    def descargar_mock(url, cache=False):
        if "page=0" in url:
            return html_p0
        return html_vacio

    f.descargar = descargar_mock
    paginas = list(f.listar())
    assert len(paginas) >= 1


def test_ventana_no_corta_en_pagina_conocida(monkeypatch):
    """En modo ventana, si la página 0 ya está toda en 'vistos' pero la 1 no,
    el scraper debe seguir a la página 1 y descargar los CVE nuevos.
    Usamos --forzar para saltar el límite de días."""
    f = fuente(monkeypatch)
    f.configurar_ventana(desde="2026-11-23", hasta="2026-11-30", forzar=True)
    # simulamos que la página 0 ya está guardada (hashes conocidos)
    urls_p0, _, _ = parsear_listado(leer("vulnerabilidades_filtro_fecha.html"),
                                    BASE, pagina=0)
    f._cargar_vistos = lambda: {u: "hash-conocido" for u in urls_p0}
    # página 0 -> HTML del fixture, página 1 -> la última (con 9 CVE distintos)
    htmls = {
        0: leer("vulnerabilidades_filtro_fecha.html"),
        1: leer("vulnerabilidades_filtro_fecha_ultima.html"),
    }
    llamadas = []

    def descargar_falso(url, cache=False):
        llamadas.append(url)
        pagina = int(url.split("page=")[1].split("&")[0])
        return htmls[pagina]

    f.descargar = descargar_falso
    # listar() devuelve generadores; consumimos los dos
    gen = f.listar()
    list(next(gen))   # página 0 (todas conocidas, no escribe nada)
    list(next(gen))   # página 1 (desconocidas, sí deben descargarse)
    # debe haber pedido la página 1 del listado
    assert any("page=1" in u for u in llamadas)


# ------------------------------------------------------------------------ feed (formato del fixture, no se implementa en el scraper)
def test_feed_replica_los_diez_primeros_del_listado():
    """El feed no es RSS estándar: no trae <item>, sino 10 <article> en crudo."""
    feed = BeautifulSoup(leer("vulnerabilidades_feed.xml"), "xml")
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


# --------------------------------------------------------------------- CLI (ejecutar.py) - integración ligera
def test_ejecutar_help_muestra_las_nuevas_opciones():
    import subprocess, sys
    r = subprocess.run([sys.executable, "-m", "ingesta.ejecutar", "--help"],
                       capture_output=True, text=True, cwd="/home/sendoa/BlueMoustacheTeam")
    assert "--dias" in r.stdout
    assert "--desde" in r.stdout
    assert "--hasta" in r.stdout
    assert "--forzar" in r.stdout


# --------------------------------------------------------------------- base.py: índice de crudos y rechazados
def test_descargar_guarda_indice_y_no_duplica_fichero(monkeypatch, tmp_path):
    """descargar() guarda el HTML por el sha256 de su contenido y anota CADA
    descarga en index.jsonl (registro de auditoría). Repetir una descarga
    añade otra línea al índice pero no crea un fichero .html nuevo."""
    # RAIZ se parchea ANTES de instanciar: __init__ calcula dir_raw con él.
    monkeypatch.setattr(base, "RAIZ", tmp_path)
    f = fuente(monkeypatch)
    f.cfg = {**f.cfg, "url_base": "https://example.com"}
    # Evita la petición real a robots.txt: ponemos robots directamente
    f.robots = type("R", (), {"can_fetch": lambda *a, **k: True})()

    html = "<html>hola</html>"
    urls = [
        "https://example.com/cve-2026-00001",
        "https://example.com/cve-2026-00002",
    ]

    # Mock de session.get para devolver el HTML
    class Resp:
        def __init__(self, text):
            self.text = text
            self.encoding = "utf-8"
            self.status_code = 200
        def raise_for_status(self):
            pass

    f.session.get = lambda url, timeout: Resp(html)

    # Primera descarga de cada URL
    h1 = f.descargar(urls[0])
    h2 = f.descargar(urls[1])
    assert h1 == h2 == html

    # El índice registra las 2 descargas, con el mismo hash de contenido
    lineas = f.dir_raw_index.read_text(encoding="utf-8").strip().splitlines()
    assert len(lineas) == 2
    e1, e2 = [json.loads(l) for l in lineas]
    assert e1["url"] == urls[0]
    assert e2["url"] == urls[1]
    assert e1["sha256_contenido"] == e2["sha256_contenido"]  # mismo contenido

    # Un solo fichero .html, nombrado por el sha256 del contenido
    htmls = list(f.dir_raw.glob("*.html"))
    assert len(htmls) == 1
    assert htmls[0].name == f"{e1['sha256_contenido']}.html"

    # Repetir una descarga: nueva línea de auditoría, pero ningún fichero nuevo
    f.descargar(urls[0])
    lineas = f.dir_raw_index.read_text(encoding="utf-8").strip().splitlines()
    assert len(lineas) == 3
    assert list(f.dir_raw.glob("*.html")) == htmls


def test_rechazar_escribe_en_data_rechazados_y_no_duplica(monkeypatch, tmp_path):
    """_rechazar() escribe en data/rechazados/<fuente>.jsonl y evita duplicados
    por (url, html_hash, tipo, motivo)."""
    f = fuente(monkeypatch)
    f.dir_raw = tmp_path / "raw" / f.nombre
    f.salida = tmp_path / "clean" / f"{f.nombre}.jsonl"
    f.salida_rechazados = tmp_path / "rechazados" / f"{f.nombre}.jsonl"

    url = "https://example.com/cve-2026-00001"
    html_hash = "abc123"

    f._rechazar(url, "motivo1", "validacion", "detalle", html_hash)
    f._rechazar(url, "motivo1", "validacion", "detalle", html_hash)  # mismo url+hash+tipo+motivo -> no duplica
    f._rechazar(url, "motivo2", "validacion", "detalle", html_hash)  # motivo distinto -> sí escribe
    f._rechazar(url, "motivo3", "descarga", "detalle", html_hash)  # tipo distinto -> sí escribe

    lineas = f.salida_rechazados.read_text(encoding="utf-8").strip().splitlines()
    assert len(lineas) == 3
    r1, r2, r3 = [json.loads(l) for l in lineas]
    assert r1["motivo"] == "motivo1"
    assert r1["tipo"] == "validacion"
    assert r2["motivo"] == "motivo2"
    assert r3["tipo"] == "descarga"
    assert r1["html_hash"] == html_hash
    assert f.stats["rechazados_validacion"] == 3
    assert f.stats["rechazados_descarga"] == 1
    assert f.stats["rechazados_nuevos"] == 3


def test_rechazos_previos_no_se_repiten_salvo_los_de_descarga(monkeypatch, tmp_path):
    """Al arrancar se cargan los rechazos anteriores de parseo/validación:
    no se reescriben. Los de descarga NO se cargan, así que se reintentan y
    se vuelven a anotar si fallan otra vez."""
    monkeypatch.setattr(base, "RAIZ", tmp_path)  # todo cae en tmp_path
    f = fuente(monkeypatch)
    f.salida_rechazados.parent.mkdir(parents=True, exist_ok=True)

    previos = [
        {"fuente": f.nombre, "url": "https://example.com/a", "motivo": "x",
         "tipo": "validacion", "detalle": "", "scraped_at": "...", "html_hash": "h1"},
        {"fuente": f.nombre, "url": "https://example.com/b", "motivo": "y",
         "tipo": "descarga", "detalle": "", "scraped_at": "...", "html_hash": "h2"},
    ]
    with open(f.salida_rechazados, "w", encoding="utf-8") as fh:
        for r in previos:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    f._cargar_rechazos_previos()
    assert ("https://example.com/a", "h1", "validacion", "x") in f._rechazos_vistos
    assert ("https://example.com/b", "h2", "descarga", "y") not in f._rechazos_vistos

    # Segunda ejecución: el de validación no se reescribe; el de descarga sí
    f._rechazar("https://example.com/a", "x", "validacion", "", "h1")
    f._rechazar("https://example.com/b", "y", "descarga", "", "h2")

    lineas = f.salida_rechazados.read_text(encoding="utf-8").strip().splitlines()
    assert len(lineas) == 3  # 2 previos + la descarga reintentada


def test_total_estimado_sale_del_paginador(monkeypatch, tmp_path):
    """total_fuente_estimado = (última página del pager + 1) x items/página.
    En modo ventana el pager da el total filtrado, no el de toda la fuente."""
    monkeypatch.setattr(base, "RAIZ", tmp_path)  # todo cae en tmp_path
    assert IncibeVulnerabilidades.ITEMS_POR_PAGINA == 12

    def permitir(url):
        f.robots = type("R", (), {"can_fetch": lambda *a, **k: True})()

    # Sin ventana: el fixture trae "última página" = 35858
    f = fuente(monkeypatch)
    f._cargar_robots = permitir

    def descargar_falso(url, cache=False):
        if "page=" in url:
            return leer("vulnerabilidades_listado.html")
        return leer("vulnerabilidades_detalle.html")

    f.descargar = descargar_falso
    stats = f.ejecutar(max_paginas=1)
    assert stats["total_fuente_estimado"] == (35858 + 1) * 12

    # Con ventana: el fixture filtrado trae "última página" = 266
    f2 = fuente(monkeypatch)
    f2._cargar_robots = permitir
    f2.configurar_ventana(desde="2026-11-23", hasta="2026-11-30", forzar=True)

    def descargar_ventana(url, cache=False):
        if "page=" in url:
            return leer("vulnerabilidades_filtro_fecha.html")
        return leer("vulnerabilidades_detalle.html")

    f2.descargar = descargar_ventana
    stats2 = f2.ejecutar(max_paginas=1)
    assert stats2["total_fuente_estimado"] == (266 + 1) * 12


def test_ejecutar_llama_validar_y_rechaza_invalidos(monkeypatch, tmp_path):
    """ejecutar() llama a validar() y los registros inválidos van a rechazados."""
    import logging
    from ingesta.scrapers.base import Fuente

    class FuentePrueba(Fuente):
        nombre = "prueba"
        ITEMS_POR_PAGINA = 10

        def listar(self, max_paginas=None):
            yield ["https://example.com/cve-1", "https://example.com/cve-2"]

        def parsear(self, html, url):
            return {"id": "CVE-2026-00001" if "cve-1" in url else "INVALIDO"}

        def validar(self, registro):
            # Rechaza si el ID no empieza por CVE-
            if not registro.get("id", "").startswith("CVE-"):
                return False, "id_no_cve"
            return True, ""

    f = FuentePrueba({"pausa_segundos": 0, "timeout_segundos": 1, "user_agent": "test", "url_base": "https://example.com"})
    f.dir_raw = tmp_path / "raw" / f.nombre
    f.dir_raw_index = f.dir_raw / "index.jsonl"
    f.salida = tmp_path / "clean" / f"{f.nombre}.jsonl"
    f.salida_rechazados = tmp_path / "rechazados" / f"{f.nombre}.jsonl"
    f.log = logging.getLogger("test")
    f.session = f._crear_sesion("test")
    # Evita la petición real a robots.txt
    f._cargar_robots = lambda url: setattr(f, "robots", type("R", (), {"can_fetch": lambda *a, **k: True})())

    # Mock descargar
    f.descargar = lambda url, cache=False: "<html>ok</html>"

    f.ejecutar()

    # Solo 1 válido en clean
    limpios = f.salida.read_text(encoding="utf-8").strip().splitlines()
    assert len(limpios) == 1
    assert json.loads(limpios[0])["id"] == "CVE-2026-00001"

    # 1 rechazado en data/rechazados
    rechazados = f.salida_rechazados.read_text(encoding="utf-8").strip().splitlines()
    assert len(rechazados) == 1
    r = json.loads(rechazados[0])
    assert r["tipo"] == "validacion"
    assert r["motivo"] == "id_no_cve"

# --------------------------------------------------------------------- validación (reglas deterministas)
def detalle(**cambios):
    """Registro del fixture con los cambios indicados."""
    return {**parsear_detalle(leer("vulnerabilidades_detalle.html")), **cambios}


def test_campos_tiene_marcan_las_secciones_del_fixture():
    r = parsear_detalle(leer("vulnerabilidades_detalle.html"))
    assert (r["tiene_cwe"], r["tiene_referencias"], r["tiene_descripcion"]) == \
           (True, True, True)


def test_validar_acepta_el_detalle_del_fixture(monkeypatch):
    f = fuente(monkeypatch)
    assert f.validar(detalle(), hoy=HOY) == (True, "")


@pytest.mark.parametrize("cambios, motivo", [
    ({"id": None}, "id_ausente"),
    ({"id": ""}, "id_ausente"),
    ({"id": "CVE-26-138335"}, "id_invalido"),      # año de dos cifras
    ({"id": "CVE-2026-138"}, "id_invalido"),       # menos de cuatro dígitos
    ({"id": "INCIBE-2026-955"}, "id_invalido"),    # prefijo que no es CVE
    ({"fecha": "30/11/2026"}, "fecha_invalida"),
    ({"fecha": "2026-11-31"}, "fecha_invalida"),
    ({"fecha": "2026-12-03"}, "fecha_futura"),
    ({"fecha_modificacion": "2026-12-03"}, "fecha_futura"),
    ({"fecha_modificacion": "2026-11-29"}, "fecha_modificacion_anterior"),
    ({"gravedad_num": 6}, "gravedad_fuera_de_rango"),
    ({"gravedad_num": -1}, "gravedad_fuera_de_rango"),
    ({"gravedad_num": "3"}, "gravedad_fuera_de_rango"),
])
def test_validar_rechaza_lo_objetivamente_invalido(monkeypatch, cambios, motivo):
    f = fuente(monkeypatch)
    assert f.validar(detalle(**cambios), hoy=HOY) == (False, motivo)


@pytest.mark.parametrize("clave", ["v4", "v3", "v2"])
@pytest.mark.parametrize("valor", [-0.1, 10.1])
def test_validar_rechaza_cvss_fuera_de_rango(monkeypatch, clave, valor):
    r = detalle()
    r["cvss"][clave]["puntuacion"] = valor
    assert fuente(monkeypatch).validar(r, hoy=HOY) == (False, "cvss_fuera_de_rango")


def test_validar_acepta_los_extremos_de_cvss_y_gravedad(monkeypatch):
    f = fuente(monkeypatch)
    for clave in ("v4", "v3", "v2"):
        for valor in (0.0, 10.0):
            r = detalle()
            r["cvss"][clave]["puntuacion"] = valor
            assert f.validar(r, hoy=HOY) == (True, "")
    for num in (0, 5):
        assert f.validar(detalle(gravedad_num=num), hoy=HOY) == (True, "")


def test_validar_tolera_un_dia_de_margen_por_la_zona_horaria(monkeypatch):
    f = fuente(monkeypatch)
    manana = detalle(fecha="2026-12-01", fecha_modificacion="2026-12-01")
    pasado = detalle(fecha="2026-12-02", fecha_modificacion="2026-12-02")
    assert f.validar(manana, hoy=HOY) == (True, "")  # hoy + 1
    assert f.validar(pasado, hoy=HOY) == (False, "fecha_futura")


def test_no_se_rechaza_por_faltar_cwe_referencias_o_descripcion(monkeypatch):
    """Sin CWE, sin referencias o sin descripción (o pendiente de traducir)
    solo se marca con los campos tiene_*; nunca es motivo de rechazo."""
    f = fuente(monkeypatch)
    sin_cwe = detalle(cwe={"id": None, "nombre": None, "url": None}, tiene_cwe=False)
    sin_refs = detalle(referencias=[], tiene_referencias=False)
    sin_desc = detalle(descripcion=None, tiene_descripcion=False)
    pendiente = detalle(descripcion="*** Pendiente de traducción *** A flaw...")
    sin_fechas = detalle(fecha=None, fecha_modificacion=None)
    for registro in (sin_cwe, sin_refs, sin_desc, pendiente, sin_fechas):
        assert f.validar(registro, hoy=HOY) == (True, "")
    assert pendiente["tiene_descripcion"] is True


def test_un_rechazo_de_validacion_acaba_en_rechazados(monkeypatch, tmp_path):
    """Un registro inválido no llega a data/clean: se anota en data/rechazados."""
    monkeypatch.setattr(base, "RAIZ", tmp_path)
    f = fuente(monkeypatch)
    html = leer("vulnerabilidades_detalle.html").replace(
        "CVE-2026-138335", "CVE-26-138335")  # ID con formato inválido

    def listar(max_paginas=None):
        yield [BASE + "/cve-2026-138335"]

    f.listar = listar
    f.descargar = lambda url, cache=False: html
    f._cargar_robots = lambda url: setattr(
        f, "robots", type("R", (), {"can_fetch": lambda *a, **k: True})())

    f.ejecutar()

    assert f.salida.exists() and f.salida.read_text(encoding="utf-8") == ""

    rechazados = f.salida_rechazados.read_text(encoding="utf-8").strip().splitlines()
    assert len(rechazados) == 1
    r = json.loads(rechazados[0])
    assert (r["tipo"], r["motivo"]) == ("validacion", "id_invalido")
    assert f.salida_rechazados == tmp_path / "data" / "rechazados" / f"{f.nombre}.jsonl"


def test_calcular_hash_canonicalizado():
    """calcular_hash usa JSON compacto sin espacios ni campos de control."""
    import hashlib
    reg = {"b": 2, "a": "á", "scraped_at": "x", "hash": "y"}
    esperado_json = json.dumps(
        {"a": "á", "b": 2}, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    no_compacto = json.dumps({"a": "á", "b": 2}, sort_keys=True, ensure_ascii=False)
    assert base.calcular_hash(reg) == hashlib.sha256(esperado_json.encode("utf-8")).hexdigest()
    assert base.calcular_hash(reg) != hashlib.sha256(no_compacto.encode("utf-8")).hexdigest()


def test_configurar_log_timestamp_iso_con_zona_horaria(monkeypatch, tmp_path):
    """configurar_log() formatea fechas ISO 8601 con zona horaria (+HH:MM)."""
    import re
    monkeypatch.setattr(base, "RAIZ", tmp_path)
    logger = logging.getLogger("scraping")
    previos = list(logger.handlers)
    logger.handlers.clear()
    try:
        log = base.configurar_log()
        log.info("evento=resumen run_id=abc123")
        for h in log.handlers:
            h.flush()
        linea = (tmp_path / "data" / "logs" / "scraping.log").read_text(encoding="utf-8").strip()
        assert re.match(
            r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2} INFO evento=resumen run_id=abc123$",
            linea,
        )
    finally:
        for h in list(logger.handlers):
            h.close()
        logger.handlers = previos


def test_log_kv_estimacion_error_y_resumen(monkeypatch, tmp_path, caplog):
    """Las líneas de estimación, error y resumen comparten run_id y usan claves limpias."""
    monkeypatch.setattr(base, "RAIZ", tmp_path)
    caplog.set_level(logging.INFO, logger="pruebas")

    # 1) Modo actual (sin ventana) + error en un detalle con comillas y espacios
    f = fuente(monkeypatch)
    f._cargar_robots = lambda url: setattr(
        f, "robots", type("R", (), {"can_fetch": lambda *a, **k: True})())

    def descargar_con_error(url, cache=False):
        if "page=" in url:
            return leer("vulnerabilidades_listado.html")
        if url.endswith("cve-2026-138358"):
            raise ValueError('fallo con "comillas" y espacios')
        return leer("vulnerabilidades_detalle.html")

    f.descargar = descargar_con_error
    f.ejecutar(max_paginas=1)

    mensajes = [rec.getMessage() for rec in caplog.records]
    est = next(m for m in mensajes if "evento=estimacion" in m)
    err = next(m for m in mensajes if "evento=error" in m)
    res = next(m for m in mensajes if "evento=resumen" in m)

    assert f"run_id={f.run_id}" in est
    assert "modo=actual" in est
    assert "ventana_desde=" not in est
    assert "ventana_hasta=" not in est

    assert f"run_id={f.run_id}" in err
    assert 'error="fallo con \\"comillas\\" y espacios"' in err

    assert f"run_id={f.run_id}" in res
    assert "duracion_s=" in res
    assert "total_es_estimacion=true" in res
    assert "total_es_estimacion=si" not in res

    # 2) Modo ventana: ventana_desde y ventana_hasta presentes
    caplog.clear()
    f2 = fuente(monkeypatch)
    f2._cargar_robots = lambda url: setattr(
        f2, "robots", type("R", (), {"can_fetch": lambda *a, **k: True})())
    f2.configurar_ventana(desde="2026-11-30", hasta="2026-11-30", forzar=True)
    f2.descargar = lambda url, cache=False: (
        leer("vulnerabilidades_filtro_fecha.html")
        if "page=" in url else leer("vulnerabilidades_detalle.html")
    )
    f2.ejecutar(max_paginas=1)

    mensajes2 = [rec.getMessage() for rec in caplog.records]
    est2 = next(m for m in mensajes2 if "evento=estimacion" in m)
    res2 = next(m for m in mensajes2 if "evento=resumen" in m)
    assert f"run_id={f2.run_id}" in est2
    assert f"run_id={f2.run_id}" in res2
    assert "modo=ventana" in est2
    assert "ventana_desde=2026-11-30" in est2
    assert "ventana_hasta=2026-11-30" in est2
    assert f2.run_id != f.run_id


def test_ejecutar_clasifica_errores_por_etapa(monkeypatch, tmp_path, caplog):
    """La clasificación de descarga/parseo/validación depende de la etapa, no del tipo de excepción."""
    import requests
    from ingesta.scrapers.base import Fuente

    monkeypatch.setattr(base, "RAIZ", tmp_path)
    caplog.set_level(logging.INFO, logger="pruebas")

    class FuenteEtapas(Fuente):
        nombre = "etapas"

        def listar(self, max_paginas=None):
            yield [
                "https://example.com/fallo-descarga",
                "https://example.com/fallo-parseo",
                "https://example.com/fallo-validacion",
            ]

        def parsear(self, html, url):
            if "fallo-parseo" in url:
                raise requests.RequestException("error inesperado en parseo")
            return {"id": "CVE-2026-00001"}

        def validar(self, registro):
            if "fallo-validacion" in registro["url"]:
                raise RuntimeError("error inesperado en validacion")
            return True, ""

    monkeypatch.setattr(base, "configurar_log", lambda: logging.getLogger("pruebas"))
    f = FuenteEtapas({"pausa_segundos": 0, "timeout_segundos": 1, "user_agent": "test", "url_base": "https://example.com"})
    f._cargar_robots = lambda url: setattr(
        f, "robots", type("R", (), {"can_fetch": lambda *a, **k: True})())

    def descargar_mock(url, cache=False):
        if "fallo-descarga" in url:
            raise OSError("disco lleno en descarga")
        return "<html>ok</html>"

    f.descargar = descargar_mock
    stats = f.ejecutar()

    assert stats["errores"] == 3
    assert stats["rechazados_descarga"] == 1
    assert stats["rechazados_parseo"] == 1
    assert stats["rechazados_validacion"] == 1

    rechazos = [json.loads(l) for l in f.salida_rechazados.read_text(encoding="utf-8").splitlines()]
    por_url = {r["url"].rsplit("/", 1)[-1]: r for r in rechazos}
    assert por_url["fallo-descarga"]["tipo"] == "descarga"
    assert por_url["fallo-descarga"]["html_hash"] is None
    assert por_url["fallo-parseo"]["tipo"] == "parseo"
    assert por_url["fallo-parseo"]["html_hash"] is not None
    assert por_url["fallo-validacion"]["tipo"] == "validacion"
    assert por_url["fallo-validacion"]["html_hash"] is not None

    errores_log = [rec.getMessage() for rec in caplog.records if "evento=error" in rec.getMessage()]
    assert any("etapa=descarga" in m and "fallo-descarga" in m for m in errores_log)
    assert any("etapa=parseo" in m and "fallo-parseo" in m for m in errores_log)
    assert any("etapa=validacion" in m and "fallo-validacion" in m for m in errores_log)


def test_rechazos_incluye_motivo_en_deduplicacion_y_contadores(monkeypatch, tmp_path):
    """Un rechazo repetido se contabiliza en stats sin duplicar línea; un motivo distinto sí se escribe."""
    monkeypatch.setattr(base, "RAIZ", tmp_path)
    url = "https://example.com/cve-1"

    # Ejecución 1: motivo_a -> se escribe y cuenta
    f1 = fuente(monkeypatch)
    f1._rechazar(url, "motivo_a", "validacion", "", "hash1")
    assert f1.stats["rechazados_validacion"] == 1
    assert f1.stats["rechazados_nuevos"] == 1
    assert len(f1.salida_rechazados.read_text(encoding="utf-8").splitlines()) == 1

    # Ejecución 2: mismo motivo_a tras recargar previos -> cuenta en stats, NO duplica línea
    f2 = fuente(monkeypatch)
    f2._cargar_rechazos_previos()
    f2._rechazar(url, "motivo_a", "validacion", "", "hash1")
    assert f2.stats["rechazados_validacion"] == 1
    assert f2.stats["rechazados_nuevos"] == 0
    assert len(f2.salida_rechazados.read_text(encoding="utf-8").splitlines()) == 1

    # Ejecución 3: mismo html_hash y tipo pero distinto motivo_b -> sí escribe nueva línea
    f3 = fuente(monkeypatch)
    f3._cargar_rechazos_previos()
    f3._rechazar(url, "motivo_b", "validacion", "", "hash1")
    assert f3.stats["rechazados_validacion"] == 1
    assert f3.stats["rechazados_nuevos"] == 1
    lineas = [json.loads(l) for l in f3.salida_rechazados.read_text(encoding="utf-8").splitlines()]
    assert [l["motivo"] for l in lineas] == ["motivo_a", "motivo_b"]


def test_cargar_vistos_omite_lineas_defectuosas(monkeypatch, tmp_path, caplog):
    """_cargar_vistos() omite y registra líneas JSONL corruptas o sin url/hash."""
    monkeypatch.setattr(base, "RAIZ", tmp_path)
    caplog.set_level(logging.WARNING, logger="pruebas")
    f = fuente(monkeypatch)
    f.salida.parent.mkdir(parents=True, exist_ok=True)
    f.salida.write_text(
        "\n".join([
            json.dumps({"url": "https://example.com/ok1", "hash": "h1"}),
            "{linea corrupta",
            json.dumps({"url": "https://example.com/sin-hash"}),
            json.dumps({"hash": "h2"}),
            json.dumps(["no", "es", "dict"]),
            json.dumps({"url": "https://example.com/ok2", "hash": "h2"}),
        ]) + "\n",
        encoding="utf-8",
    )

    vistos = f._cargar_vistos()
    assert vistos == {
        "https://example.com/ok1": "h1",
        "https://example.com/ok2": "h2",
    }
    avisos = [rec.getMessage() for rec in caplog.records if "evento=linea_defectuosa" in rec.getMessage()]
    assert len(avisos) == 4


def test_descargar_respeta_parametro_cache(monkeypatch, tmp_path):
    """cache=True reutiliza el HTML desde data/raw sin petición HTTP; cache=False descarga siempre."""
    monkeypatch.setattr(base, "RAIZ", tmp_path)
    f = fuente(monkeypatch)
    f.robots = type("R", (), {"can_fetch": lambda *a, **k: True})()

    llamadas = []

    class Resp:
        def __init__(self, text):
            self.text = text
            self.encoding = "utf-8"
        def raise_for_status(self):
            pass

    def fake_get(url, timeout):
        llamadas.append(url)
        return Resp(f"<html>v{len(llamadas)}</html>")

    f.session.get = fake_get
    url = "https://example.com/cve-2026-00001"

    # 1) Descarga real (cache=False)
    h1 = f.descargar(url, cache=False)
    assert h1 == "<html>v1</html>"
    assert f.stats["peticiones"] == 1

    # 2) Con cache=True no debe llamar a session.get
    h_cache = f.descargar(url, cache=True)
    assert h_cache == "<html>v1</html>"
    assert len(llamadas) == 1
    assert f.stats["peticiones"] == 1
    assert len(f.dir_raw_index.read_text(encoding="utf-8").splitlines()) == 1

    # 3) Con cache=False vuelve a descargar
    h2 = f.descargar(url, cache=False)
    assert h2 == "<html>v2</html>"
    assert len(llamadas) == 2
    assert f.stats["peticiones"] == 2
    assert len(f.dir_raw_index.read_text(encoding="utf-8").splitlines()) == 2


@pytest.mark.parametrize("valor", [True, False, float("nan"), float("inf"), float("-inf"), -0.1, 10.1])
def test_validar_rechaza_booleanos_y_no_finitos_en_cvss(monkeypatch, valor):
    r = detalle()
    r["cvss"]["v3"]["puntuacion"] = valor
    assert fuente(monkeypatch).validar(r, hoy=HOY) == (False, "cvss_fuera_de_rango")


@pytest.mark.parametrize("valor", [True, False, -1, 6])
def test_validar_rechaza_booleanos_y_fuera_de_rango_en_gravedad(monkeypatch, valor):
    assert fuente(monkeypatch).validar(detalle(gravedad_num=valor), hoy=HOY) == \
           (False, "gravedad_fuera_de_rango")


def test_detalle_tolera_clase_severidad_inesperada():
    r = parsear_detalle(leer("vulnerabilidades_detalle_severidad_invalida.html"))
    assert r["id"] == "CVE-2026-000001"
    assert r["gravedad_num"] is None
