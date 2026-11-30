"""Scraper de las vulnerabilidades (CVE) de INCIBE-CERT.

Reutiliza toda la infraestructura de `base.Fuente`: robots.txt, pausa entre
peticiones, reintentos con backoff, caché del HTML en data/raw y salida
incremental en data/clean/incibe_vulnerabilidades.jsonl.

Volumen: el listado tiene unas 35.859 páginas de 12 CVE cada una (unas 430.000
entradas). Por eso solo se recorren `max_paginas_por_defecto` páginas si no se
indica otra cosa. La carga histórica completa exige pasar --max-paginas de
forma explícita y nunca se lanza sola.

El detalle solo se descarga para los CVE que la clase base no tiene ya vistos
(o para la ventana que se relea con --refrescar), y solo se escribe una línea
nueva si el hash del contenido cambia.
"""
import re
from datetime import datetime
from urllib.parse import parse_qs, urljoin, urlparse

from bs4 import BeautifulSoup

from ingesta.scrapers.base import Fuente, registrar

# Solo son vulnerabilidades las URLs de detalle con esta forma. Sirve para
# descartar los enlaces de menú (avisos-cna, cna-participantes, etc.).
PATRON_DETALLE = re.compile(r"/vulnerabilidades/cve-\d{4}-\d+$")

# Cada bloque CVSS del detalle: etiqueta de las filas y tooltip de métricas.
BLOQUES_CVSS = {
    "v4": ("4.0", "tooltiptextVector4"),
    "v3": ("3.x", "tooltiptextVector3"),
    "v2": ("2.0", "tooltiptextVector2"),
}


def _texto(nodo):
    """Texto de un nodo en una sola línea, o None si no existe."""
    if nodo is None:
        return None
    return " ".join(nodo.get_text(" ", strip=True).split()) or None


def _bloque(nodo):
    """Texto de un nodo conservando los saltos de línea (descripciones)."""
    if nodo is None:
        return None
    lineas = [linea.strip() for linea in nodo.get_text("\n").splitlines() if linea.strip()]
    return "\n".join(lineas) or None


def _fecha_iso(texto):
    """'30/11/2026' -> '2026-11-30'."""
    m = re.search(r"\d{1,2}/\d{1,2}/\d{4}", texto or "")
    return datetime.strptime(m.group(0), "%d/%m/%Y").date().isoformat() if m else None


def _numero(texto):
    """Primer número de un texto ('5.50' -> 5.5). None si no hay."""
    m = re.search(r"\d+(?:[.,]\d+)?", texto or "")
    return float(m.group(0).replace(",", ".")) if m else None


def _filas(contenedor):
    """Mapa etiqueta (sin ':') -> nodo de valor de las filas del detalle.

    Las filas se localizan por el TEXTO de su etiqueta, nunca por su clase:
    `field-vulnerability-type` se usa tanto para la gravedad como para el CWE,
    y `field-vulnerability-vector` para las nueve filas de Impacto.
    """
    filas = {}
    for fila in contenedor.select(".field-row"):
        etiqueta = _texto(fila.select_one(".label_vuln"))
        valor = fila.select_one(".date")
        if etiqueta and valor is not None:
            filas.setdefault(etiqueta.rstrip(":").strip(), valor)
    return filas


def _metricas(contenedor, clase):
    """Métricas del tooltip: código entre paréntesis -> valor en español."""
    caja = contenedor.select_one("." + clase)
    if caja is None:
        return {}
    metricas = {}
    for etiqueta in caja.find_all("strong"):
        m = re.search(r"\((\w+)\)$", (_texto(etiqueta) or "").rstrip(":").strip())
        if not m:
            continue
        valor = etiqueta.find_next_sibling("span")
        if valor is not None:
            metricas[m.group(1)] = _texto(valor)
    return metricas


def parsear_listado(html, url_base):
    """Devuelve (urls de detalle, número de la última página, metadatos por url).

    El listado muestra 12 CVE por página. Cada tarjeta aporta el idioma, dato
    que no aparece en la página de detalle.
    """
    soup = BeautifulSoup(html, "lxml")
    urls, meta = [], {}
    for tarjeta in soup.select(".node-vulnerabilities-teaser"):
        titulo = tarjeta.select_one(".node-title")
        enlace = titulo.find_parent("a") if titulo is not None else None
        if enlace is None or not enlace.get("href"):
            continue
        url = urljoin(url_base, enlace["href"])
        if not PATRON_DETALLE.search(urlparse(url).path) or url in meta:
            continue
        meta[url] = {"idioma": _texto(tarjeta.select_one(".field-language .date"))}
        urls.append(url)
    ultima = None
    for a in soup.select(".pager a[href]"):
        if "ltima" in a.get_text():
            valor = parse_qs(urlparse(a["href"]).query).get("page")
            if valor:
                ultima = int(valor[0])
    return urls, ultima, meta


def parsear_detalle(html):
    """Extrae todos los campos útiles de la página de detalle de un CVE."""
    soup = BeautifulSoup(html, "lxml")
    art = soup.select_one(".node-vulnerabilities-full-content")
    if art is None:
        raise ValueError("no se encontró la vulnerabilidad en la página")

    # Las métricas viven dentro de los tooltips de los vectores: se leen antes
    # de retirarlos, para que el texto de las filas quede limpio.
    metricas = {clave: _metricas(art, clase) for clave, (_, clase) in BLOQUES_CVSS.items()}
    for tooltip in art.select('[class*="tooltiptext"]'):
        tooltip.decompose()

    filas = _filas(art)
    identificador = _texto(art.select_one("h1.node-title"))

    cwe = {"id": None, "nombre": None, "url": None}
    fila_tipo = filas.get("Tipo")
    if fila_tipo is not None:
        coincidencia = re.search(r"CWE-\d+", _texto(fila_tipo) or "")
        if coincidencia:
            cwe["id"] = coincidencia.group(0)
            cwe["nombre"] = (_texto(fila_tipo).replace(cwe["id"], "", 1).strip() or None)
        enlace_cwe = fila_tipo.select_one("a[href]")
        if enlace_cwe is not None:
            cwe["url"] = enlace_cwe["href"]

    cvss = {}
    for clave, (etiqueta, _) in BLOQUES_CVSS.items():
        cvss[clave] = {
            "vector": _texto(filas.get(f"Vector {etiqueta}")),
            "puntuacion": _numero(_texto(filas.get(f"Puntuación base {etiqueta}"))),
            "gravedad": _texto(filas.get(f"Gravedad {etiqueta}")),
            "metricas": metricas[clave],
        }

    grafico = art.select_one('[class*="severidad-"]')
    gravedad_num = None
    if grafico is not None:
        for clase in grafico.get("class", []):
            if clase.startswith("severidad-"):
                gravedad_num = int(clase.split("-")[1])

    referencias = [
        {"texto": _texto(a), "url": a["href"]}
        for a in art.select(".field-vulnerability-documents a[href]")
    ]

    return {
        "id": identificador.upper() if identificador else None,
        "fecha": _fecha_iso(_texto(filas.get("Fecha de publicación"))),
        "fecha_modificacion": _fecha_iso(_texto(filas.get("Última modificación"))),
        "gravedad": _texto(filas.get("Gravedad CVSS v4.0")),
        "gravedad_num": gravedad_num,
        "cwe": cwe,
        "descripcion": _bloque(art.select_one(".field-vulnerability-description .content")),
        "cvss": cvss,
        "referencias": referencias,
    }


@registrar
class IncibeVulnerabilidades(Fuente):
    nombre = "incibe_vulnerabilidades"

    def __init__(self, config):
        super().__init__(config)
        # Idioma de cada URL, tomado del listado (no está en el detalle).
        self.meta = {}

    def _tope(self, max_paginas):
        """--max-paginas manda; si no se pasa, el tope de fuentes.yml."""
        if max_paginas is not None:
            return int(max_paginas)
        tope = self.cfg.get("max_paginas_por_defecto")
        return int(tope) if tope is not None else None

    def listar(self, max_paginas=None):
        tope = self._tope(max_paginas)
        pagina, ultima = 0, None
        while ultima is None or pagina <= ultima:
            if tope is not None and pagina >= tope:
                return
            url = f"{self.cfg['url_base']}?field_vul_product=&page={pagina}"
            html = self.descargar(url)
            urls, ultima_pagina, meta = parsear_listado(html, self.cfg["url_base"])
            self.meta.update(meta)
            ultima = ultima_pagina if ultima_pagina is not None else ultima
            if not urls:
                return
            yield urls
            pagina += 1

    def parsear(self, html, url):
        registro = parsear_detalle(html)
        registro["idioma"] = self.meta.get(url, {}).get("idioma")
        return registro
