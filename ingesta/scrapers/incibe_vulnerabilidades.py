"""Scraper de las vulnerabilidades (CVE) de INCIBE-CERT.

Reutiliza toda la infraestructura de `base.Fuente`: robots.txt, pausa entre
peticiones, reintentos con backoff, caché del HTML en data/raw y salida
incremental en data/clean/incibe_vulnerabilidades.jsonl.

Tiene dos modos:

- Modo actual (sin ventana): recorre las primeras `max_paginas_por_defecto`
  páginas del listado, sin filtrar. Es el modo de las ejecuciones frecuentes.
- Modo ventana: filtra el listado por fecha de publicación con
  `field_vul_publication_date[min]` y `[max]`, recorre TODAS las páginas de la
  ventana (sin cortar al encontrar páginas ya conocidas, para recuperar
  ejecuciones interrumpidas) y descarga solo los detalles que faltan.

Antes de descargar ningún detalle se estima el volumen y se aborta si supera
`max_paginas_ventana` o `max_dias_ventana`, salvo que se pase --forzar.

Volumen: el listado completo son unas 35.859 páginas de 12 CVE (unas 430.000
entradas). La carga histórica completa exige --max-paginas explícito y nunca
se lanza sola.
"""
import math
import re
from datetime import date, datetime, timedelta
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

from bs4 import BeautifulSoup

from ingesta.scrapers.base import Fuente, registrar

# Solo son vulnerabilidades las URLs de detalle con esta forma. Sirve para
# descartar los enlaces de menú (avisos-cna, cna-participantes, etc.).
PATRON_DETALLE = re.compile(r"/vulnerabilidades/cve-\d{4}-\d+$")

# Identificador válido de un CVE en la salida (en mayúsculas).
PATRON_ID_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")

# Cada bloque CVSS del detalle: etiqueta de las filas y tooltip de métricas.
BLOQUES_CVSS = {
    "v4": ("4.0", "tooltiptextVector4"),
    "v3": ("3.x", "tooltiptextVector3"),
    "v2": ("2.0", "tooltiptextVector2"),
}

# El listado muestra 12 CVE por página (verificado en los fixtures). Es un
# valor genérico: otras fuentes tendrán otro, o ninguno.
ITEMS_POR_PAGINA = 12


def construir_url(url_base, pagina, desde=None, hasta=None):
    """URL del listado, con o sin ventana de fechas.

    urlencode deja los corchetes como %5B/%5D, igual que el pager del sitio.
    """
    parametros = []
    if desde is not None or hasta is not None:
        parametros += [
            ("field_vul_publication_date[min]", desde or ""),
            ("field_vul_publication_date[max]", hasta or ""),
        ]
    parametros += [("field_vul_product", ""), ("page", str(pagina))]
    return f"{url_base}?{urlencode(parametros)}"


def estimar(paginas, pausa):
    """Cota superior de CVE y peticiones de una ventana (aún sin ver el final)."""
    cves = ITEMS_POR_PAGINA * paginas
    peticiones = 1 + paginas + cves  # robots + listados + detalles
    return {"paginas": paginas, "cves": cves, "peticiones": peticiones,
            "segundos": round(peticiones * pausa)}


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


def _tiene(valor):
    """True si el campo trae contenido: no es None ni una lista vacía."""
    return valor is not None and valor != []


def _fecha(texto):
    """Fecha ISO ('2026-11-30') o None si el texto no es una fecha válida."""
    try:
        return date.fromisoformat(texto)
    except (TypeError, ValueError):
        return None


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


def parsear_listado(html, url_base, pagina=None):
    """Devuelve (urls de detalle, última página, metadatos por url).

    El listado muestra 12 CVE por página. Cada tarjeta aporta el idioma, dato
    que no aparece en la página de detalle.

    `pagina` es el índice que se acaba de pedir. Sirve para cerrar el recorrido
    en la última página: allí el pager no muestra el enlace "Última página", así
    que si no hay "Siguiente página" la última es la actual (y se evita pedir
    una página 267 vacía).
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

    ultima, hay_siguiente = None, False
    for a in soup.select(".pager a[href]"):
        texto = a.get_text(" ", strip=True)
        if "ltima" in texto:
            valor = parse_qs(urlparse(a["href"]).query).get("page")
            if valor:
                ultima = int(valor[0])
        if "Siguiente" in texto:
            hay_siguiente = True
    if ultima is None and pagina is not None and not hay_siguiente:
        ultima = pagina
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
            m = re.fullmatch(r"severidad-(\d+)", clase)
            if m:
                gravedad_num = int(m.group(1))
                break

    referencias = [
        {"texto": _texto(a), "url": a["href"]}
        for a in art.select(".field-vulnerability-documents a[href]")
    ]

    descripcion = _bloque(art.select_one(".field-vulnerability-description .content"))

    return {
        "id": identificador.upper() if identificador else None,
        "fecha": _fecha_iso(_texto(filas.get("Fecha de publicación"))),
        "fecha_modificacion": _fecha_iso(_texto(filas.get("Última modificación"))),
        "gravedad": _texto(filas.get("Gravedad CVSS v4.0")),
        "gravedad_num": gravedad_num,
        "cwe": cwe,
        "descripcion": descripcion,
        "cvss": cvss,
        "referencias": referencias,
        # Campos derivados: marcan si la sección venía en la página. Una
        # vulnerabilidad sin CWE, sin referencias o con la descripción sin
        # traducir es válida; solo se marca.
        "tiene_cwe": _tiene(cwe.get("id")),
        "tiene_referencias": _tiene(referencias),
        "tiene_descripcion": _tiene(descripcion),
    }


@registrar
class IncibeVulnerabilidades(Fuente):
    nombre = "incibe_vulnerabilidades"
    # base.ejecutar() lo lee con getattr para estimar el total de la fuente:
    # (última página del paginador + 1) x items por página.
    ITEMS_POR_PAGINA = ITEMS_POR_PAGINA
    # Fecha de hoy inyectable (los tests la fijan; None = reloj del sistema).
    hoy = None

    def __init__(self, config):
        super().__init__(config)
        # Idioma de cada URL, tomado del listado (no está en el detalle).
        self.meta = {}
        self.ventana = None  # (desde, hasta) en ISO, o None
        self.forzar = False

    # ---- ventana de fechas ------------------------------------------------
    def configurar_ventana(self, desde=None, hasta=None, dias=None,
                           forzar=False, hoy=None):
        """Fija la ventana de publicación.

        --dias N: los últimos N días contando hoy. Con N=1 es solo hoy:
        desde = hoy - (N - 1) días, hasta = hoy.

        Sin argumentos se deja el modo actual (sin filtro).
        """
        if dias is not None and (desde or hasta):
            raise ValueError("usa --dias o --desde/--hasta, no ambas cosas")
        if dias is not None:
            if dias < 1:
                raise ValueError("--dias debe ser al menos 1")
            hasta_f = hoy or date.today()
            desde_f = hasta_f - timedelta(days=dias - 1)
        elif desde or hasta:
            if not (desde and hasta):
                raise ValueError("--desde y --hasta deben ir juntos")
            try:
                desde_f = date.fromisoformat(desde)
                hasta_f = date.fromisoformat(hasta)
            except ValueError as exc:
                raise ValueError("las fechas deben ser AAAA-MM-DD") from exc
        else:
            self.ventana, self.forzar = None, forzar
            return None

        if desde_f > hasta_f:
            raise ValueError("--desde no puede ser posterior a --hasta")
        dias_ventana = (hasta_f - desde_f).days + 1
        limite = self.cfg.get("max_dias_ventana")
        if not forzar and limite is not None and dias_ventana > int(limite):
            raise ValueError(
                f"ventana de {dias_ventana} días supera max_dias_ventana={limite} "
                f"(usa --forzar)")
        self.ventana = (desde_f.isoformat(), hasta_f.isoformat())
        self.forzar = forzar
        return self.ventana

    def _comprobar_limites(self, paginas):
        """Aborta si la ventana estimada supera el techo configurado."""
        if self.forzar:
            return
        limite = self.cfg.get("max_paginas_ventana")
        if limite is not None and paginas > int(limite):
            raise RuntimeError(
                f"ventana demasiado grande: {paginas} páginas superan "
                f"max_paginas_ventana={limite} (usa --forzar)")

    def _registrar_estimacion(self, paginas, modo):
        """Deja en el log el volumen estimado antes de descargar detalles."""
        datos = estimar(paginas, self.pausa)
        ventana = (
            f"ventana_desde={self.ventana[0]} ventana_hasta={self.ventana[1]} "
            if self.ventana else ""
        )
        self.log.info(
            "evento=estimacion run_id=%s fuente=%s modo=%s %spaginas_estimadas=%d "
            "cves_estimados=%d peticiones_estimadas=%d segundos_estimados=%d",
            self.run_id, self.nombre, modo, ventana,
            datos["paginas"], datos["cves"], datos["peticiones"], datos["segundos"])

    def ejecutar(self, max_paginas=None, completa=False, refrescar=False):
        # En modo ventana no se corta al encontrar una página ya conocida: si
        # una ejecución anterior se interrumpió, quedarían CVE sin descargar.
        if self.ventana is not None:
            completa = True
        return super().ejecutar(max_paginas=max_paginas, completa=completa,
                                refrescar=refrescar)

    # ---- recorrido ---------------------------------------------------------
    def _tope(self, max_paginas):
        """--max-paginas manda; si no se pasa, el tope de fuentes.yml."""
        if max_paginas is not None:
            return int(max_paginas)
        tope = self.cfg.get("max_paginas_por_defecto")
        return int(tope) if tope is not None else None

    def listar(self, max_paginas=None):
        ventana = self.ventana
        if ventana is None:
            tope, modo = self._tope(max_paginas), "actual"
        else:
            # En ventana se recorren todas las páginas; el techo real lo pone
            # _comprobar_limites (max_paginas_ventana).
            tope, modo = (int(max_paginas) if max_paginas is not None else None), "ventana"

        pagina, ultima = 0, None
        while ultima is None or pagina <= ultima:
            if tope is not None and pagina >= tope:
                return
            desde, hasta = ventana if ventana else (None, None)
            html = self.descargar(construir_url(self.cfg["url_base"], pagina, desde, hasta))
            urls, ultima_pagina, meta = parsear_listado(html, self.cfg["url_base"], pagina=pagina)
            self.meta.update(meta)
            ultima = ultima_pagina if ultima_pagina is not None else ultima
            if ultima is not None:
                # La infraestructura común la usa para estimar el total.
                self.ultima_pagina = ultima
            if pagina == 0:
                paginas = (ultima + 1) if ultima is not None else 1
                if modo == "ventana":
                    self._comprobar_limites(paginas)
                if tope is not None:
                    paginas = min(paginas, tope)
                self._registrar_estimacion(paginas, modo)
            if not urls:
                return
            yield urls
            pagina += 1

    def parsear(self, html, url):
        registro = parsear_detalle(html)
        registro["idioma"] = self.meta.get(url, {}).get("idioma")
        return registro

    def validar(self, registro, hoy=None):
        """Rechaza solo lo objetivamente inválido; lo que falta solo se marca.

        Motivos (cadenas cortas y estables, para agrupar en el informe):
        `id_ausente`, `id_invalido`, `fecha_invalida`, `fecha_futura`,
        `fecha_modificacion_anterior`, `cvss_fuera_de_rango`,
        `gravedad_fuera_de_rango`.

        NO se rechaza: sin CWE, sin referencias, sin descripción o con la
        descripción "Pendiente de traducción". Eso solo se marca con
        `tiene_cwe`, `tiene_referencias` y `tiene_descripcion`.
        """
        identificador = registro.get("id")
        if not identificador:
            return False, "id_ausente"
        if not PATRON_ID_CVE.match(identificador):
            return False, "id_invalido"

        hoy = hoy or self.hoy or date.today()
        tolerancia = hoy + timedelta(days=1)  # un día por las zonas horarias

        fecha = None
        texto_fecha = registro.get("fecha")
        if texto_fecha is not None:
            fecha = _fecha(texto_fecha)
            if fecha is None:
                return False, "fecha_invalida"
            if fecha > tolerancia:
                return False, "fecha_futura"

        modificacion = None
        texto_mod = registro.get("fecha_modificacion")
        if texto_mod is not None:
            modificacion = _fecha(texto_mod)
            if modificacion is None:
                return False, "fecha_invalida"
            if modificacion > tolerancia:
                return False, "fecha_futura"
        if fecha is not None and modificacion is not None and modificacion < fecha:
            return False, "fecha_modificacion_anterior"

        cvss = registro.get("cvss") or {}
        for clave in ("v4", "v3", "v2"):
            puntuacion = (cvss.get(clave) or {}).get("puntuacion")
            if puntuacion is not None and (
                isinstance(puntuacion, bool)
                or not isinstance(puntuacion, (int, float))
                or not math.isfinite(puntuacion)
                or not 0 <= puntuacion <= 10
            ):
                return False, "cvss_fuera_de_rango"

        gravedad = registro.get("gravedad_num")
        if gravedad is not None and (
            isinstance(gravedad, bool)
            or not isinstance(gravedad, int)
            or not 0 <= gravedad <= 5
        ):
            return False, "gravedad_fuera_de_rango"
        return True, ""
