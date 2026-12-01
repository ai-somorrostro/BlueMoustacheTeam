"""Interfaz común de las fuentes de ingesta.

Cada fuente es una clase que hereda de `Fuente` y se registra con `@registrar`.
Añadir una fuente nueva = crear un fichero en `ingesta/scrapers/` y una entrada
en `ingesta/config/fuentes.yml`. No hay que tocar nada más.
"""
import hashlib
import json
import logging
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

RAIZ = Path(__file__).resolve().parents[2]  # raíz del repositorio
REGISTRO = {}  # nombre de fuente -> clase


def registrar(clase):
    """Decorador: da de alta una fuente por su atributo `nombre`."""
    REGISTRO[clase.nombre] = clase
    return clase


class _FormateadorISO(logging.Formatter):
    """Formateador con timestamp ISO 8601 y zona horaria (+00:00 / +01:00)."""

    def formatTime(self, record, datefmt=None):
        return (datetime.fromtimestamp(record.created)
                .astimezone()
                .isoformat(timespec="seconds"))


def configurar_log():
    """Log de texto con formato estable (lo leerá Logstash con grok + kv)."""
    log = logging.getLogger("scraping")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    formato = _FormateadorISO("%(asctime)s %(levelname)s %(message)s")
    carpeta = RAIZ / "data" / "logs"
    carpeta.mkdir(parents=True, exist_ok=True)
    for h in (logging.FileHandler(carpeta / "scraping.log", encoding="utf-8"),
              logging.StreamHandler()):
        h.setFormatter(formato)
        log.addHandler(h)
    return log


def parsear_robots(texto):
    """RobotFileParser de Python corta el grupo en cada línea en blanco, y el
    robots.txt de INCIBE tiene reglas tras una línea en blanco. Las quitamos
    para que se apliquen todas."""
    rp = RobotFileParser()
    rp.parse([l for l in texto.splitlines() if l.strip()])
    return rp


def calcular_hash(registro):
    """Hash del contenido (sin campos de control) para detectar cambios."""
    datos = {k: v for k, v in registro.items() if k not in ("scraped_at", "hash")}
    texto = json.dumps(datos, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


class Fuente:
    nombre = ""

    def __init__(self, config):
        self.cfg = config
        self.pausa = float(config.get("pausa_segundos", 2.5))
        self.timeout = float(config.get("timeout_segundos", 20))
        self.max_errores_seguidos = int(config.get("max_errores_seguidos", 5))
        self.session = self._crear_sesion(config["user_agent"])
        self.log = configurar_log()
        self.robots = None
        self._ultima_peticion = 0.0
        self.dir_raw = RAIZ / "data" / "raw" / self.nombre
        self.dir_raw_index = self.dir_raw / "index.jsonl"
        self.salida = RAIZ / "data" / "clean" / f"{self.nombre}.jsonl"
        self.salida_rechazados = RAIZ / "data" / "rechazados" / f"{self.nombre}.jsonl"
        self.stats = {
            "peticiones": 0,
            "nuevos": 0,
            "sin_cambios": 0,
            "errores": 0,
            "validados": 0,
            "rechazados_descarga": 0,
            "rechazados_parseo": 0,
            "rechazados_validacion": 0,
            "rechazados_nuevos": 0,
            "total_fuente_estimado": 0,
        }
        self._rechazos_vistos = set()  # (url, html_hash, tipo, motivo) para no repetir rechazos
        # Última página del paginador, si la fuente la conoce (la fija su
        # listar()). Sirve para estimar el tamaño total de la fuente.
        self.ultima_pagina = None
        self.run_id = uuid.uuid4().hex[:12]

    # ---- a implementar en cada fuente -------------------------------------
    def listar(self, max_paginas=None):
        """Generador: devuelve una lista de URLs de detalle por página."""
        raise NotImplementedError

    def parsear(self, html, url):
        """Devuelve un dict con los campos comunes (sin hash ni scraped_at)."""
        raise NotImplementedError

    def validar(self, registro):
        """Hook de validación: (True, "") o (False, motivo).
        Por defecto todo pasa. Los scrapers lo sobrescriben."""
        return True, ""

    # ---- red: sesión, robots.txt, pausa, reintentos y caché ---------------
    def _crear_sesion(self, user_agent):
        reintentos = Retry(total=3, backoff_factor=2,
                           status_forcelist=[429, 500, 502, 503, 504],
                           allowed_methods=["GET"], respect_retry_after_header=True)
        s = requests.Session()
        s.headers["User-Agent"] = user_agent
        s.mount("https://", HTTPAdapter(max_retries=reintentos))
        s.mount("http://", HTTPAdapter(max_retries=reintentos))
        return s

    def _cargar_robots(self, url):
        p = urlparse(url)
        r = self.session.get(f"{p.scheme}://{p.netloc}/robots.txt", timeout=self.timeout)
        r.raise_for_status()
        self.robots = parsear_robots(r.text)

    def permitido(self, url):
        return self.robots.can_fetch(self.session.headers["User-Agent"], url)

    def _leer_cache(self, url):
        """Devuelve el HTML cacheado más reciente para `url` si existe en disco."""
        if not self.dir_raw_index.exists():
            return None
        sha = None
        with open(self.dir_raw_index, encoding="utf-8") as f:
            for linea in f:
                if not linea.strip():
                    continue
                try:
                    entrada = json.loads(linea)
                except json.JSONDecodeError:
                    continue
                if isinstance(entrada, dict) and entrada.get("url") == url:
                    sha = entrada.get("sha256_contenido")
        if not sha:
            return None
        ruta = self.dir_raw / f"{sha}.html"
        return ruta.read_text(encoding="utf-8") if ruta.exists() else None

    def descargar(self, url, cache=False):
        """Descarga una URL respetando robots.txt y la pausa entre peticiones.

        Si `cache=True` y la URL ya existe en `data/raw/<fuente>/index.jsonl`,
        reutiliza el HTML guardado sin hacer petición HTTP. En caso contrario,
        descarga, guarda el HTML crudo en `data/raw/<fuente>/<sha256>.html` y
        registra la descarga en `index.jsonl` (append-only).
        """
        if cache:
            html_cacheado = self._leer_cache(url)
            if html_cacheado is not None:
                return html_cacheado

        if not self.permitido(url):
            raise PermissionError(f"robots.txt no permite {url}")

        espera = self.pausa - (time.monotonic() - self._ultima_peticion)
        if espera > 0:
            time.sleep(espera)

        r = self.session.get(url, timeout=self.timeout)
        self._ultima_peticion = time.monotonic()
        self.stats["peticiones"] += 1
        r.raise_for_status()
        r.encoding = "utf-8"
        html = r.text

        # Hash del contenido para deduplicación de ficheros crudos
        hash_contenido = hashlib.sha256(html.encode("utf-8")).hexdigest()
        ruta = self.dir_raw / f"{hash_contenido}.html"

        # Directorio raw e índice
        self.dir_raw.mkdir(parents=True, exist_ok=True)
        self.dir_raw_index.parent.mkdir(parents=True, exist_ok=True)

        # Si ya existe el fichero con ese hash, no lo reescribimos
        if not ruta.exists():
            ruta.write_text(html, encoding="utf-8")

        # Registro en índice (append-only): url, cuándo, hash, ruta
        entrada_index = {
            "url": url,
            "descargado_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "sha256_contenido": hash_contenido,
            "ruta": str(ruta.relative_to(RAIZ)),
        }
        with open(self.dir_raw_index, "a", encoding="utf-8") as f:
            f.write(json.dumps(entrada_index, ensure_ascii=False) + "\n")

        return html

    def _rechazar(self, url, motivo, tipo, detalle="", html_hash=None):
        """Contabiliza un rechazo y lo escribe en data/rechazados/<fuente>.jsonl.

        Evita duplicar líneas en el JSONL cuando (url, html_hash, tipo, motivo)
        ya se registró, pero siempre contabiliza el rechazo en `self.stats` para
        esta ejecución. `rechazados_nuevos` indica cuántas líneas nuevas se han
        escrito.
        """
        if tipo == "descarga":
            self.stats["rechazados_descarga"] += 1
        elif tipo == "parseo":
            self.stats["rechazados_parseo"] += 1
        elif tipo == "validacion":
            self.stats["rechazados_validacion"] += 1

        clave = (url, html_hash or "", tipo, motivo)
        if clave in self._rechazos_vistos:
            return
        self._rechazos_vistos.add(clave)

        self.salida_rechazados.parent.mkdir(parents=True, exist_ok=True)
        entrada = {
            "fuente": self.nombre,
            "url": url,
            "motivo": motivo,
            "tipo": tipo,  # "descarga" | "parseo" | "validacion"
            "detalle": detalle,
            "scraped_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "html_hash": html_hash,
        }
        with open(self.salida_rechazados, "a", encoding="utf-8") as f:
            f.write(json.dumps(entrada, ensure_ascii=False) + "\n")
        self.stats["rechazados_nuevos"] += 1

    def _cargar_rechazos_previos(self):
        """Rellena `_rechazos_vistos` con los rechazos de ejecuciones anteriores.

        Solo se cargan `parseo` y `validacion`, que son deterministas: repetir
        el mismo registro daría el mismo rechazo. Los de `descarga` se dejan
        fuera a propósito, porque un timeout o un 5xx puede ser transitorio y
        ese registro debe reintentarse en la siguiente ejecución.
        """
        if not self.salida_rechazados.exists():
            return
        with open(self.salida_rechazados, encoding="utf-8") as f:
            for linea in f:
                if not linea.strip():
                    continue
                try:
                    r = json.loads(linea)
                except json.JSONDecodeError:
                    continue  # línea corrupta: no impide arrancar
                if isinstance(r, dict) and r.get("tipo") in ("parseo", "validacion"):
                    clave = (
                        r.get("url", ""),
                        r.get("html_hash") or "",
                        r.get("tipo"),
                        r.get("motivo") or "",
                    )
                    self._rechazos_vistos.add(clave)

    # ---- salida incremental ------------------------------------------------
    def _cargar_vistos(self):
        """url -> hash de lo que ya está en el JSONL (la última versión gana)."""
        vistos = {}
        if not self.salida.exists():
            return vistos
        with open(self.salida, encoding="utf-8") as f:
            for num_linea, linea in enumerate(f, start=1):
                if not linea.strip():
                    continue
                try:
                    r = json.loads(linea)
                except json.JSONDecodeError as e:
                    self.log.warning(
                        "evento=linea_defectuosa run_id=%s fuente=%s linea=%d error=%s",
                        self.run_id, self.nombre, num_linea,
                        json.dumps(str(e), ensure_ascii=False),
                    )
                    continue
                if not isinstance(r, dict) or not r.get("url") or not r.get("hash"):
                    self.log.warning(
                        "evento=linea_defectuosa run_id=%s fuente=%s linea=%d error=%s",
                        self.run_id, self.nombre, num_linea,
                        json.dumps("faltan url o hash", ensure_ascii=False),
                    )
                    continue
                vistos[r["url"]] = r["hash"]
        return vistos

    def ejecutar(self, max_paginas=None, completa=False, refrescar=False):
        """Recorre la fuente. Por defecto es incremental: solo guarda lo nuevo
        o modificado y para en cuanto una página entera ya es conocida."""
        inicio = time.monotonic()
        self.run_id = uuid.uuid4().hex[:12]
        self.salida.parent.mkdir(parents=True, exist_ok=True)
        vistos = self._cargar_vistos()
        self._cargar_rechazos_previos()
        paginas, seguidos = 0, 0
        try:
            self._cargar_robots(self.cfg["url_base"])
            with open(self.salida, "a", encoding="utf-8") as out:
                for urls in self.listar(max_paginas):
                    paginas += 1
                    conocidas = 0
                    for url in urls:
                        if url in vistos and not refrescar:
                            conocidas += 1
                            self.stats["sin_cambios"] += 1
                            continue
                        html = None
                        hash_html = None
                        etapa = "descarga"
                        try:
                            html = self.descargar(url, cache=False)
                            hash_html = hashlib.sha256(html.encode("utf-8")).hexdigest()

                            etapa = "parseo"
                            reg = self.parsear(html, url)
                            reg["fuente"] = self.nombre
                            reg["url"] = url
                            reg["hash"] = calcular_hash(reg)
                            reg["scraped_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

                            # Validación determinista
                            etapa = "validacion"
                            ok, motivo = self.validar(reg)
                            if not ok:
                                self._rechazar(url, motivo, "validacion", "", hash_html)
                                continue

                            seguidos = 0
                            if vistos.get(url) == reg["hash"]:
                                self.stats["sin_cambios"] += 1
                                continue
                            out.write(json.dumps(reg, ensure_ascii=False) + "\n")
                            out.flush()
                            vistos[url] = reg["hash"]
                            self.stats["nuevos"] += 1
                            self.stats["validados"] += 1

                        except Exception as e:  # un fallo no para la ejecución
                            self.stats["errores"] += 1
                            seguidos += 1
                            self._rechazar(url, str(e), etapa, type(e).__name__, hash_html)
                            self.log.error(
                                "evento=error run_id=%s fuente=%s etapa=%s url=%s error=%s",
                                self.run_id, self.nombre, etapa, url,
                                json.dumps(str(e), ensure_ascii=False),
                            )
                            if seguidos >= self.max_errores_seguidos:
                                raise RuntimeError("demasiados errores seguidos") from e
                    if urls and conocidas == len(urls) and not completa and not refrescar:
                        break  # modo incremental: ya tenemos todo lo siguiente
        finally:
            # Estimación del total: (última página del paginador + 1) x items
            # por página. En modo ventana el paginador da el total FILTRADO de
            # la ventana, no el de toda la fuente; por eso se marca el alcance.
            alcance = ("ventana_filtrada" if getattr(self, "ventana", None)
                       else "fuente_completa")
            items_por_pagina = getattr(self, "ITEMS_POR_PAGINA", 0)
            if items_por_pagina and self.ultima_pagina is not None:
                self.stats["total_fuente_estimado"] = (
                    (self.ultima_pagina + 1) * items_por_pagina)

            rechazados = (self.stats["rechazados_descarga"] +
                          self.stats["rechazados_parseo"] +
                          self.stats["rechazados_validacion"])
            self.log.info(
                "evento=resumen run_id=%s fuente=%s paginas=%d items_nuevos=%d "
                "sin_cambios=%d errores=%d peticiones=%d duracion_s=%.1f validados=%d "
                "rechazados_total=%d rechazados_descarga=%d rechazados_parseo=%d "
                "rechazados_validacion=%d "
                "total_fuente_estimado=%d total_alcance=%s total_es_estimacion=true",
                self.run_id, self.nombre, paginas,
                self.stats["nuevos"], self.stats["sin_cambios"],
                self.stats["errores"], self.stats["peticiones"],
                time.monotonic() - inicio,
                self.stats["validados"],
                rechazados,
                self.stats["rechazados_descarga"],
                self.stats["rechazados_parseo"],
                self.stats["rechazados_validacion"],
                self.stats["total_fuente_estimado"],
                alcance,
            )
        return self.stats