"""Descarga masiva inicial de datos CVE: NVD, CISA KEV y EPSS.

Guarda los ficheros originales (comprimidos, sin transformar) en data/raw/:

    data/raw/nvd/nvdcve-2.0-<anio>.json.gz
    data/raw/nvd/nvdcve-2.0-recent.json.gz
    data/raw/nvd/nvdcve-2.0-modified.json.gz
    data/raw/kev/known_exploited_vulnerabilities-<fecha>.json
    data/raw/epss/epss_scores-<fecha>.csv.gz

La descarga es reanudable: si el fichero ya existe no se vuelve a bajar salvo
que se pase --forzar. Los feeds del NVD se verifican con el sha256 de su .meta.

Uso (desde la raíz del repo):

    python -m ingesta.cve.descargar --todo
    python -m ingesta.cve.descargar --nvd --desde-anio 2015
    python -m ingesta.cve.descargar --kev --epss
"""
import argparse
import gzip
import hashlib
import json
import logging
import time
from datetime import date, datetime, timezone
from pathlib import Path

import requests
import yaml
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from ingesta.scrapers.base import RAIZ

CONFIG = RAIZ / "ingesta" / "config" / "cve.yml"
DIR_RAW = RAIZ / "data" / "raw"
MANIFIESTO = DIR_RAW / "cve" / "_descargas.json"


def configurar_log():
    log = logging.getLogger("cve.descarga")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    formato = logging.Formatter("%(asctime)s %(levelname)s %(message)s",
                                datefmt="%Y-%m-%dT%H:%M:%S")
    carpeta = RAIZ / "data" / "logs"
    carpeta.mkdir(parents=True, exist_ok=True)
    for h in (logging.FileHandler(carpeta / "cve-descarga.log", encoding="utf-8"),
              logging.StreamHandler()):
        h.setFormatter(formato)
        log.addHandler(h)
    return log


def cargar_config():
    return yaml.safe_load(CONFIG.read_text(encoding="utf-8"))


def crear_sesion(cfg):
    reintentos = Retry(
        total=int(cfg.get("max_reintentos", 4)),
        backoff_factor=2,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
        respect_retry_after_header=True,
    )
    s = requests.Session()
    s.headers["User-Agent"] = cfg["user_agent"]
    s.mount("https://", HTTPAdapter(max_retries=reintentos))
    s.mount("http://", HTTPAdapter(max_retries=reintentos))
    return s


def sha256(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest().upper()


def sha256_json(ruta):
    """sha256 del JSON descomprimido (es lo que publica el .meta del NVD)."""
    h = hashlib.sha256()
    with gzip.open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest().upper()


def _anotar_descarga(url, ruta, cfg, log):
    """Deja constancia en un manifiesto de qué se descargó y con qué hash."""
    MANIFIESTO.parent.mkdir(parents=True, exist_ok=True)
    datos = []
    if MANIFIESTO.exists():
        try:
            datos = json.loads(MANIFIESTO.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            datos = []
    datos = [d for d in datos if d.get("ruta") != str(ruta.relative_to(RAIZ))]
    datos.append({
        "url": url,
        "ruta": str(ruta.relative_to(RAIZ)),
        "bytes": ruta.stat().st_size,
        "sha256": sha256(ruta),
        "descargado_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "user_agent": cfg["user_agent"],
    })
    MANIFIESTO.write_text(json.dumps(datos, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8")
    log.info("descargado url=%s ruta=%s bytes=%d", url, ruta.relative_to(RAIZ),
             ruta.stat().st_size)


def descargar(sesion, cfg, url, destino, forzar=False, log=None):
    """Descarga url en destino de forma atómica. Devuelve True si bajó algo."""
    log = log or logging.getLogger("cve.descarga")
    if destino.exists() and not forzar:
        log.info("ya existe, se omite ruta=%s", destino.relative_to(RAIZ))
        return False
    destino.parent.mkdir(parents=True, exist_ok=True)
    parcial = destino.with_suffix(destino.suffix + ".part")
    log.info("descargando url=%s -> %s", url, destino.relative_to(RAIZ))
    with sesion.get(url, stream=True, timeout=float(cfg["timeout_segundos"])) as r:
        r.raise_for_status()
        with open(parcial, "wb") as f:
            for bloque in r.iter_content(chunk_size=1 << 20):
                if bloque:
                    f.write(bloque)
    parcial.replace(destino)
    _anotar_descarga(url, destino, cfg, log)
    return True


def _sha256_meta(sesion, cfg, url_meta, log):
    """sha256 publicado en el .meta del NVD (en mayúsculas), o None."""
    r = sesion.get(url_meta, timeout=float(cfg["timeout_segundos"]))
    if r.status_code == 404:
        return None
    r.raise_for_status()
    for linea in r.text.splitlines():
        if linea.lower().startswith("sha256:"):
            return linea.split(":", 1)[1].strip().upper()
    return None


def descargar_nvd(sesion, cfg, desde_anio, hasta_anio, forzar, log):
    base = cfg["nvd"]["url_base"].rstrip("/")
    hasta_anio = hasta_anio or date.today().year
    if desde_anio > hasta_anio:
        raise ValueError("--desde-anio no puede ser mayor que --hasta-anio")
    nombres = [str(a) for a in range(desde_anio, hasta_anio + 1)]
    nombres += [str(n) for n in cfg["nvd"].get("ficheros_extra", [])]

    for nombre in nombres:
        destino = DIR_RAW / "nvd" / f"nvdcve-2.0-{nombre}.json.gz"
        url = f"{base}/nvdcve-2.0-{nombre}.json.gz"
        esperado = _sha256_meta(sesion, cfg, f"{base}/nvdcve-2.0-{nombre}.meta", log)
        if destino.exists() and not forzar and esperado:
            if sha256_json(destino) == esperado:
                log.info("NVD %s ya presente y verificado", nombre)
                continue
            log.warning("NVD %s con sha256 distinto: se vuelve a descargar", nombre)
        descargar(sesion, cfg, url, destino, forzar=True, log=log)
        if esperado:
            obtenido = sha256_json(destino)
            if obtenido != esperado:
                raise RuntimeError(
                    f"sha256 de {destino.name} no coincide (esperado {esperado}, "
                    f"obtenido {obtenido})")
            log.info("NVD %s verificado (sha256 %s...)", nombre, obtenido[:12])


def descargar_kev(sesion, cfg, forzar, log):
    hoy = date.today().isoformat()
    destino = DIR_RAW / "kev" / f"known_exploited_vulnerabilities-{hoy}.json"
    descargar(sesion, cfg, cfg["kev"]["url"], destino, forzar=forzar, log=log)


def descargar_epss(sesion, cfg, forzar, log):
    hoy = date.today().isoformat()
    destino = DIR_RAW / "epss" / f"epss_scores-{hoy}.csv.gz"
    descargar(sesion, cfg, cfg["epss"]["url"], destino, forzar=forzar, log=log)


def main():
    config = cargar_config()
    ap = argparse.ArgumentParser(description="Descarga masiva inicial de CVE, KEV y EPSS")
    ap.add_argument("--todo", action="store_true", help="NVD + KEV + EPSS")
    ap.add_argument("--nvd", action="store_true", help="feeds JSON 2.0 del NVD")
    ap.add_argument("--kev", action="store_true", help="catálogo CISA KEV")
    ap.add_argument("--epss", action="store_true", help="puntuaciones EPSS del día")
    ap.add_argument("--desde-anio", type=int, default=config["nvd"]["desde_anio"],
                    help="primer año del NVD (por defecto el de cve.yml)")
    ap.add_argument("--hasta-anio", type=int, default=config["nvd"]["hasta_anio"],
                    help="último año del NVD (por defecto el año actual)")
    ap.add_argument("--forzar", action="store_true", help="vuelve a descargar lo existente")
    args = ap.parse_args()

    if not (args.todo or args.nvd or args.kev or args.epss):
        ap.error("indica --todo, --nvd, --kev o --epss")

    log = configurar_log()
    sesion = crear_sesion(config)
    inicio = time.monotonic()
    try:
        if args.todo or args.nvd:
            descargar_nvd(sesion, config, args.desde_anio, args.hasta_anio,
                          args.forzar, log)
        if args.todo or args.kev:
            descargar_kev(sesion, config, args.forzar, log)
        if args.todo or args.epss:
            descargar_epss(sesion, config, args.forzar, log)
    finally:
        log.info("fin descarga duracion=%.1fs", time.monotonic() - inicio)


if __name__ == "__main__":
    main()
