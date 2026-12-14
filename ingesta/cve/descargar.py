"""Descarga masiva inicial de datos CVE: NVD, CISA KEV, EPSS, cvelistV5 y CWE.

Guarda los ficheros originales (comprimidos, sin transformar) en data/raw/:

    data/raw/nvd/nvdcve-2.0-<anio>.json.gz
    data/raw/nvd/nvdcve-2.0-recent.json.gz
    data/raw/nvd/nvdcve-2.0-modified.json.gz
    data/raw/kev/known_exploited_vulnerabilities-<fecha>.json
    data/raw/epss/epss_scores-<fecha>.csv.gz
    data/raw/cvelistv5/<release>_all_CVEs_at_midnight.zip
    data/raw/cwe/cwec-<fecha>.xml.zip

La descarga es reanudable: si el fichero ya existe no se vuelve a bajar salvo
que se pase --forzar. Los feeds del NVD se verifican con el sha256 de su .meta.

Uso (desde la raíz del repo):

    python -m ingesta.cve.descargar --todo
    python -m ingesta.cve.descargar --nvd --desde-anio 2015
    python -m ingesta.cve.descargar --kev --epss --cvelistv5 --cwe
"""
import argparse
import gzip
import hashlib
import json
import logging
import time
import uuid
import zipfile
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
RUN_ID = uuid.uuid4().hex[:12]


class _FormateadorISO(logging.Formatter):
    """Timestamp ISO 8601 con zona horaria para el grok + kv de Logstash."""

    def formatTime(self, record, datefmt=None):
        return (datetime.fromtimestamp(record.created)
                .astimezone()
                .isoformat(timespec="seconds"))


class _RunIdFilter(logging.Filter):
    def filter(self, record):
        record.run_id = RUN_ID
        return True


def configurar_log():
    log = logging.getLogger("cve.descarga")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    formato = _FormateadorISO(
        "%(asctime)s %(levelname)s run_id=%(run_id)s %(message)s")
    carpeta = RAIZ / "data" / "logs"
    carpeta.mkdir(parents=True, exist_ok=True)
    for h in (logging.FileHandler(carpeta / "cve-descarga.log", encoding="utf-8"),
              logging.StreamHandler()):
        h.setFormatter(formato)
        h.addFilter(_RunIdFilter())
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


def _pausar(sesion, cfg):
    """Espera lo que falte para respetar pausa_segundos entre peticiones."""
    pausa = float(cfg.get("pausa_segundos", 0) or 0)
    ultima = getattr(sesion, "_cve_ultima_peticion", None)
    if pausa <= 0 or ultima is None:
        return
    espera = pausa - (time.monotonic() - ultima)
    if espera > 0:
        time.sleep(espera)


def _get(sesion, cfg, url, **kwargs):
    """GET respetando la pausa configurada y registrando la última petición."""
    _pausar(sesion, cfg)
    try:
        return sesion.get(url, **kwargs)
    finally:
        sesion._cve_ultima_peticion = time.monotonic()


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


def validar_kev(ruta):
    """Comprueba que el JSON de KEV descargado tiene la estructura esperada."""
    try:
        datos = json.loads(Path(ruta).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"KEV inválido: {exc}") from exc
    vulnerabilidades = datos.get("vulnerabilities") if isinstance(datos, dict) else None
    if not isinstance(vulnerabilidades, list) or not vulnerabilidades:
        raise ValueError("KEV inválido: falta la lista vulnerabilities")
    if not all(isinstance(v, dict) and v.get("cveID") for v in vulnerabilidades):
        raise ValueError("KEV inválido: hay entradas sin cveID")


def validar_epss(ruta):
    """Comprueba que el CSV.GZ de EPSS tiene cabecera y filas válidas."""
    try:
        with gzip.open(ruta, "rt", encoding="utf-8") as f:
            lineas = [linea for linea in f
                      if linea.strip() and not linea.lstrip().startswith("#")]
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"EPSS inválido: {exc}") from exc
    if len(lineas) < 2:
        raise ValueError("EPSS inválido: no hay datos además de la cabecera")
    columnas = [c.strip() for c in lineas[0].split(",")]
    if not {"cve", "epss", "percentile"}.issubset(columnas):
        raise ValueError(f"EPSS inválido: cabecera inesperada {columnas}")
    if len(lineas[1].split(",")) != len(columnas):
        raise ValueError("EPSS inválido: primera fila con columnas incorrectas")


def _validar_zip(ruta, sufijo, descripcion):
    try:
        with zipfile.ZipFile(ruta) as z:
            nombres = z.namelist()
    except (OSError, zipfile.BadZipFile) as exc:
        raise ValueError(f"{descripcion} inválido: {exc}") from exc
    if not any(nombre.endswith(sufijo) for nombre in nombres):
        raise ValueError(f"{descripcion} inválido: no contiene {sufijo}")


def validar_cvelistv5(ruta):
    """Comprueba que el ZIP de cvelistV5 contiene registros CVE JSON.

    El release baseline viene como un ZIP que contiene `cves.zip`; los releases
    antiguos traían los JSON directamente, así que se aceptan ambos formatos.
    """
    try:
        with zipfile.ZipFile(ruta) as z:
            nombres = z.namelist()
            if any(n.endswith(".json") for n in nombres):
                return
            anidado = next((n for n in nombres if n.endswith(".zip")), None)
            if not anidado:
                raise ValueError("cvelistV5 inválido: no contiene JSON ni cves.zip")
            with z.open(anidado) as f, zipfile.ZipFile(f) as interno:
                if not any(n.endswith(".json") for n in interno.namelist()):
                    raise ValueError("cvelistV5 inválido: cves.zip no contiene JSON")
    except (OSError, zipfile.BadZipFile) as exc:
        raise ValueError(f"cvelistV5 inválido: {exc}") from exc


def validar_cwe(ruta):
    """Comprueba que el ZIP del catálogo CWE contiene el XML."""
    _validar_zip(ruta, ".xml", "CWE")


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
    log.info("evento=descarga url=%s ruta=%s bytes=%d", url, ruta.relative_to(RAIZ),
             ruta.stat().st_size)


def descargar(sesion, cfg, url, destino, forzar=False, log=None,
              sha_esperado=None, validador=None):
    """Descarga url en destino de forma atómica.

    `sha_esperado` (NVD) se verifica sobre el JSON descomprimido y `validador`
    (KEV/EPSS) es una función que lanza ValueError si el contenido no es válido.
    La verificación ocurre siempre sobre el `.part`, antes de renombrarlo.
    """
    log = log or logging.getLogger("cve.descarga")
    if destino.exists() and not forzar:
        log.info("evento=descarga_omitida ruta=%s", destino.relative_to(RAIZ))
        return False
    destino.parent.mkdir(parents=True, exist_ok=True)
    parcial = destino.with_name(destino.name + ".part")
    log.info("evento=descarga_inicio url=%s ruta=%s", url, destino.relative_to(RAIZ))
    try:
        with _get(sesion, cfg, url, stream=True,
                  timeout=float(cfg["timeout_segundos"])) as r:
            r.raise_for_status()
            with open(parcial, "wb") as f:
                for bloque in r.iter_content(chunk_size=1 << 20):
                    if bloque:
                        f.write(bloque)
        if sha_esperado:
            obtenido = sha256_json(parcial)
            if obtenido != sha_esperado:
                raise RuntimeError(
                    f"sha256 de {destino.name} no coincide (esperado "
                    f"{sha_esperado}, obtenido {obtenido})")
        if validador:
            validador(parcial)
        parcial.replace(destino)
    except Exception:
        parcial.unlink(missing_ok=True)
        raise
    _anotar_descarga(url, destino, cfg, log)
    return True


def _sha256_meta(sesion, cfg, url_meta, log):
    """sha256 publicado en el .meta del NVD (en mayúsculas), o None."""
    r = _get(sesion, cfg, url_meta, timeout=float(cfg["timeout_segundos"]))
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
        if destino.exists() and not forzar:
            if not esperado:
                log.info("evento=nvd_sin_meta_se_reutiliza nombre=%s", nombre)
                continue
            if sha256_json(destino) == esperado:
                log.info("evento=nvd_ya_presente nombre=%s", nombre)
                continue
            log.warning("evento=nvd_sha_distinto nombre=%s", nombre)
        descargar(sesion, cfg, url, destino, forzar=True, log=log,
                  sha_esperado=esperado)
        if esperado:
            log.info("evento=nvd_verificado nombre=%s sha256=%s",
                     nombre, esperado[:12])


def descargar_kev(sesion, cfg, forzar, log):
    hoy = date.today().isoformat()
    destino = DIR_RAW / "kev" / f"known_exploited_vulnerabilities-{hoy}.json"
    descargar(sesion, cfg, cfg["kev"]["url"], destino, forzar=forzar, log=log,
              validador=validar_kev)


def descargar_epss(sesion, cfg, forzar, log):
    hoy = date.today().isoformat()
    destino = DIR_RAW / "epss" / f"epss_scores-{hoy}.csv.gz"
    descargar(sesion, cfg, cfg["epss"]["url"], destino, forzar=forzar, log=log,
              validador=validar_epss)


def _asset_cvelistv5(sesion, cfg, log):
    """Resuelve el ZIP baseline del último release de cvelistV5."""
    r = _get(sesion, cfg, cfg["cvelistv5"]["url_api"],
             timeout=float(cfg["timeout_segundos"]),
             headers={"Accept": "application/vnd.github+json"})
    r.raise_for_status()
    patron = cfg["cvelistv5"]["patron_asset"]
    for asset in (r.json().get("assets") or []):
        nombre = asset.get("name") or ""
        if patron in nombre and asset.get("browser_download_url"):
            log.info("evento=cvelistv5_asset nombre=%s", nombre)
            return asset["browser_download_url"], nombre
    raise RuntimeError(f"cvelistV5: no hay asset que contenga {patron}")


def descargar_cvelistv5(sesion, cfg, forzar, log):
    url, nombre = _asset_cvelistv5(sesion, cfg, log)
    destino = DIR_RAW / "cvelistv5" / nombre
    descargar(sesion, cfg, url, destino, forzar=forzar, log=log,
              validador=validar_cvelistv5)


def descargar_cwe(sesion, cfg, forzar, log):
    hoy = date.today().isoformat()
    destino = DIR_RAW / "cwe" / f"cwec-{hoy}.xml.zip"
    descargar(sesion, cfg, cfg["cwe"]["url"], destino, forzar=forzar, log=log,
              validador=validar_cwe)


def main():
    config = cargar_config()
    ap = argparse.ArgumentParser(
        description="Descarga masiva inicial de CVE (NVD, KEV, EPSS, cvelistV5 y CWE)")
    ap.add_argument("--todo", action="store_true",
                    help="NVD + KEV + EPSS + cvelistV5 + CWE")
    ap.add_argument("--nvd", action="store_true", help="feeds JSON 2.0 del NVD")
    ap.add_argument("--kev", action="store_true", help="catálogo CISA KEV")
    ap.add_argument("--epss", action="store_true", help="puntuaciones EPSS del día")
    ap.add_argument("--cvelistv5", action="store_true", help="CVE List V5 (release zip)")
    ap.add_argument("--cwe", action="store_true", help="catálogo MITRE CWE (XML zip)")
    ap.add_argument("--desde-anio", type=int, default=config["nvd"]["desde_anio"],
                    help="primer año del NVD (por defecto el de cve.yml)")
    ap.add_argument("--hasta-anio", type=int, default=config["nvd"]["hasta_anio"],
                    help="último año del NVD (por defecto el año actual)")
    ap.add_argument("--forzar", action="store_true", help="vuelve a descargar lo existente")
    args = ap.parse_args()

    if not (args.todo or args.nvd or args.kev or args.epss
            or args.cvelistv5 or args.cwe):
        ap.error("indica --todo, --nvd, --kev, --epss, --cvelistv5 o --cwe")

    log = configurar_log()
    sesion = crear_sesion(config)
    inicio = time.monotonic()
    log.info("evento=inicio")
    try:
        if args.todo or args.nvd:
            descargar_nvd(sesion, config, args.desde_anio, args.hasta_anio,
                          args.forzar, log)
        if args.todo or args.kev:
            descargar_kev(sesion, config, args.forzar, log)
        if args.todo or args.epss:
            descargar_epss(sesion, config, args.forzar, log)
        if args.todo or args.cvelistv5:
            descargar_cvelistv5(sesion, config, args.forzar, log)
        if args.todo or args.cwe:
            descargar_cwe(sesion, config, args.forzar, log)
    finally:
        log.info("evento=fin duracion=%.1fs", time.monotonic() - inicio)


if __name__ == "__main__":
    main()
