"""Convierte el XML de `nmap -sV -oX` en el inventario del Vigilante de vulnerabilidades (JSONL).

Uso (desde la raíz del repo):
    python -m lab.parse_nmap --xml lab/datos/scan.xml --salida lab/datos/inventario.jsonl

Solo acepta hosts de la red del laboratorio (172.30.0.0/24 por defecto): si el XML trae
una IP de fuera, aborta sin escribir nada. El inventario va en un único sentido, del
laboratorio al sistema.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from defusedxml import ElementTree as ET

LOG = logging.getLogger("parse_nmap")

RED_LAB_POR_DEFECTO = "172.30.0.0/24"
TAMANO_MAXIMO_XML = 20 * 1024 * 1024  # 20 MB
CAMPOS_CPE23 = 11  # part, vendor, product, version, update, edition, language, sw_edition, target_sw, target_hw, other
PATRON_VERSION = re.compile(r"^([0-9][0-9A-Za-z.]*)")

# Productos en los que nmap da la versión de un protocolo y no la del software.
# Ejemplo: "Apache Tomcat/Coyote JSP engine 1.1" es el conector HTTP/1.1, no Tomcat 1.1.
PRODUCTOS_VERSION_DE_PROTOCOLO = frozenset({
    "Apache Tomcat/Coyote JSP engine",
    "Apache Jserv",
})


class FueraDeRangoError(Exception):
    """El XML contiene un host fuera de la red autorizada del laboratorio."""


@dataclass
class Servicio:
    escaneo_id: str
    fecha_escaneo: str
    ip: str
    hostname: str | None
    puerto: int
    protocolo: str
    servicio: str | None
    producto: str | None
    version_raw: str | None
    version: str | None
    estado_version: str  # confirmada | rango | sin_version | no_reconocido
    confianza: int
    cpe23: list[str] = field(default_factory=list)


def cpe22_a_23(cpe: str) -> str | None:
    """Convierte 'cpe:/a:apache:http_server:2.4.25' a CPE 2.3. Devuelve None si no es de aplicación."""
    if not cpe.startswith("cpe:/a:"):
        return None
    partes = cpe[len("cpe:/"):].split(":")
    partes += ["*"] * (CAMPOS_CPE23 - len(partes))
    return "cpe:2.3:" + ":".join(p or "*" for p in partes[:CAMPOS_CPE23])


def normalizar_version(version_raw: str | None) -> str | None:
    """'5.0.51a-3ubuntu5' -> '5.0.51a' ; '4.7p1 Debian 8ubuntu1' -> '4.7p1'."""
    if not version_raw:
        return None
    coincidencia = PATRON_VERSION.match(version_raw.strip())
    return coincidencia.group(1) if coincidencia else None


def clasificar_version(metodo: str | None, producto: str | None, version_raw: str | None) -> str:
    """Solo 'confirmada' permite al comprobador decir afectado / no afectado.

    - no_reconocido: nmap no identificó el servicio, solo adivina por el puerto (method="table").
    - sin_version: no hay producto, no hay versión o la versión es la de un protocolo.
    - rango: nmap solo acota la versión ("8.3.0 - 8.3.7", "3.X").
    - confirmada: producto y versión concretos sacados del banner.
    """
    if metodo == "table":
        return "no_reconocido"
    if not producto or not version_raw:
        return "sin_version"
    if producto in PRODUCTOS_VERSION_DE_PROTOCOLO:
        return "sin_version"
    if " - " in version_raw or ".X" in version_raw.upper():
        return "rango"
    if normalizar_version(version_raw) is None:
        return "sin_version"
    return "confirmada"


def ajustar_cpe_a_version(cpe23: str, version: str | None) -> str:
    """Deja en el campo versión del CPE solo una versión concreta y comparable.

    - Con versión confirmada quita la revisión de la distribución: nmap da
      'mysql:5.0.51a-3ubuntu5' y el NVD publica 'mysql:5.0.51a'.
    - Sin versión confirmada (rango, protocolo...) pone '*': así ningún cruce
      por CPE exacto puede dar un falso "afectado".
    """
    partes = cpe23.split(":")
    # cpe:2.3:part:vendor:product:version:...
    if len(partes) <= 5:
        return cpe23
    if not version:
        partes[5] = "*"
    elif partes[5] not in ("*", "-", version) and partes[5].startswith(version):
        partes[5] = version
    return ":".join(partes)


def parsear(xml_path: Path, red_autorizada: ipaddress.IPv4Network) -> tuple[dict, list[Servicio]]:
    # Se lee como mucho el límite + 1 byte: un XML enorme no llega a cargarse entero en memoria
    # (revisión de Diego en #27; antes read_bytes() lo cargaba todo y luego comprobaba el tamaño)
    with xml_path.open("rb") as f:
        datos = f.read(TAMANO_MAXIMO_XML + 1)
    if len(datos) > TAMANO_MAXIMO_XML:
        raise ValueError(f"El XML supera {TAMANO_MAXIMO_XML} bytes")

    raiz = ET.fromstring(datos)
    if raiz.tag != "nmaprun":
        raise ValueError("No es un XML de nmap (falta <nmaprun>)")

    escaneo_id = hashlib.sha256(datos).hexdigest()
    fecha = datetime.fromtimestamp(int(raiz.get("start", "0")), tz=timezone.utc).isoformat()
    escaneo = {
        "escaneo_id": escaneo_id,
        "fecha_escaneo": fecha,
        "version_nmap": raiz.get("version"),
        "argumentos": raiz.get("args"),
        "red_autorizada": str(red_autorizada),
    }

    servicios: list[Servicio] = []
    for host in raiz.iter("host"):
        estado = host.find("status")
        if estado is None or estado.get("state") != "up":
            continue

        ip = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"), None)
        if ip is None:
            LOG.warning("Host sin IPv4, se ignora")
            continue
        if ipaddress.ip_address(ip) not in red_autorizada:
            raise FueraDeRangoError(f"{ip} está fuera de la red autorizada {red_autorizada}")

        nombre = host.find("./hostnames/hostname")
        hostname = nombre.get("name") if nombre is not None else None

        for puerto in host.findall("./ports/port"):
            estado_puerto = puerto.find("state")
            if estado_puerto is None or estado_puerto.get("state") != "open":
                continue

            svc = puerto.find("service")
            metodo = svc.get("method") if svc is not None else None
            producto = svc.get("product") if svc is not None else None
            version_raw = svc.get("version") if svc is not None else None
            cpes = [c.text for c in svc.findall("cpe")] if svc is not None else []

            estado_version = clasificar_version(metodo, producto, version_raw)
            # Solo guardamos versión normalizada si es concreta: en un rango o en una
            # versión de protocolo sería un dato engañoso para el comprobador.
            version = normalizar_version(version_raw) if estado_version == "confirmada" else None
            cpe23 = [c for c in (cpe22_a_23(x) for x in cpes if x) if c]
            cpe23 = [ajustar_cpe_a_version(c, version) for c in cpe23]

            servicios.append(
                Servicio(
                    escaneo_id=escaneo_id,
                    fecha_escaneo=fecha,
                    ip=ip,
                    hostname=hostname,
                    puerto=int(puerto.get("portid", "0")),
                    protocolo=puerto.get("protocol", "tcp"),
                    servicio=svc.get("name") if svc is not None else None,
                    producto=producto,
                    version_raw=version_raw,
                    version=version,
                    estado_version=estado_version,
                    confianza=int(svc.get("conf", "0")) if svc is not None else 0,
                    cpe23=cpe23,
                )
            )
    return escaneo, servicios


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--xml", type=Path, required=True, help="Salida de nmap -oX")
    parser.add_argument("--salida", type=Path, required=True, help="Fichero JSONL de inventario")
    parser.add_argument("--red", default=RED_LAB_POR_DEFECTO, help="Red autorizada del laboratorio")
    args = parser.parse_args()

    try:
        red = ipaddress.ip_network(args.red, strict=True)
        escaneo, servicios = parsear(args.xml, red)
    except FueraDeRangoError as error:
        LOG.error("ABORTADO: %s", error)
        return 2
    except (OSError, ValueError, ET.ParseError) as error:
        LOG.error("No se pudo procesar %s: %s", args.xml, error)
        return 1

    args.salida.parent.mkdir(parents=True, exist_ok=True)
    with args.salida.open("w", encoding="utf-8", newline="\n") as f:
        for s in servicios:
            f.write(json.dumps(asdict(s), ensure_ascii=False) + "\n")

    resumen = Counter(s.estado_version for s in servicios)
    LOG.info("Escaneo %s... (%s): %d servicios", escaneo["escaneo_id"][:12], escaneo["fecha_escaneo"], len(servicios))
    for estado, total in sorted(resumen.items()):
        LOG.info("  %-14s %d", estado, total)
    LOG.info("Inventario escrito en %s", args.salida)
    return 0


if __name__ == "__main__":
    sys.exit(main())
