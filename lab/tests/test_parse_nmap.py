"""Pruebas del parser de nmap del laboratorio (sin red ni Docker)."""
import csv
import ipaddress
import json
from pathlib import Path

import pytest

from lab.parse_nmap import (
    FueraDeRangoError,
    ajustar_cpe_a_version,
    clasificar_version,
    cpe22_a_23,
    normalizar_version,
    parsear,
)

RED_LAB = ipaddress.ip_network("172.30.0.0/24")
DATOS = Path(__file__).resolve().parents[1] / "datos"

XML_MINIMO = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV" start="1795562288" version="7.95">
  <host>
    <status state="up"/>
    <address addr="{ip}" addrtype="ipv4"/>
    <hostnames><hostname name="srv-prueba"/></hostnames>
    <ports>
      <port protocol="tcp" portid="21"><state state="open"/>
        <service name="ftp" product="vsftpd" version="2.3.4" method="probed" conf="10">
          <cpe>cpe:/a:vsftpd:vsftpd:2.3.4</cpe></service></port>
      <port protocol="tcp" portid="3306"><state state="open"/>
        <service name="mysql" product="MySQL" version="5.0.51a-3ubuntu5" method="probed" conf="10">
          <cpe>cpe:/a:mysql:mysql:5.0.51a-3ubuntu5</cpe></service></port>
      <port protocol="tcp" portid="111"><state state="open"/>
        <service name="rpcbind" version="2" method="probed" conf="10"/></port>
      <port protocol="tcp" portid="8180"><state state="open"/>
        <service name="http" product="Apache Tomcat/Coyote JSP engine" version="1.1" method="probed" conf="10">
          <cpe>cpe:/a:apache:coyote_http_connector:1.1</cpe></service></port>
      <port protocol="tcp" portid="5432"><state state="open"/>
        <service name="postgresql" product="PostgreSQL DB" version="8.3.0 - 8.3.7" method="probed" conf="10">
          <cpe>cpe:/a:postgresql:postgresql:8.3</cpe></service></port>
      <port protocol="tcp" portid="1524"><state state="open"/>
        <service name="ingreslock" method="table" conf="3"/></port>
      <port protocol="tcp" portid="9999"><state state="closed"/></port>
    </ports>
  </host>
</nmaprun>
"""


def _xml(tmp_path, ip="172.30.0.12"):
    ruta = tmp_path / "scan.xml"
    ruta.write_text(XML_MINIMO.format(ip=ip), encoding="utf-8")
    return ruta


def test_cpe22_a_23_y_normalizar_version():
    assert cpe22_a_23("cpe:/a:apache:http_server:2.4.25") == "cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*"
    assert cpe22_a_23("cpe:/o:linux:linux_kernel") is None
    assert normalizar_version("4.7p1 Debian 8ubuntu1") == "4.7p1"
    assert normalizar_version("5.0.51a-3ubuntu5") == "5.0.51a"
    assert normalizar_version(None) is None


def test_clasificar_version_casos_engañosos():
    assert clasificar_version("probed", "vsftpd", "2.3.4") == "confirmada"
    assert clasificar_version("table", None, None) == "no_reconocido"
    # rpcbind "2" es la versión del protocolo RPC, sin producto
    assert clasificar_version("probed", None, "2") == "sin_version"
    # Coyote 1.1 es HTTP/1.1, no la versión de Tomcat
    assert clasificar_version("probed", "Apache Tomcat/Coyote JSP engine", "1.1") == "sin_version"
    assert clasificar_version("probed", "PostgreSQL DB", "8.3.0 - 8.3.7") == "rango"
    assert clasificar_version("probed", "Samba smbd", "3.X - 4.X") == "rango"


def test_ajustar_cpe_a_version():
    assert ajustar_cpe_a_version("cpe:2.3:a:mysql:mysql:5.0.51a-3ubuntu5:*:*:*:*:*:*:*", "5.0.51a") == \
        "cpe:2.3:a:mysql:mysql:5.0.51a:*:*:*:*:*:*:*"
    assert ajustar_cpe_a_version("cpe:2.3:a:postgresql:postgresql:8.3:*:*:*:*:*:*:*", None) == \
        "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"


def test_parsear_solo_abiertos_y_estados(tmp_path):
    escaneo, servicios = parsear(_xml(tmp_path), RED_LAB)
    por_puerto = {s.puerto: s for s in servicios}

    assert 9999 not in por_puerto  # cerrado
    assert len(escaneo["escaneo_id"]) == 64
    assert por_puerto[21].estado_version == "confirmada"
    assert por_puerto[3306].version == "5.0.51a"
    assert por_puerto[3306].cpe23 == ["cpe:2.3:a:mysql:mysql:5.0.51a:*:*:*:*:*:*:*"]
    assert por_puerto[111].estado_version == "sin_version"
    assert por_puerto[8180].estado_version == "sin_version"
    assert por_puerto[8180].version is None
    assert por_puerto[8180].cpe23 == ["cpe:2.3:a:apache:coyote_http_connector:*:*:*:*:*:*:*:*"]
    assert por_puerto[5432].estado_version == "rango"
    assert por_puerto[5432].version is None
    assert por_puerto[1524].estado_version == "no_reconocido"


def test_parsear_aborta_fuera_del_laboratorio(tmp_path):
    with pytest.raises(FueraDeRangoError):
        parsear(_xml(tmp_path, ip="8.8.8.8"), RED_LAB)


def test_xml_demasiado_grande_se_rechaza_sin_leerlo_entero(tmp_path, monkeypatch):
    import lab.parse_nmap as m
    monkeypatch.setattr(m, "TAMANO_MAXIMO_XML", 100)
    grande = tmp_path / "grande.xml"
    grande.write_bytes(b"<nmaprun>" + b" " * 10_000 + b"</nmaprun>")
    leidos = []
    abrir = Path.open

    def abrir_espiando(self, *a, **k):
        f = abrir(self, *a, **k)
        leer = f.read
        f.read = lambda n=-1: leidos.append(n) or leer(n)
        return f
    monkeypatch.setattr(Path, "open", abrir_espiando)
    with pytest.raises(ValueError, match="supera"):
        m.parsear(grande, RED_LAB)
    assert leidos == [101]  # nunca pide el fichero entero


def test_compose_guarda_el_escaneo_donde_lo_lee_el_parser():
    compose = (Path(__file__).resolve().parents[1] / "docker-compose.yml").read_text()
    assert "./datos:/out" in compose and "/out/scan.xml" in compose


def test_ficheros_del_repo_pasan_el_cargador_de_sendoa():
    """inventario.jsonl y activos.csv tienen que entrar sin errores en PostgreSQL.

    Usa la validación del cargador de Sendoa; se salta si no están sus dependencias.
    """
    cargar = pytest.importorskip("ingesta.inventario.cargar")
    normalizar_activo, normalizar_servicio = cargar.normalizar_activo, cargar.normalizar_servicio
    lineas = (DATOS / "inventario.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lineas) == 23
    estados = [normalizar_servicio(json.loads(l))[10] for l in lineas]
    assert estados.count("confirmada") == 6

    with open(DATOS / "activos.csv", encoding="utf-8-sig", newline="") as f:
        activos = [normalizar_activo(fila) for fila in csv.DictReader(f)]
    assert {a[0] for a in activos} == {"172.30.0.10", "172.30.0.11", "172.30.0.12"}
