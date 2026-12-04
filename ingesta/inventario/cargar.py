"""Carga idempotente de `activos.csv` e `inventario.jsonl` en PostgreSQL.

Uso:
    python -m ingesta.inventario.cargar --inventario ~/bmt-data/inventario/inventario.jsonl --activos ~/bmt-data/inventario/activos.csv
"""
import argparse
import csv
from datetime import datetime
import ipaddress
import json
import logging
from pathlib import Path

from postgres.db import conectar

log = logging.getLogger("ingesta.inventario.cargar")

RUTA_INVENTARIO_DEFECTO = Path("~/bmt-data/inventario/inventario.jsonl")
RUTA_ACTIVOS_DEFECTO = Path("~/bmt-data/inventario/activos.csv")

CRITICIDADES_VALIDAS = frozenset({"baja", "media", "alta", "critica"})
PROTOCOLOS_VALIDOS = frozenset({"tcp", "udp"})

SQL_UPSERT_ACTIVO = """
    INSERT INTO activos (ip, nombre, criticidad, entorno, notas)
    VALUES (%s, %s, %s, %s, %s)
    ON CONFLICT (ip) DO UPDATE
    SET nombre = EXCLUDED.nombre,
        criticidad = EXCLUDED.criticidad,
        entorno = EXCLUDED.entorno,
        notas = EXCLUDED.notas,
        actualizado_at = now()
"""

SQL_INSERT_INVENTARIO = """
    INSERT INTO inventario (
        escaneo_id, fecha_escaneo, ip, hostname, puerto, protocolo,
        servicio, producto, version_raw, version, estado_version,
        confianza, cpe23
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    ON CONFLICT (escaneo_id, ip, puerto, protocolo) DO NOTHING
"""


def _texto_limpio(valor):
    if valor is None:
        return None
    texto = str(valor).strip()
    return texto or None


def _validar_ip(valor):
    texto = _texto_limpio(valor)
    if not texto:
        raise ValueError("IP vacía")
    return str(ipaddress.ip_address(texto))


def _validar_fecha_iso(valor):
    texto = _texto_limpio(valor)
    if not texto:
        raise ValueError("fecha_escaneo vacía")
    try:
        datetime.fromisoformat(texto)
    except ValueError as exc:
        raise ValueError(f"fecha_escaneo inválida: {texto!r}") from exc
    return texto


def _entero_en_rango(valor, minimo, maximo, nombre, permitir_nulo=False):
    if valor is None or (isinstance(valor, str) and not valor.strip()):
        if permitir_nulo:
            return None
        raise ValueError(f"{nombre} obligatorio")
    if isinstance(valor, bool):
        raise ValueError(f"{nombre} no puede ser booleano")
    num = int(valor)
    if not (minimo <= num <= maximo):
        raise ValueError(f"{nombre}={num} fuera de rango [{minimo}, {maximo}]")
    return num


def normalizar_activo(fila):
    """Valida y normaliza una fila de `activos.csv` para insertarla en `activos`."""
    ip = _validar_ip(fila.get("ip"))
    nombre = _texto_limpio(fila.get("nombre"))
    if not nombre:
        raise ValueError("nombre vacío en activo")
    criticidad = (_texto_limpio(fila.get("criticidad")) or "").lower()
    if criticidad not in CRITICIDADES_VALIDAS:
        raise ValueError(f"criticidad inválida: {criticidad!r}")
    entorno = _texto_limpio(fila.get("entorno"))
    if not entorno:
        raise ValueError("entorno vacío en activo")
    notas = _texto_limpio(fila.get("notas"))
    return (ip, nombre, criticidad, entorno, notas)


def normalizar_servicio(reg):
    """Valida y normaliza un registro de `inventario.jsonl` para `inventario`."""
    if not isinstance(reg, dict):
        raise ValueError("El registro de inventario no es un objeto JSON")

    escaneo_id = _texto_limpio(reg.get("escaneo_id"))
    if not escaneo_id:
        raise ValueError("escaneo_id vacío")
    fecha_escaneo = _validar_fecha_iso(reg.get("fecha_escaneo"))
    ip = _validar_ip(reg.get("ip"))
    puerto = _entero_en_rango(reg.get("puerto"), 1, 65535, "puerto")

    protocolo = (_texto_limpio(reg.get("protocolo")) or "").lower()
    if protocolo not in PROTOCOLOS_VALIDOS:
        raise ValueError(f"protocolo inválido: {protocolo!r}")

    estado_version = _texto_limpio(reg.get("estado_version"))
    if not estado_version:
        raise ValueError("estado_version vacío")

    confianza = _entero_en_rango(
        reg.get("confianza"), 0, 10, "confianza", permitir_nulo=True
    )

    cpe_crudo = reg.get("cpe23")
    if cpe_crudo is None:
        cpe23 = []
    elif isinstance(cpe_crudo, list):
        cpe23 = [str(c).strip() for c in cpe_crudo if isinstance(c, str) and c.strip()]
    else:
        raise ValueError("cpe23 debe ser una lista")

    return (
        escaneo_id,
        fecha_escaneo,
        ip,
        _texto_limpio(reg.get("hostname")),
        puerto,
        protocolo,
        _texto_limpio(reg.get("servicio")),
        _texto_limpio(reg.get("producto")),
        _texto_limpio(reg.get("version_raw")),
        _texto_limpio(reg.get("version")),
        estado_version,
        confianza,
        cpe23,
    )


def _ejecutar_lote(cur, sql, lote):
    cur.executemany(sql, lote)
    afectadas = cur.rowcount
    return afectadas if isinstance(afectadas, int) and afectadas >= 0 else None


def cargar_activos_csv(conn, ruta_csv, tamano_lote=1000):
    """Carga o actualiza activos desde un CSV en la tabla `activos`."""
    ruta = Path(ruta_csv).expanduser()
    if not ruta.is_file():
        raise FileNotFoundError(f"No existe el CSV de activos: {ruta}")

    leidos = 0
    validos = 0
    invalidos = 0
    lote = []

    with open(ruta, encoding="utf-8-sig", newline="") as f:
        lector = csv.DictReader(f)
        with conn.cursor() as cur:
            for num_fila, fila in enumerate(lector, start=2):
                leidos += 1
                limpia = {
                    k.strip(): v for k, v in fila.items() if isinstance(k, str)
                }
                try:
                    tupla = normalizar_activo(limpia)
                except ValueError as exc:
                    invalidos += 1
                    log.warning("Activo inválido en %s línea %d: %s", ruta.name, num_fila, exc)
                    continue
                lote.append(tupla)
                validos += 1
                if len(lote) >= tamano_lote:
                    cur.executemany(SQL_UPSERT_ACTIVO, lote)
                    lote.clear()
            if lote:
                cur.executemany(SQL_UPSERT_ACTIVO, lote)

    conn.commit()
    return {"leidos": leidos, "validos": validos, "invalidos": invalidos}


def cargar_inventario_jsonl(conn, ruta_jsonl, tamano_lote=2000):
    """Carga servicios nmap de `inventario.jsonl` ignorando duplicados del mismo escaneo."""
    ruta = Path(ruta_jsonl).expanduser()
    if not ruta.is_file():
        raise FileNotFoundError(f"No existe el JSONL de inventario: {ruta}")

    leidos = 0
    validos = 0
    invalidos = 0
    insertados = 0
    conteo_exacto = True
    lote = []

    def _vaciar(cur):
        nonlocal insertados, conteo_exacto
        if not lote:
            return
        afectadas = _ejecutar_lote(cur, SQL_INSERT_INVENTARIO, lote)
        if afectadas is None:
            conteo_exacto = False
        else:
            insertados += afectadas
        lote.clear()

    with open(ruta, encoding="utf-8") as f:
        with conn.cursor() as cur:
            for num_linea, linea in enumerate(f, start=1):
                cruda = linea.strip()
                if not cruda:
                    continue
                leidos += 1
                try:
                    reg = json.loads(cruda)
                    tupla = normalizar_servicio(reg)
                except (json.JSONDecodeError, ValueError) as exc:
                    invalidos += 1
                    log.warning(
                        "Servicio inválido en %s línea %d: %s",
                        ruta.name,
                        num_linea,
                        exc,
                    )
                    continue
                lote.append(tupla)
                validos += 1
                if len(lote) >= tamano_lote:
                    _vaciar(cur)
            _vaciar(cur)

    conn.commit()
    resumen = {
        "leidos": leidos,
        "validos": validos,
        "invalidos": invalidos,
    }
    if conteo_exacto:
        resumen["insertados"] = insertados
        resumen["omitidos"] = validos - insertados
    return resumen


def main():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    ap = argparse.ArgumentParser(
        description="Carga activos.csv e inventario.jsonl en PostgreSQL."
    )
    ap.add_argument("--activos", default=None, help="Ruta a activos.csv")
    ap.add_argument("--inventario", default=None, help="Ruta a inventario.jsonl")
    args = ap.parse_args()

    ruta_act = Path(args.activos).expanduser() if args.activos else None
    ruta_inv = Path(args.inventario).expanduser() if args.inventario else None

    if ruta_act is None and ruta_inv is None:
        def_act = RUTA_ACTIVOS_DEFECTO.expanduser()
        def_inv = RUTA_INVENTARIO_DEFECTO.expanduser()
        if def_act.is_file():
            ruta_act = def_act
        if def_inv.is_file():
            ruta_inv = def_inv
        if ruta_act is None and ruta_inv is None:
            raise SystemExit(
                "No se indicaron ficheros y tampoco existen las rutas por defecto en ~/bmt-data/inventario/."
            )

    resumen = {}
    with conectar() as conn:
        if ruta_act is not None:
            resumen["activos"] = cargar_activos_csv(conn, ruta_act)
        if ruta_inv is not None:
            resumen["inventario"] = cargar_inventario_jsonl(conn, ruta_inv)

    print(json.dumps(resumen, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
