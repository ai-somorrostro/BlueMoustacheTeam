"""Comprobador de versiones: cruza el inventario (PostgreSQL) con los rangos CPE del NVD
(Elasticsearch, índice vigilante-cve-cpe) y guarda las coincidencias en PostgreSQL.

Se lanza en g4-gpu:

    python -m comprobador.comprobar --seco     # calcula y enseña el resultado, sin escribir
    python -m comprobador.comprobar            # calcula y reescribe la tabla coincidencias

Reglas (lo más sencillo y explicable):
- Solo se comprueban servicios con estado_version = 'confirmada' del último escaneo de cada IP:
  con un rango ("8.3.0 - 8.3.7") o sin versión no se puede afirmar "afectado".
- Del NVD solo cuentan rangos con vulnerable = true y negado = false.
- cpe_exacto: el CPE del NVD trae una versión concreta y es la nuestra (también versión + update,
  porque el NVD guarda "openssh:4.7:p1" y nmap da "4.7p1").
- rango_version: el CPE del NVD trae "*" y límites (inicio/fin, incluidos o excluidos) que
  contienen nuestra versión. Un "*" sin ningún límite no se cuenta: no dice qué versiones.
- Si el NVD dice que el producto solo es vulnerable junto a una plataforma concreta (configuración
  AND, p. ej. "OpenSSH < 10.6 en Alpine Linux"), no se afirma: nmap no nos dice esa plataforma.
- en_kev sale de vigilante-cves (catálogo KEV de CISA).

Secretos: ~/bmt-secrets/es-ingest.env (lectura de vigilante-*) y ~/bmt-secrets/postgres-ingesta.env.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from collections import Counter
from dataclasses import dataclass, field, replace

from rag.fragmentos import ENV_ES, ES, cargar_env

log = logging.getLogger("comprobador")

INDICE_CPE = "vigilante-cve-cpe"
INDICE_CVES = "vigilante-cves"
LOTE_KEV = 1000

# nmap y el NVD no siempre llaman igual al fabricante. Mapa mínimo y revisado a mano con los datos
# (consulta del 9/12 sobre vigilante-cve-cpe). No se meten fabricantes que solo reempaquetan el
# producto (p. ej. redhat:vsftpd), porque sus CVE son de su paquete, no del producto original.
ALIAS_FABRICANTE: dict[tuple[str, str], set[str]] = {
    ("vsftpd", "vsftpd"): {"vsftpd_project", "beasts"},
    ("mysql", "mysql"): {"oracle"},
    ("proftpd", "proftpd"): {"proftpd_project"},
}

SQL_SERVICIOS = """
    SELECT host(i.ip), i.puerto, i.producto, i.version, i.cpe23
    FROM inventario i
    JOIN (SELECT ip, max(fecha_escaneo) AS ultima FROM inventario GROUP BY ip) u
      ON u.ip = i.ip AND u.ultima = i.fecha_escaneo
    WHERE i.estado_version = 'confirmada' AND i.version IS NOT NULL
    ORDER BY i.ip, i.puerto
"""

SQL_INSERTAR = """
    INSERT INTO coincidencias (ip, puerto, producto, version, cve_id, metodo, en_kev)
    VALUES (%s, %s, %s, %s, %s, %s, %s)
"""


# ------------------------------------------------------------------ versiones ---
def trozos_version(version: str) -> list:
    """'4.7p1' -> [4, 7, 'p', 1] ; '5.0.51a' -> [5, 0, 51, 'a'] ; '2.4.25' -> [2, 4, 25]."""
    return [int(t) if t.isdigit() else t.lower() for t in re.findall(r"\d+|[A-Za-z]+", version)]


def comparar_versiones(a: str, b: str) -> int:
    """-1 si a < b, 0 si son iguales, 1 si a > b.

    Compara trozo a trozo: números como números (2.4.9 < 2.4.25) y letras como texto.
    Si un trozo es número y el otro letra, el número es mayor (4.7.1 > 4.7p1).
    Si todo coincide, la más larga es mayor (5.0.51a > 5.0.51, 4.7p1 > 4.7).
    Limitación conocida: no entiende pre-releases ("2.0-beta" sale mayor que "2.0").
    """
    ta, tb = trozos_version(a), trozos_version(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        return 1 if isinstance(x, int) else -1
    if len(ta) == len(tb):
        return 0
    return -1 if len(ta) < len(tb) else 1


def en_rango(version: str, rango: dict) -> bool:
    """True si version cumple todos los límites del rango que existan."""
    limites = [
        ("inicio_incluido", lambda c: c >= 0),
        ("inicio_excluido", lambda c: c > 0),
        ("fin_incluido", lambda c: c <= 0),
        ("fin_excluido", lambda c: c < 0),
    ]
    hay_limite = False
    for campo, cumple in limites:
        limite = rango.get(campo)
        if limite:
            hay_limite = True
            if not cumple(comparar_versiones(version, limite)):
                return False
    return hay_limite


# ------------------------------------------------------------------------ CPE ---
def partes_cpe(cpe23: str) -> dict | None:
    """'cpe:2.3:a:apache:http_server:2.4.25:*:...' -> fabricante, producto, version, update."""
    p = cpe23.split(":")
    if len(p) < 7 or p[0] != "cpe" or p[1] != "2.3":
        return None
    return {"fabricante": p[3], "producto": p[4], "version": p[5], "update": p[6]}


def fabricantes_para(fabricante: str, producto: str) -> list[str]:
    return sorted({fabricante} | ALIAS_FABRICANTE.get((fabricante, producto), set()))


@dataclass
class Coincidencia:
    ip: str
    puerto: int
    producto: str | None
    version: str
    cve_id: str
    metodo: str
    en_kev: bool = False
    configs: frozenset = field(default_factory=frozenset)  # config_idx del NVD por los que coincide


def evaluar_rango(version: str, rango: dict) -> str | None:
    """Devuelve 'cpe_exacto', 'rango_version' o None para un documento de vigilante-cve-cpe."""
    if not rango.get("vulnerable") or rango.get("negado"):
        return None
    partes = partes_cpe(rango.get("criteria") or "")
    if partes is None:
        return None
    v_nvd, upd = partes["version"], partes["update"]
    if v_nvd not in ("*", "-", ""):
        candidatas = {v_nvd.lower()}
        if upd not in ("*", "-", ""):
            candidatas.add(f"{v_nvd}{upd}".lower())
        return "cpe_exacto" if version.lower() in candidatas else None
    if v_nvd == "*" and en_rango(version, rango):
        return "rango_version"
    return None


def comprobar_servicio(servicio: dict, rangos) -> list[Coincidencia]:
    """Cruza un servicio con sus rangos del NVD. Un CVE cuenta una vez por servicio
    (si sale por los dos métodos, gana cpe_exacto, que es la prueba más fuerte)."""
    por_cve: dict[str, str] = {}
    configs: dict[str, set] = {}
    for rango in rangos:
        metodo = evaluar_rango(servicio["version"], rango)
        cve = (rango.get("cve_id") or "").upper()
        if metodo and cve:
            if por_cve.get(cve) != "cpe_exacto":
                por_cve[cve] = metodo
            configs.setdefault(cve, set()).add(rango.get("config_idx"))
    return [
        Coincidencia(servicio["ip"], servicio["puerto"], servicio["producto"], servicio["version"], cve, metodo,
                     configs=frozenset(configs[cve]))
        for cve, metodo in sorted(por_cve.items())
    ]


def quitar_condicionadas(coincidencias: list[Coincidencia], con_plataforma: set) -> tuple[list, list]:
    """Separa las coincidencias que solo valen junto a una plataforma (configuración AND del NVD).

    con_plataforma = {(cve_id, config_idx)} de configuraciones que tienen algún CPE vulnerable=false
    (la plataforma: sistema operativo, librería...). Una coincidencia se queda si coincide por
    al menos una configuración sin plataforma.
    """
    quedan, condicionadas = [], []
    for c in coincidencias:
        if any((c.cve_id, cfg) not in con_plataforma for cfg in c.configs):
            quedan.append(c)
        else:
            condicionadas.append(c)
    return quedan, condicionadas


# ------------------------------------------------------------- Elasticsearch ---
def rangos_de(es: ES, fabricante: str, producto: str):
    consulta = {"bool": {"filter": [
        {"term": {"producto": producto}},
        {"terms": {"fabricante": fabricantes_para(fabricante, producto)}},
        {"term": {"vulnerable": True}},
    ]}}
    for _id, fuente in es.leer(INDICE_CPE, consulta, limite=None):
        yield fuente


def configs_con_plataforma(es: ES, cves: list[str]) -> set:
    """(cve_id, config_idx) de las configuraciones que incluyen un CPE de plataforma (vulnerable=false)."""
    resultado = set()
    for i in range(0, len(cves), LOTE_KEV):
        consulta = {"bool": {"filter": [
            {"terms": {"cve_id": cves[i:i + LOTE_KEV]}},
            {"term": {"vulnerable": False}},
        ]}}
        for _id, f in es.leer(INDICE_CPE, consulta, limite=None):
            resultado.add((f["cve_id"].upper(), f.get("config_idx")))
    return resultado


def marcar_kev(es: ES, coincidencias: list[Coincidencia]) -> None:
    cves = sorted({c.cve_id for c in coincidencias})
    en_kev: set[str] = set()
    for i in range(0, len(cves), LOTE_KEV):
        lote = cves[i:i + LOTE_KEV]
        resp = es.pedir("POST", f"/{INDICE_CVES}/_search", json={
            "size": len(lote), "_source": ["cve_id"],
            "query": {"bool": {"filter": [{"terms": {"cve_id": lote}}, {"term": {"en_kev": True}}]}},
        })
        en_kev |= {h["_source"]["cve_id"].upper() for h in resp["hits"]["hits"]}
    for c in coincidencias:
        c.en_kev = c.cve_id in en_kev


# ---------------------------------------------------------------- PostgreSQL ---
def leer_servicios(conn) -> list[dict]:
    with conn.cursor() as cur:
        cur.execute(SQL_SERVICIOS)
        return [
            {"ip": ip, "puerto": puerto, "producto": producto, "version": version, "cpe23": cpe23 or []}
            for ip, puerto, producto, version, cpe23 in cur.fetchall()
        ]


def unir_por_cve(coincidencias: list[Coincidencia]) -> list[Coincidencia]:
    """Un CVE una sola vez por servicio aunque salga por varios CPE del mismo servicio (revisión de Sendoa):
    gana cpe_exacto si alguno lo da, sea cual sea el orden, y se juntan los config_idx de todos."""
    por_cve: dict[str, Coincidencia] = {}
    for c in coincidencias:
        previa = por_cve.get(c.cve_id)
        if previa is None:
            por_cve[c.cve_id] = c
        else:
            metodo = "cpe_exacto" if "cpe_exacto" in (previa.metodo, c.metodo) else previa.metodo
            por_cve[c.cve_id] = replace(previa, metodo=metodo, configs=previa.configs | c.configs)
    return [por_cve[cve] for cve in sorted(por_cve)]


def guardar(conn, coincidencias: list[Coincidencia]) -> None:
    """La tabla es la foto del último cálculo (revisión de Diego y Sendoa): se vacía entera y se reinserta en
    una sola transacción. Así desaparecen también las filas de un puerto que se cerró, de una IP que ya no
    está o de un servicio que dejó de tener versión confirmada. Si algo falla a mitad, no se pierde nada
    (rollback). alertas_kev no depende de esta tabla (sin clave foránea): guarda su propio histórico."""
    with conn.cursor() as cur:
        cur.execute("DELETE FROM coincidencias")
        cur.executemany(SQL_INSERTAR, [
            (c.ip, c.puerto, c.producto, c.version, c.cve_id, c.metodo, c.en_kev) for c in coincidencias
        ])
    conn.commit()


# ---------------------------------------------------------------------- main ---
def main(argv=None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seco", action="store_true", help="calcula y enseña el resultado sin escribir en PostgreSQL")
    args = ap.parse_args(argv)

    from postgres.db import conectar  # aquí para que los tests no necesiten psycopg

    cargar_env(ENV_ES)
    es = ES()
    with conectar() as conn:
        servicios = leer_servicios(conn)
        log.info("%d servicios con versión confirmada en el último escaneo", len(servicios))

        todas: list[Coincidencia] = []
        for s in servicios:
            cpes = [p for p in (partes_cpe(c) for c in s["cpe23"]) if p]
            if not cpes:
                log.info("  %s:%s %s %s -> sin CPE, no se puede cruzar", s["ip"], s["puerto"], s["producto"], s["version"])
                continue
            encontradas = unir_por_cve([c for p in cpes
                                        for c in comprobar_servicio(s, rangos_de(es, p["fabricante"], p["producto"]))])
            metodos = Counter(c.metodo for c in encontradas)
            log.info("  %s:%s %s %s -> %d CVE antes de filtrar (%s)", s["ip"], s["puerto"], s["producto"], s["version"],
                     len(encontradas), ", ".join(f"{m} {n}" for m, n in sorted(metodos.items())) or "-")
            todas.extend(encontradas)

        if any(None in c.configs for c in todas):
            log.warning("hay rangos sin config_idx: el filtro de plataforma puede descartar de más")
        con_plataforma = configs_con_plataforma(es, sorted({c.cve_id for c in todas}))
        todas, condicionadas = quitar_condicionadas(todas, con_plataforma)
        log.info("%d coincidencias descartadas porque el NVD exige una plataforma concreta (configuración AND)",
                 len(condicionadas))
        for c in condicionadas[:10]:
            log.info("  condicionada %s:%s %s", c.ip, c.puerto, c.cve_id)

        marcar_kev(es, todas)
        por_servicio = Counter((c.ip, c.puerto, c.producto, c.version) for c in todas)
        log.info("Resultado final por servicio:")
        for (ip, puerto, producto, version), n in sorted(por_servicio.items()):
            log.info("  %s:%s %s %s -> %d CVE", ip, puerto, producto, version, n)
        kev = sorted({(c.ip, c.puerto, c.cve_id) for c in todas if c.en_kev})
        log.info("TOTAL %d coincidencias, %d en KEV", len(todas), len(kev))
        for ip, puerto, cve in kev:
            log.info("  KEV %s:%s %s", ip, puerto, cve)

        if args.seco:
            log.info("--seco: no se escribe nada en PostgreSQL")
        else:
            guardar(conn, todas)
            log.info("tabla coincidencias reescrita entera en PostgreSQL (foto del último cálculo)")

    print(json.dumps({
        "servicios": len(servicios),
        "coincidencias": len(todas),
        "en_kev": len(kev),
        "condicionadas_descartadas": len(condicionadas),
        "por_metodo": dict(Counter(c.metodo for c in todas)),
        "escrito": not args.seco,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
