"""Consultas operativas y generación idempotente de alertas KEV en PostgreSQL.

Uso:
    python -m postgres.consultas --alertas-kev
    python -m postgres.consultas --alertas-kev --resumen
"""
import argparse
import json
import logging

from postgres.db import conectar

log = logging.getLogger("postgres.consultas")

SQL_INSERTAR_ALERTAS_KEV = """
    INSERT INTO alertas_kev (cve_id, ip)
    SELECT DISTINCT cve_id, ip
    FROM coincidencias
    WHERE en_kev = true
    ON CONFLICT (cve_id, ip) DO NOTHING
    RETURNING cve_id, host(ip) AS ip, detectada_at
"""

SQL_CONTAR_ALERTAS_KEV = "SELECT COUNT(*) FROM alertas_kev"

SQL_LISTAR_ALERTAS_KEV = """
    SELECT
        k.cve_id,
        host(k.ip) AS ip,
        k.detectada_at,
        a.nombre AS activo,
        COALESCE(a.criticidad, 'sin_registrar') AS criticidad,
        a.entorno,
        CASE WHEN COUNT(c.cve_id) > 0 THEN 'activa' ELSE 'resuelta' END AS estado,
        COALESCE(
            ARRAY_AGG(DISTINCT c.puerto ORDER BY c.puerto) FILTER (WHERE c.puerto IS NOT NULL),
            '{}'
        ) AS puertos,
        MAX(c.producto) AS producto,
        MAX(c.version) AS version,
        MAX(c.metodo) AS metodo
    FROM alertas_kev k
    LEFT JOIN activos a ON a.ip = k.ip
    LEFT JOIN coincidencias c
        ON c.cve_id = k.cve_id AND c.ip = k.ip AND c.en_kev = true
    GROUP BY k.cve_id, k.ip, k.detectada_at, a.nombre, a.criticidad, a.entorno
    ORDER BY
        (COUNT(c.cve_id) > 0) DESC,
        CASE a.criticidad
            WHEN 'critica' THEN 1
            WHEN 'alta' THEN 2
            WHEN 'media' THEN 3
            WHEN 'baja' THEN 4
            ELSE 5
        END,
        k.detectada_at DESC,
        k.cve_id
    LIMIT %s
"""

SQL_EXPOSICION_POR_ACTIVO = """
    WITH ips_conocidas AS (
        SELECT ip FROM activos
        UNION
        SELECT ip FROM inventario
        UNION
        SELECT ip FROM coincidencias
    ),
    ultimo_escaneo AS (
        SELECT ip, MAX(fecha_escaneo) AS ultima
        FROM inventario
        GROUP BY ip
    ),
    inv_resumen AS (
        SELECT
            i.ip,
            COUNT(*) AS servicios_detectados,
            COUNT(*) FILTER (WHERE i.estado_version <> 'confirmada') AS servicios_indeterminados
        FROM inventario i
        JOIN ultimo_escaneo u
            ON u.ip = i.ip AND u.ultima = i.fecha_escaneo
        GROUP BY i.ip
    ),
    coinc_resumen AS (
        SELECT
            ip,
            COUNT(*) AS total_cves,
            COUNT(*) FILTER (WHERE en_kev) AS cves_kev
        FROM coincidencias
        GROUP BY ip
    )
    SELECT
        host(u.ip) AS ip,
        a.nombre AS activo,
        COALESCE(a.criticidad, 'sin_registrar') AS criticidad,
        a.entorno,
        COALESCE(i.servicios_detectados, 0) AS servicios_detectados,
        COALESCE(i.servicios_indeterminados, 0) AS servicios_indeterminados,
        COALESCE(c.total_cves, 0) AS total_cves,
        COALESCE(c.cves_kev, 0) AS cves_kev
    FROM ips_conocidas u
    LEFT JOIN activos a ON a.ip = u.ip
    LEFT JOIN inv_resumen i ON i.ip = u.ip
    LEFT JOIN coinc_resumen c ON c.ip = u.ip
    ORDER BY
        COALESCE(c.cves_kev, 0) DESC,
        CASE a.criticidad
            WHEN 'critica' THEN 1
            WHEN 'alta' THEN 2
            WHEN 'media' THEN 3
            WHEN 'baja' THEN 4
            ELSE 5
        END,
        COALESCE(c.total_cves, 0) DESC,
        u.ip
"""

SQL_ACTIVOS_NO_REGISTRADOS = """
    WITH ultimo_escaneo AS (
        SELECT ip, MAX(fecha_escaneo) AS ultima
        FROM inventario
        GROUP BY ip
    )
    SELECT
        host(i.ip) AS ip,
        MAX(i.hostname) AS hostname,
        COUNT(*) AS servicios_detectados,
        MAX(i.fecha_escaneo) AS ultimo_escaneo
    FROM inventario i
    JOIN ultimo_escaneo u
        ON u.ip = i.ip AND u.ultima = i.fecha_escaneo
    WHERE NOT EXISTS (SELECT 1 FROM activos a WHERE a.ip = i.ip)
    GROUP BY i.ip
    ORDER BY i.ip
"""

SQL_SERVICIOS_INDETERMINADOS = """
    WITH ultimo_escaneo AS (
        SELECT ip, MAX(fecha_escaneo) AS ultima
        FROM inventario
        GROUP BY ip
    )
    SELECT
        i.escaneo_id,
        host(i.ip) AS ip,
        a.nombre AS activo,
        i.puerto,
        i.protocolo,
        i.servicio,
        i.producto,
        i.version_raw,
        i.estado_version,
        i.confianza
    FROM inventario i
    JOIN ultimo_escaneo u ON u.ip = i.ip
    LEFT JOIN activos a ON a.ip = i.ip
    WHERE i.estado_version <> 'confirmada'
      AND (
          CASE
              WHEN %s::text IS NOT NULL THEN i.escaneo_id = %s
              ELSE i.fecha_escaneo = u.ultima
          END
      )
    ORDER BY i.ip, i.puerto, i.protocolo
"""


def _filas_a_dicts(cur, filas=None):
    """Convierte las filas de un cursor en una lista de diccionarios."""
    columnas = [desc[0] for desc in (cur.description or ())]
    registros = cur.fetchall() if filas is None else filas
    return [dict(zip(columnas, fila)) for fila in registros]


def generar_alertas_kev(conn):
    """Inserta en `alertas_kev` las coincidencias KEV nuevas de forma idempotente."""
    with conn.cursor() as cur:
        cur.execute(SQL_INSERTAR_ALERTAS_KEV)
        nuevas = [
            {"cve_id": cve_id, "ip": ip, "detectada_at": detectada_at}
            for cve_id, ip, detectada_at in cur.fetchall()
        ]
        cur.execute(SQL_CONTAR_ALERTAS_KEV)
        total_alertas = cur.fetchone()[0]
    conn.commit()
    return {
        "total_nuevas": len(nuevas),
        "total_alertas": total_alertas,
        "nuevas": nuevas,
    }


def listar_alertas_kev(conn, limite=100):
    """Devuelve las alertas KEV enriquecidas con criticidad del activo y puertos."""
    if limite < 1:
        raise ValueError("limite debe ser >= 1")
    with conn.cursor() as cur:
        cur.execute(SQL_LISTAR_ALERTAS_KEV, (limite,))
        return _filas_a_dicts(cur)


def resumir_exposicion_por_activo(conn):
    """Resume servicios, versiones indeterminadas, CVEs y KEV por cada activo."""
    with conn.cursor() as cur:
        cur.execute(SQL_EXPOSICION_POR_ACTIVO)
        return _filas_a_dicts(cur)


def listar_activos_no_registrados(conn):
    """Lista las IPs detectadas en `inventario` que no figuran en `activos`."""
    with conn.cursor() as cur:
        cur.execute(SQL_ACTIVOS_NO_REGISTRADOS)
        return _filas_a_dicts(cur)


def listar_servicios_indeterminados(conn, escaneo_id=None):
    """Lista los servicios cuya versión no pudo confirmarse con certeza."""
    with conn.cursor() as cur:
        cur.execute(SQL_SERVICIOS_INDETERMINADOS, (escaneo_id, escaneo_id))
        return _filas_a_dicts(cur)


def resumen_operativo(conn, limite_alertas=100, escaneo_id=None):
    """Reúne en un único diccionario todas las vistas operativas de `vigilante`."""
    return {
        "alertas_kev": listar_alertas_kev(conn, limite=limite_alertas),
        "exposicion_activos": resumir_exposicion_por_activo(conn),
        "activos_no_registrados": listar_activos_no_registrados(conn),
        "servicios_indeterminados": listar_servicios_indeterminados(
            conn, escaneo_id=escaneo_id
        ),
    }


def main():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    ap = argparse.ArgumentParser(
        description="Alertas KEV y consultas operativas sobre PostgreSQL."
    )
    ap.add_argument(
        "--alertas-kev",
        action="store_true",
        help="Detecta e inserta nuevas alertas KEV desde coincidencias",
    )
    ap.add_argument(
        "--resumen",
        action="store_true",
        help="Muestra el resumen operativo de alertas, exposición e indeterminados",
    )
    ap.add_argument("--escaneo-id", default=None, help="Filtra servicios por escaneo_id")
    ap.add_argument("--limite", type=int, default=100, help="Máximo de alertas a listar")
    args = ap.parse_args()

    if not args.alertas_kev and not args.resumen:
        ap.error("Indica --alertas-kev y/o --resumen")

    salida = {}
    with conectar() as conn:
        if args.alertas_kev:
            salida["generacion_kev"] = generar_alertas_kev(conn)
        if args.resumen:
            salida["resumen"] = resumen_operativo(
                conn, limite_alertas=args.limite, escaneo_id=args.escaneo_id
            )

    print(json.dumps(salida, ensure_ascii=False, indent=2, default=str))


if __name__ == "__main__":
    main()
