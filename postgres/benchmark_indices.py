"""Benchmark reproducible de `EXPLAIN (ANALYZE, BUFFERS)` antes y después de índices.

No modifica ni bloquea las tablas reales de `vigilante`:
- Sobre `vigilante` ejecuta `SELECT` en transacción cerrada con `ROLLBACK` y
  `SET LOCAL enable_indexscan/bitmapscan/indexonlyscan = off` para comparar la
  búsqueda puntual en `cves_publicados` sin y con clave primaria, además de
  medir las consultas operativas actuales.
- Crea `TEMP TABLE` aisladas en la sesión replicando `coincidencias` e
  `inventario` a mayor volumen para medir los índices parcial (`WHERE en_kev`),
  B-tree (`ip`) y `GIN (cpe23)` antes y después de crearlos.

Uso:
    python -m postgres.benchmark_indices
    python -m postgres.benchmark_indices --guardar docs/evidencias/explain_analyze_postgres.md
"""
import argparse
from datetime import datetime, timezone
import logging
from pathlib import Path
import re

from postgres.consultas import SQL_EXPOSICION_POR_ACTIVO
from postgres.db import conectar

log = logging.getLogger("postgres.benchmark_indices")

RE_EXEC_MS = re.compile(r"Execution Time:\s*([0-9.]+)\s*ms")
RE_PLAN_MS = re.compile(r"Planning Time:\s*([0-9.]+)\s*ms")
RE_BUFFERS = re.compile(r"Buffers:\s*(.+)")

SQL_EXPLAIN_COINC_KEV_REAL = """
    SELECT DISTINCT cve_id, ip
    FROM coincidencias
    WHERE en_kev = true
"""

SQL_EXPLAIN_TMP_KEV = """
    SELECT cve_id, ip
    FROM tmp_coincidencias
    WHERE en_kev = true
"""

SQL_EXPLAIN_TMP_IP = """
    SELECT cve_id, puerto, metodo
    FROM tmp_coincidencias
    WHERE ip = '172.30.0.10'::inet
"""

SQL_EXPLAIN_TMP_CPE_GIN = """
    SELECT id, ip, puerto
    FROM tmp_inventario
    WHERE cpe23 @> ARRAY['cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*']
"""


def extraer_metricas_explain(lineas):
    """Extrae tiempo de planificación, ejecución, buffers y nodo principal."""
    texto = "\n".join(lineas)
    exec_m = RE_EXEC_MS.search(texto)
    plan_m = RE_PLAN_MS.search(texto)
    buf_m = RE_BUFFERS.search(texto)
    nodo_principal = lineas[0].strip() if lineas else ""
    return {
        "planning_ms": float(plan_m.group(1)) if plan_m else None,
        "execution_ms": float(exec_m.group(1)) if exec_m else None,
        "buffers": buf_m.group(1).strip() if buf_m else None,
        "nodo_principal": nodo_principal,
        "plan": texto,
    }


def ejecutar_explain(conn, sql, params=None, desactivar_indices=False):
    """Ejecuta `EXPLAIN (ANALYZE, BUFFERS)` en una transacción cerrada con `ROLLBACK`."""
    try:
        with conn.cursor() as cur:
            if desactivar_indices:
                cur.execute("SET LOCAL enable_indexscan = off")
                cur.execute("SET LOCAL enable_bitmapscan = off")
                cur.execute("SET LOCAL enable_indexonlyscan = off")
            cur.execute(f"EXPLAIN (ANALYZE, BUFFERS) {sql}", params)
            lineas = [fila[0] for fila in cur.fetchall()]
    finally:
        conn.rollback()
    return extraer_metricas_explain(lineas)


def _elegir_cve_muestra(conn):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT cve_id FROM cves_publicados ORDER BY cve_id OFFSET 100000 LIMIT 1"
        )
        fila = cur.fetchone()
        if not fila:
            cur.execute("SELECT cve_id FROM cves_publicados LIMIT 1")
            fila = cur.fetchone()
    conn.rollback()
    return fila[0] if fila else "CVE-2021-40438"


def _preparar_tablas_temporales(conn, filas_coincidencias, filas_inventario):
    """Crea tablas temporales aisladas replicando `coincidencias` e `inventario`."""
    with conn.cursor() as cur:
        cur.execute("DROP TABLE IF EXISTS tmp_coincidencias")
        cur.execute("DROP TABLE IF EXISTS tmp_inventario")
        cur.execute(
            """
            CREATE TEMP TABLE tmp_coincidencias (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                ip INET NOT NULL,
                puerto INTEGER NOT NULL,
                producto TEXT,
                version TEXT,
                cve_id TEXT NOT NULL,
                metodo TEXT NOT NULL,
                en_kev BOOLEAN NOT NULL DEFAULT false
            )
            """
        )
        cur.execute(
            """
            INSERT INTO tmp_coincidencias (ip, puerto, producto, version, cve_id, metodo, en_kev)
            SELECT
                ('172.30.0.' || (1 + (g %% 100)))::inet,
                CASE WHEN g %% 3 = 0 THEN 80 WHEN g %% 3 = 1 THEN 443 ELSE 22 END,
                'Apache httpd',
                '2.4.25',
                'CVE-2024-' || LPAD((1000 + g)::text, 5, '0'),
                'rango_version',
                (g %% 100 = 0)
            FROM generate_series(1, %s) AS g
            """,
            (filas_coincidencias,),
        )
        cur.execute("ANALYZE tmp_coincidencias")

        cur.execute(
            """
            CREATE TEMP TABLE tmp_inventario (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                escaneo_id TEXT NOT NULL,
                ip INET NOT NULL,
                puerto INTEGER NOT NULL,
                cpe23 TEXT[] NOT NULL DEFAULT '{}'
            )
            """
        )
        cur.execute(
            """
            INSERT INTO tmp_inventario (escaneo_id, ip, puerto, cpe23)
            SELECT
                'scan-' || (1 + (g %% 20)),
                ('172.30.0.' || (1 + (g %% 100)))::inet,
                80 + (g %% 10),
                CASE
                    WHEN g %% 100 = 0 THEN ARRAY[
                        'cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*',
                        'cpe:2.3:o:linux:linux_kernel:5.15:*:*:*:*:*:*:*'
                    ]
                    ELSE ARRAY[
                        'cpe:2.3:a:vendor' || (g %% 50) || ':prod:' || (g %% 10) || ':*:*:*:*:*:*:*'
                    ]
                END
            FROM generate_series(1, %s) AS g
            """,
            (filas_inventario,),
        )
        cur.execute("ANALYZE tmp_inventario")
    conn.commit()


def _medir_par(nombre, descripcion, fn_antes, fn_despues):
    antes = fn_antes()
    despues = fn_despues()
    t_antes = antes["execution_ms"]
    t_despues = despues["execution_ms"]
    mejora_x = (
        round(t_antes / t_despues, 1)
        if t_antes is not None and t_despues and t_despues > 0
        else None
    )
    return {
        "nombre": nombre,
        "descripcion": descripcion,
        "antes": antes,
        "despues": despues,
        "mejora_x": mejora_x,
    }


def ejecutar_benchmark(conn, filas_coincidencias=100000, filas_inventario=20000):
    """Ejecuta las mediciones reales sobre `vigilante` y tablas temporales a escala."""
    cve_muestra = _elegir_cve_muestra(conn)
    sql_cve = (
        "SELECT cve_id, hash_contenido, publicado_at "
        "FROM cves_publicados WHERE cve_id = %s"
    )

    comparativas = [
        _medir_par(
            "cves_publicados por cve_id (tabla real, 416.625 filas)",
            f"Búsqueda puntual de `{cve_muestra}` sin índice (`enable_indexscan=off`) vs PK `cves_publicados_pkey`.",
            lambda: ejecutar_explain(
                conn, sql_cve, params=(cve_muestra,), desactivar_indices=True
            ),
            lambda: ejecutar_explain(
                conn, sql_cve, params=(cve_muestra,), desactivar_indices=False
            ),
        )
    ]

    operativas_reales = {
        "coincidencias_en_kev_real": ejecutar_explain(conn, SQL_EXPLAIN_COINC_KEV_REAL),
        "exposicion_por_activo_real": ejecutar_explain(conn, SQL_EXPOSICION_POR_ACTIVO),
    }

    _preparar_tablas_temporales(conn, filas_coincidencias, filas_inventario)

    antes_kev = ejecutar_explain(conn, SQL_EXPLAIN_TMP_KEV)
    antes_ip = ejecutar_explain(conn, SQL_EXPLAIN_TMP_IP)
    antes_gin = ejecutar_explain(conn, SQL_EXPLAIN_TMP_CPE_GIN)

    with conn.cursor() as cur:
        cur.execute(
            "CREATE INDEX idx_tmp_coinc_en_kev ON tmp_coincidencias (en_kev) WHERE en_kev"
        )
        cur.execute("CREATE INDEX idx_tmp_coinc_ip ON tmp_coincidencias (ip)")
        cur.execute(
            "CREATE INDEX idx_tmp_inv_cpe23_gin ON tmp_inventario USING GIN (cpe23)"
        )
        cur.execute("ANALYZE tmp_coincidencias")
        cur.execute("ANALYZE tmp_inventario")
    conn.commit()

    comparativas.extend([
        _medir_par(
            f"coincidencias WHERE en_kev = true (escala {filas_coincidencias:,} filas, ~1% KEV)",
            "Sin índice vs índice parcial `WHERE en_kev`.",
            lambda: antes_kev,
            lambda: ejecutar_explain(conn, SQL_EXPLAIN_TMP_KEV),
        ),
        _medir_par(
            f"coincidencias WHERE ip = ... (escala {filas_coincidencias:,} filas, 100 IPs)",
            "Sin índice vs índice B-tree `(ip)`.",
            lambda: antes_ip,
            lambda: ejecutar_explain(conn, SQL_EXPLAIN_TMP_IP),
        ),
        _medir_par(
            f"inventario cpe23 @> ARRAY[...] (escala {filas_inventario:,} filas)",
            "Sin índice vs índice `GIN (cpe23)`.",
            lambda: antes_gin,
            lambda: ejecutar_explain(conn, SQL_EXPLAIN_TMP_CPE_GIN),
        ),
    ])

    return {
        "fecha_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cve_muestra": cve_muestra,
        "filas_coincidencias_tmp": filas_coincidencias,
        "filas_inventario_tmp": filas_inventario,
        "comparativas": comparativas,
        "operativas_reales": operativas_reales,
    }


def formatear_informe_markdown(res):
    """Formatea los resultados reales de `EXPLAIN (ANALYZE, BUFFERS)` en Markdown."""
    lineas = [
        "# Evidencia `EXPLAIN (ANALYZE, BUFFERS)` — PostgreSQL (`vigilante`)",
        "",
        f"Generado: `{res['fecha_utc']}`",
        "",
        "## 1. Resumen comparativo (antes vs después de índices)",
        "",
        "| Caso | Sin índice (ms) | Con índice (ms) | Aceleración | Buffers antes | Buffers después |",
        "|---|---:|---:|---:|---|---|",
    ]
    for item in res["comparativas"]:
        a = item["antes"]
        d = item["despues"]
        t_a = f"{a['execution_ms']:.3f}" if a["execution_ms"] is not None else "—"
        t_d = f"{d['execution_ms']:.3f}" if d["execution_ms"] is not None else "—"
        mej = f"{item['mejora_x']}x" if item["mejora_x"] is not None else "—"
        lineas.append(
            f"| {item['nombre']} | {t_a} | {t_d} | {mej} | `{a['buffers'] or '—'}` | `{d['buffers'] or '—'}` |"
        )

    lineas.extend([
        "",
        "## 2. Planes completos antes y después",
        "",
    ])
    for item in res["comparativas"]:
        lineas.extend([
            f"### {item['nombre']}",
            "",
            item["descripcion"],
            "",
            "**Antes (sin índice):**",
            "```text",
            item["antes"]["plan"],
            "```",
            "",
            "**Después (con índice):**",
            "```text",
            item["despues"]["plan"],
            "```",
            "",
        ])

    lineas.extend([
        "## 3. Consultas operativas sobre el volumen actual de `vigilante`",
        "",
        "Con el tamaño actual del laboratorio (23 servicios, 481 coincidencias, 4 KEV),",
        "el optimizador de PostgreSQL elige `Seq Scan` cuando toda la tabla cabe en muy pocas páginas.",
        "",
    ])
    for nombre, detalle in res["operativas_reales"].items():
        lineas.extend([
            f"### `{nombre}`",
            "```text",
            detalle["plan"],
            "```",
            "",
        ])
    return "\n".join(lineas)


def main():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    ap = argparse.ArgumentParser(
        description="Ejecuta EXPLAIN (ANALYZE, BUFFERS) antes y después de índices."
    )
    ap.add_argument("--filas-coincidencias", type=int, default=100000)
    ap.add_argument("--filas-inventario", type=int, default=20000)
    ap.add_argument(
        "--guardar",
        default=None,
        help="Ruta Markdown donde guardar la evidencia generada",
    )
    args = ap.parse_args()

    with conectar() as conn:
        res = ejecutar_benchmark(
            conn,
            filas_coincidencias=args.filas_coincidencias,
            filas_inventario=args.filas_inventario,
        )

    md = formatear_informe_markdown(res)
    if args.guardar:
        destino = Path(args.guardar)
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_text(md + "\n", encoding="utf-8")
        log.info("Evidencia guardada en %s", destino)
    else:
        print(md)


if __name__ == "__main__":
    main()
