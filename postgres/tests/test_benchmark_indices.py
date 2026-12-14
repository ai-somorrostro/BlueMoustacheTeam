"""Pruebas unitarias del benchmark EXPLAIN (ANALYZE, BUFFERS)."""
from postgres.benchmark_indices import (
    ejecutar_benchmark,
    ejecutar_explain,
    extraer_metricas_explain,
    formatear_informe_markdown,
)


class _CursorBenchmarkFalso:
    def __init__(self, planes):
        self._planes = list(planes)
        self.consultas = []
        self._actual = []

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def execute(self, sql, params=None):
        limpia = " ".join(sql.split())
        self.consultas.append((limpia, params))
        if limpia.startswith("SELECT cve_id FROM cves_publicados"):
            self._actual = [("CVE-2024-0001",)]
        elif limpia.startswith("EXPLAIN (ANALYZE, BUFFERS)"):
            self._actual = [(l,) for l in self._planes.pop(0)]
        else:
            self._actual = []

    def fetchall(self):
        return list(self._actual)

    def fetchone(self):
        return self._actual[0] if self._actual else None


class _ConexionBenchmarkFalsa:
    def __init__(self, planes):
        self.cur = _CursorBenchmarkFalso(planes)
        self.commits = 0
        self.rollbacks = 0

    def cursor(self):
        return self.cur

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


def test_extraer_metricas_explain():
    lineas = [
        "Index Scan using cves_publicados_pkey on cves_publicados  (cost=0.42..8.44 rows=1 width=50) (actual time=0.020..0.021 rows=1 loops=1)",
        "  Index Cond: (cve_id = 'CVE-2024-0001'::text)",
        "  Buffers: shared hit=4",
        "Planning Time: 0.110 ms",
        "Execution Time: 0.045 ms",
    ]
    m = extraer_metricas_explain(lineas)
    assert m["planning_ms"] == 0.110
    assert m["execution_ms"] == 0.045
    assert m["buffers"] == "shared hit=4"
    assert m["nodo_principal"].startswith("Index Scan using cves_publicados_pkey")


def test_ejecutar_explain_usa_set_local_y_rollback():
    conn = _ConexionBenchmarkFalsa([
        [
            "Seq Scan on cves_publicados (actual time=1.0..10.0 rows=1 loops=1)",
            "  Buffers: shared hit=3000",
            "Planning Time: 0.200 ms",
            "Execution Time: 12.500 ms",
        ]
    ])
    res = ejecutar_explain(
        conn, "SELECT 1 FROM cves_publicados WHERE cve_id = %s", params=("CVE-2024-0001",), desactivar_indices=True
    )
    assert res["execution_ms"] == 12.5
    assert conn.rollbacks == 1
    sqls = [sql for sql, _ in conn.cur.consultas]
    assert "SET LOCAL enable_indexscan = off" in sqls
    assert "SET LOCAL enable_bitmapscan = off" in sqls
    assert "SET LOCAL enable_indexonlyscan = off" in sqls


def test_ejecutar_benchmark_y_formatear_markdown():
    planes = [
        ["Seq Scan on cves_publicados", "  Buffers: shared hit=4000", "Planning Time: 0.1 ms", "Execution Time: 20.0 ms"],
        ["Index Scan on cves_publicados", "  Buffers: shared hit=4", "Planning Time: 0.1 ms", "Execution Time: 0.05 ms"],
        ["Seq Scan on coincidencias", "  Buffers: shared hit=6", "Planning Time: 0.1 ms", "Execution Time: 0.2 ms"],
        ["Hash Join", "  Buffers: shared hit=12", "Planning Time: 0.2 ms", "Execution Time: 0.4 ms"],
        ["Seq Scan on tmp_coincidencias", "  Buffers: shared hit=1000", "Planning Time: 0.1 ms", "Execution Time: 8.0 ms"],
        ["Seq Scan on tmp_coincidencias", "  Buffers: shared hit=1000", "Planning Time: 0.1 ms", "Execution Time: 9.0 ms"],
        ["Seq Scan on tmp_inventario", "  Buffers: shared hit=500", "Planning Time: 0.1 ms", "Execution Time: 6.0 ms"],
        ["Bitmap Heap Scan on tmp_coincidencias", "  Buffers: shared hit=80", "Planning Time: 0.1 ms", "Execution Time: 0.4 ms"],
        ["Bitmap Heap Scan on tmp_coincidencias", "  Buffers: shared hit=90", "Planning Time: 0.1 ms", "Execution Time: 0.3 ms"],
        ["Bitmap Heap Scan on tmp_inventario", "  Buffers: shared hit=25", "Planning Time: 0.1 ms", "Execution Time: 0.2 ms"],
    ]
    conn = _ConexionBenchmarkFalsa(planes)
    res = ejecutar_benchmark(conn, filas_coincidencias=1000, filas_inventario=500)
    assert len(res["comparativas"]) == 4
    assert res["comparativas"][0]["mejora_x"] == 400.0

    md = formatear_informe_markdown(res)
    assert "# Evidencia `EXPLAIN (ANALYZE, BUFFERS)`" in md
    assert "400.0x" in md
    assert "CREATE INDEX" not in md or "WHERE en_kev" in md
