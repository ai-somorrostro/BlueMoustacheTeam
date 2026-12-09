# Evidencia `EXPLAIN (ANALYZE, BUFFERS)` — PostgreSQL (`vigilante`)

Generado: `2026-12-09T07:51:38+00:00`

## 1. Resumen comparativo (antes vs después de índices)

| Caso | Sin índice (ms) | Con índice (ms) | Aceleración | Buffers antes | Buffers después |
|---|---:|---:|---:|---|---|
| cves_publicados por cve_id (tabla real, 416.625 filas) | 14.679 | 0.035 | 419.4x | `shared hit=3894` | `shared hit=3 read=1` |
| coincidencias WHERE en_kev = true (escala 100,000 filas, ~1% KEV) | 15.212 | 2.512 | 6.1x | `local read=1235 dirtied=1235 written=1073` | `local read=1001` |
| coincidencias WHERE ip = ... (escala 100,000 filas, 100 IPs) | 13.179 | 0.871 | 15.1x | `local read=1235 written=1023` | `local hit=888 read=114 written=8` |
| inventario cpe23 @> ARRAY[...] (escala 20,000 filas) | 2.801 | 0.607 | 4.6x | `local read=308 dirtied=308` | `local hit=1 read=202` |

## 2. Planes completos antes y después

### cves_publicados por cve_id (tabla real, 416.625 filas)

Búsqueda puntual de `CVE-2017-6624` sin índice (`enable_indexscan=off`) vs PK `cves_publicados_pkey`.

**Antes (sin índice):**
```text
Gather  (cost=1000.00..7064.02 rows=1 width=42) (actual time=11.478..14.651 rows=1 loops=1)
  Workers Planned: 2
  Workers Launched: 2
  Buffers: shared hit=3894
  ->  Parallel Seq Scan on cves_publicados  (cost=0.00..6063.92 rows=1 width=42) (actual time=6.476..8.767 rows=0 loops=3)
        Filter: (cve_id = 'CVE-2017-6624'::text)
        Rows Removed by Filter: 138875
        Buffers: shared hit=3894
Planning:
  Buffers: shared hit=32 read=4 dirtied=1
Planning Time: 55.543 ms
Execution Time: 14.679 ms
```

**Después (con índice):**
```text
Index Scan using cves_publicados_pkey on cves_publicados  (cost=0.42..8.44 rows=1 width=42) (actual time=0.028..0.029 rows=1 loops=1)
  Index Cond: (cve_id = 'CVE-2017-6624'::text)
  Buffers: shared hit=3 read=1
Planning Time: 0.037 ms
Execution Time: 0.035 ms
```

### coincidencias WHERE en_kev = true (escala 100,000 filas, ~1% KEV)

Sin índice vs índice parcial `WHERE en_kev`.

**Antes (sin índice):**
```text
Seq Scan on tmp_coincidencias  (cost=0.00..2235.00 rows=1060 width=22) (actual time=0.017..15.159 rows=1000 loops=1)
  Filter: en_kev
  Rows Removed by Filter: 99000
  Buffers: local read=1235 dirtied=1235 written=1073
Planning:
  Buffers: shared hit=24, local read=1
Planning Time: 0.087 ms
Execution Time: 15.212 ms
```

**Después (con índice):**
```text
Index Scan using idx_tmp_coinc_en_kev on tmp_coincidencias  (cost=0.15..144.99 rows=970 width=22) (actual time=0.011..2.461 rows=1000 loops=1)
  Buffers: local read=1001
Planning:
  Buffers: shared hit=39, local read=2
Planning Time: 0.142 ms
Execution Time: 2.512 ms
```

### coincidencias WHERE ip = ... (escala 100,000 filas, 100 IPs)

Sin índice vs índice B-tree `(ip)`.

**Antes (sin índice):**
```text
Seq Scan on tmp_coincidencias  (cost=0.00..2485.00 rows=1047 width=33) (actual time=0.021..13.127 rows=1000 loops=1)
  Filter: (ip = '172.30.0.10'::inet)
  Rows Removed by Filter: 99000
  Buffers: local read=1235 written=1023
Planning:
  Buffers: shared hit=6
Planning Time: 0.038 ms
Execution Time: 13.179 ms
```

**Después (con índice):**
```text
Bitmap Heap Scan on tmp_coincidencias  (cost=12.30..1260.94 rows=1033 width=33) (actual time=0.151..0.828 rows=1000 loops=1)
  Recheck Cond: (ip = '172.30.0.10'::inet)
  Heap Blocks: exact=1000
  Buffers: local hit=888 read=114 written=8
  ->  Bitmap Index Scan on idx_tmp_coinc_ip  (cost=0.00..12.04 rows=1033 width=0) (actual time=0.066..0.067 rows=1000 loops=1)
        Index Cond: (ip = '172.30.0.10'::inet)
        Buffers: local read=2
Planning:
  Buffers: shared hit=8
Planning Time: 0.038 ms
Execution Time: 0.871 ms
```

### inventario cpe23 @> ARRAY[...] (escala 20,000 filas)

Sin índice vs índice `GIN (cpe23)`.

**Antes (sin índice):**
```text
Seq Scan on tmp_inventario  (cost=0.00..558.00 rows=200 width=19) (actual time=0.028..2.783 rows=200 loops=1)
  Filter: (cpe23 @> '{cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*}'::text[])
  Rows Removed by Filter: 19800
  Buffers: local read=308 dirtied=308
Planning:
  Buffers: shared hit=27, local read=1
Planning Time: 0.145 ms
Execution Time: 2.801 ms
```

**Después (con índice):**
```text
Bitmap Heap Scan on tmp_inventario  (cost=9.58..298.90 rows=200 width=19) (actual time=0.039..0.577 rows=200 loops=1)
  Recheck Cond: (cpe23 @> '{cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*}'::text[])
  Heap Blocks: exact=200
  Buffers: local hit=1 read=202
  ->  Bitmap Index Scan on idx_tmp_inv_cpe23_gin  (cost=0.00..9.53 rows=200 width=0) (actual time=0.022..0.022 rows=200 loops=1)
        Index Cond: (cpe23 @> '{cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*}'::text[])
        Buffers: local hit=1 read=2
Planning:
  Buffers: shared hit=40 read=1, local read=1
Planning Time: 0.126 ms
Execution Time: 0.607 ms
```

## 3. Consultas operativas sobre el volumen actual de `vigilante`

Con el tamaño actual del laboratorio (23 servicios, 481 coincidencias, 4 KEV),
el optimizador de PostgreSQL elige `Seq Scan` cuando toda la tabla cabe en muy pocas páginas.

### `coincidencias_en_kev_real`
```text
Unique  (cost=11.85..11.88 rows=4 width=21) (actual time=0.061..0.063 rows=4 loops=1)
  Buffers: shared hit=13
  ->  Sort  (cost=11.85..11.86 rows=4 width=21) (actual time=0.061..0.061 rows=4 loops=1)
        Sort Key: cve_id, ip
        Sort Method: quicksort  Memory: 25kB
        Buffers: shared hit=13
        ->  Seq Scan on coincidencias  (cost=0.00..11.81 rows=4 width=21) (actual time=0.010..0.040 rows=4 loops=1)
              Filter: en_kev
              Rows Removed by Filter: 477
              Buffers: shared hit=7
Planning:
  Buffers: shared hit=131
Planning Time: 0.209 ms
Execution Time: 0.083 ms
```

### `exposicion_por_activo_real`
```text
Sort  (cost=189.61..192.34 rows=1091 width=196) (actual time=0.330..0.335 rows=3 loops=1)
  Sort Key: (COALESCE(c.cves_kev, '0'::bigint)) DESC, (CASE a.criticidad WHEN 'critica'::text THEN 1 WHEN 'alta'::text THEN 2 WHEN 'media'::text THEN 3 WHEN 'baja'::text THEN 4 ELSE 5 END), (COALESCE(c.total_cves, '0'::bigint)) DESC, activos.ip
  Sort Method: quicksort  Memory: 25kB
  Buffers: shared hit=24
  ->  Hash Left Join  (cost=101.28..134.56 rows=1091 width=196) (actual time=0.303..0.312 rows=3 loops=1)
        Hash Cond: (activos.ip = c.ip)
        Buffers: shared hit=18
        ->  Hash Left Join  (cost=85.79..102.52 rows=1091 width=144) (actual time=0.189..0.197 rows=3 loops=1)
              Hash Cond: (activos.ip = i.ip)
              Buffers: shared hit=11
              ->  Hash Left Join  (cost=65.09..78.90 rows=1091 width=128) (actual time=0.160..0.164 rows=3 loops=1)
                    Hash Cond: (activos.ip = a.ip)
                    Buffers: shared hit=10
                    ->  HashAggregate  (cost=46.09..57.00 rows=1091 width=32) (actual time=0.138..0.141 rows=3 loops=1)
                          Group Key: activos.ip
                          Batches: 1  Memory Usage: 73kB
                          Buffers: shared hit=9
                          ->  Append  (cost=0.00..43.37 rows=1091 width=32) (actual time=0.003..0.086 rows=507 loops=1)
                                Buffers: shared hit=9
                                ->  Seq Scan on activos  (cost=0.00..14.00 rows=400 width=32) (actual time=0.003..0.003 rows=3 loops=1)
                                      Buffers: shared hit=1
                                ->  Seq Scan on inventario  (cost=0.00..12.10 rows=210 width=32) (actual time=0.003..0.005 rows=23 loops=1)
                                      Buffers: shared hit=1
                                ->  Seq Scan on coincidencias  (cost=0.00..11.81 rows=481 width=7) (actual time=0.001..0.036 rows=481 loops=1)
                                      Buffers: shared hit=7
                    ->  Hash  (cost=14.00..14.00 rows=400 width=128) (actual time=0.005..0.006 rows=3 loops=1)
                          Buckets: 1024  Batches: 1  Memory Usage: 9kB
                          Buffers: shared hit=1
                          ->  Seq Scan on activos a  (cost=0.00..14.00 rows=400 width=128) (actual time=0.001..0.002 rows=3 loops=1)
                                Buffers: shared hit=1
              ->  Hash  (cost=18.20..18.20 rows=200 width=48) (actual time=0.014..0.016 rows=3 loops=1)
                    Buckets: 1024  Batches: 1  Memory Usage: 9kB
                    Buffers: shared hit=1
                    ->  Subquery Scan on i  (cost=14.20..18.20 rows=200 width=48) (actual time=0.010..0.011 rows=3 loops=1)
                          Buffers: shared hit=1
                          ->  HashAggregate  (cost=14.20..16.20 rows=200 width=48) (actual time=0.009..0.010 rows=3 loops=1)
                                Group Key: inventario_1.ip
                                Batches: 1  Memory Usage: 40kB
                                Buffers: shared hit=1
                                ->  Seq Scan on inventario inventario_1  (cost=0.00..12.10 rows=210 width=64) (actual time=0.001..0.002 rows=23 loops=1)
                                      Buffers: shared hit=1
        ->  Hash  (cost=15.46..15.46 rows=2 width=23) (actual time=0.095..0.095 rows=2 loops=1)
              Buckets: 1024  Batches: 1  Memory Usage: 9kB
              Buffers: shared hit=7
              ->  Subquery Scan on c  (cost=15.42..15.46 rows=2 width=23) (actual time=0.090..0.090 rows=2 loops=1)
                    Buffers: shared hit=7
                    ->  HashAggregate  (cost=15.42..15.44 rows=2 width=23) (actual time=0.090..0.090 rows=2 loops=1)
                          Group Key: coincidencias_1.ip
                          Batches: 1  Memory Usage: 24kB
                          Buffers: shared hit=7
                          ->  Seq Scan on coincidencias coincidencias_1  (cost=0.00..11.81 rows=481 width=8) (actual time=0.001..0.025 rows=481 loops=1)
                                Buffers: shared hit=7
Planning:
  Buffers: shared hit=159
Planning Time: 0.489 ms
Execution Time: 0.526 ms
```

