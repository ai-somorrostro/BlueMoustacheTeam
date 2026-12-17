# Diseño del pipeline de datos

Pipeline de adquisición, validación, integración, transporte en tiempo real y almacenamiento del proyecto **Vigilante de vulnerabilidades** (Blue Mustache Team).

---

## 1. Visión general y arquitectura

```mermaid
flowchart LR
    subgraph Fuentes["Fuentes externas y laboratorio"]
        F1["INCIBE-CERT Avisos (HTML)"]
        F2["INCIBE-CERT Vulnerabilidades (HTML)"]
        F3["NVD JSON 2.0 + cvelistV5"]
        F4["CISA KEV + EPSS + CWE"]
        F5["Escaneo nmap laboratorio (CSV + JSONL)"]
    end

    subgraph Orq["Orquestación (Prefect)"]
        P1["ingesta.ejecutar / ingesta.cve"]
        P2["procesamiento.pipeline (Polars)"]
        P3["mensajeria.productor (Kafka)"]
        P5["comprobador.comprobar (NVD vs inventario)"]
        P4["postgres.consultas (Alertas KEV)"]
    end

    subgraph TiempoReal["Mensajería y control"]
        K1["Kafka TLS + SCRAM (vigilante.*)"]
        K2["vigilante.dlq + data/rechazados/"]
        K3["Logstash (Diego)"]
    end

    subgraph Almacen["Almacenamiento"]
        PG["PostgreSQL vigilante (6 tablas)"]
        ES["Elasticsearch (3 nodos)"]
    end

    F1 --> P1
    F2 --> P1
    F3 --> P1
    F4 --> P1
    P1 --> P2
    P2 -->|"Parquet + hash_contenido"| P3
    P3 --> K1
    K1 -->|"Consumidor Python"| C1["Validación con Polars"]
    C1 -->|"Inválidos"| K2
    C1 -->|"CVE válidos (--postgres)"| PG
    K1 --> K3
    K3 --> ES
    F5 -->|"ingesta.inventario.cargar"| PG
    ES -->|"vigilante-cve-cpe / vigilante-cves"| P5
    PG -->|"inventario confirmado"| P5
    P5 -->|"coincidencias"| PG
    PG --> P4
```

El productor actualiza `cves_publicados` en PostgreSQL después de recibir la confirmación de Kafka; esa tabla solo
controla la publicación incremental y no almacena el catálogo CVE. El consumidor valida los mensajes con Polars y,
por defecto, no escribe en PostgreSQL. Si se ejecuta con `--postgres`, guarda los mensajes validados del topic
`vigilante.cves` en `cves_validados`. La inserción confirma la transacción PostgreSQL antes de confirmar el offset
Kafka. Si el proceso cae entre ambas confirmaciones, Kafka puede entregar el mensaje otra vez y el `ON CONFLICT`
por `cve_id` evita duplicarlo. Los avisos y vulnerabilidades de INCIBE siguen el flujo de validación/DLQ y Logstash,
sin persistirse en `cves_validados`.

El diseño separa dos planos complementarios:

- **Plano documental y vectorial (Elasticsearch)**: texto completo en español e inglés, referencias, rangos CPE históricos, fragmentos para recuperación semántica e historial de consultas.
- **Plano operativo y transaccional (PostgreSQL)**: inventario de activos y servicios, control de publicación incremental en Kafka, CVE validados cuando se activa `--postgres`, coincidencias deterministas de vulnerabilidad y alertas KEV.

---

## 2. Fuentes de datos, formatos y frecuencias

| Fuente | Origen | Formato bruto | Frecuencia | Volumen observado | Regla de adquisición |
|---|---|---|---|---|---|
| `incibe_avisos` | INCIBE-CERT | HTML (scraping) → JSONL | Cada hora | `1.596` válidos (`1.029` históricos rechazados por `id_ausente`) | Pausa `2,5 s`, `User-Agent` identificativo, corte incremental por hash |
| `incibe_vulnerabilidades` | INCIBE-CERT | HTML (scraping) → JSONL | Cada hora | `1.128` válidos | Pausa `2,5 s`, techo seguro `3 días` / `200 páginas` salvo `--forzar` |
| `NVD` (`JSON 2.0`) y `cvelistV5` | NIST / CVE | JSON / ZIP → Parquet | Diaria | `436.037` CVEs (`3.306.263` filas `cve_cpe`) | Descarga condicional y normalización por año a `data/clean/cve/` |
| `CISA KEV` | CISA | JSON → Parquet | Diaria | `1.810` registros | Catálogo de vulnerabilidades explotadas activamente |
| `EPSS` | FIRST | CSV diario → Parquet | Diaria | `416.103` registros | Probabilidad `[0, 1]` de explotación en 30 días |
| `CWE` | MITRE | XML/CSV → Parquet | Semanal / bajo demanda | `984` debilidades | Nombres y jerarquía de tipos de debilidad |
| Inventario del laboratorio | Escaneo `nmap` | `activos.csv` + `inventario.jsonl` | Tras cada escaneo | `3` activos, `23` servicios | Carga directa e idempotente a PostgreSQL (`ingesta.inventario.cargar`) |

---

## 3. Orquestación con Prefect (`orquestacion/flows.py`)

Cada fuente cuenta con un `@flow` específico y un flow maestro, compuestos por tareas `@task` con reintentos automáticos y backoff exponencial (`PREFECT_API_URL=http://127.0.0.1:4200/api`, telemetría desactivada con `DO_NOT_TRACK=1`):

- **`incibe-avisos`**: `tarea_scrapear_incibe` (`retries=3`, `backoff=10`) → `tarea_procesar_polars` → `tarea_publicar_kafka`.
- **`incibe-vulnerabilidades`**: mismo esquema con soporte de `--dias`, `--max-paginas` y `--forzar` (`timeout_s=10800` en cargas largas).
- **`cve-masiva`**: `tarea_descargar_cve` → `tarea_normalizar_cve` → `tarea_procesar_polars` → `tarea_publicar_kafka(..., solo_modificados=...)`.
- **`completo`**: ejecuta las descargas/scrapers en paralelo antes de converger en Polars y publicar en Kafka.
- **`diario`** (`ejecucion-diaria/diario`): flow programado con cron (`0 3 * * *`, `Europe/Madrid`) sobre el work pool `vigilante-pool` (`process`, gestionado con `orquestacion.worker`); encadena ingesta (`incibe_avisos`, `incibe_vulnerabilidades` y `nvd`/`kev`/`epss`, evitando bajar `cvelistV5` cada madrugada) → Polars → Kafka (`--solo-modificados`) → `comprobador.comprobar` → `tarea_alertas_kev`.
- **`alertas-kev`**: ejecuta `tarea_alertas_kev` para registrar de forma idempotente nuevas coincidencias KEV en PostgreSQL.
- **`demo-fallo`**: `tarea_demo_fallo_recuperable` (`retries=3`, `retry_delay_seconds=[1, 2, 4]`) para validar la recuperación automática ante fallos transitorios.

---

## 4. Procesamiento y calidad con Polars (`procesamiento/`)

Implementado íntegramente sobre **Polars** (`procesamiento/pipeline.py` y `procesamiento/calidad.py`):

1. **Carga y tipado estricto**: esquemas explícitos (`pl.String`, `pl.Int64`, `pl.Float64`, `pl.List(pl.String)`, `pl.Boolean`) y parsing tolerante de líneas JSONL.
2. **Exploración automática**: `resumir_calidad` calcula filas, columnas, nulos por campo y claves únicas, guardándolo en `data/processed/_informe.json`.
3. **Chequeos deterministas**:
   - Identificadores no vacíos (`id_ausente`) y formato regex (`^CVE-\d{4}-\d{4,}$`, `^CWE-\d+$`).
   - Exclusión de CVEs en estado `rejected` / `reject` (`19.412` filtrados en NVD → `416.625` CVEs válidos).
   - Validación de fechas ISO no futuras y coherencia `modificado >= publicado`.
   - Rangos finitos: CVSS `[0.0, 10.0]`, gravedad `[0.0, 5.0]`, importancia `[1.0, 5.0]`, EPSS y percentil `[0.0, 1.0]`.
4. **Trazabilidad de rechazados**: ningún registro inválido se descarta en silencio; `_separar_por_reglas` etiqueta la columna `motivo` y los persiste en `data/rechazados/procesamiento_*.jsonl`. Las **líneas JSON corruptas** de los JSONL de INCIBE tampoco: `_leer_jsonl_seguro` las aparta en `data/rechazados/lectura_<fuente>.jsonl` con el número de línea, el motivo (`json_invalido: …` o `no_es_objeto: …`) y el contenido recortado, avisa en el log y las cuenta en `_informe.json` (`lineas_corruptas`).
5. **Eager o lazy según el tamaño (decisión justificada)**:
   - **Rangos CPE (millones de filas): lazy de principio a fin.** `pl.scan_parquet` → reglas de calidad → semi-join con los CVE válidos → `sink_parquet` en streaming. El fichero nunca se carga entero en memoria; Polars optimiza el plan (lee solo las columnas que hacen falta y filtra al leer) y la exploración solo materializa una fila de agregados (`resumir_calidad_lazy`). Solo se materializan las filas rechazadas, que son pocas.
   - **NVD (~436.000 CVE): lazy hasta un único `collect(engine="streaming")`.** El deduplicado va dentro del plan; se materializa una vez porque la validación tiene que escribir cada rechazado con su motivo.
   - **INCIBE (~1.600 avisos y ~1.200 vulnerabilidades en JSONL): eager.** Son ficheros pequeños y vienen del scraping, donde una línea puede llegar rota; se leen línea a línea para que una línea mala no tumbe el fichero entero (un lector NDJSON falla con la primera), y la línea rota queda registrada (punto 4). Con este volumen el coste de pasar por objetos de Python es despreciable; si creciera, el paso sería separar primero válidas y rotas y después usar `pl.scan_ndjson` sobre las válidas.
6. **Matriz de calidad: el mismo tratamiento para todos los conjuntos**

   | Conjunto | Identificador | Fechas | Rangos numéricos | Otras reglas | Rechazados en |
   |---|---|---|---|---|---|
   | Avisos INCIBE | `id` no vacío | ISO, no futura | importancia 1-5 | URL duplicada: gana el último `scraped_at`; líneas JSON rotas apartadas | `procesamiento_incibe_avisos.jsonl`, `lectura_incibe_avisos.jsonl` |
   | Vulnerabilidades INCIBE | formato CVE | ISO, no futuras, `modificado >= publicado` | CVSS 0-10, gravedad 0-5 | líneas JSON rotas apartadas | `procesamiento_incibe_vulnerabilidades.jsonl`, `lectura_incibe_vulnerabilidades.jsonl` |
   | NVD | formato CVE | ISO, no futuras, `modificado >= publicado` | CVSS 0-10 | estado `Rejected` fuera; deduplicado por `modificado` | `procesamiento_nvd.jsonl` |
   | Rangos CPE | formato CVE | — | — | CPE con formato 2.3; solo CVE válidos del NVD (semi-join) | `procesamiento_cve_cpe.jsonl` |
   | KEV | formato CVE | `fecha_alta` no futura | — | deduplicado por `fecha_alta` | `procesamiento_kev.jsonl` |
   | EPSS | formato CVE | no futura | EPSS y percentil 0-1 (obligatorio) | deduplicado por `fecha` | `procesamiento_epss.jsonl` |
   | CWE | formato `CWE-NNN` | — | — | deduplicado por `cwe_id` | `procesamiento_cwe.jsonl` |

   Todos los conjuntos pasan por las mismas tres comprobaciones (identificador, fechas y rangos cuando el campo existe), dejan sus rechazados con motivo y aparecen en `_informe.json` con su exploración (filas, nulos por columna y únicos). Lo que cambia entre conjuntos es solo qué campos tiene cada uno.
7. **Deduplicación e integración**: `deduplicar_por_clave` conserva la versión más reciente por fecha; `integrar_cves` cruza NVD + INCIBE + KEV + EPSS + CWE hasta `data/processed/cves.parquet` (`416.625` filas, `42` columnas) mediante escritura atómica (`.tmp` + `replace`).

---

## 5. Flujo en tiempo real con Kafka y DLQ (`mensajeria/`)

El clúster Kafka 4.3.2 (KRaft) opera sobre `SASL_SSL` (`SCRAM-SHA-512` + certificado CA), con `acks=all` y `enable.idempotence=True`:

- **Topics de entrada**: `vigilante.cves`, `vigilante.incibe.avisos`, `vigilante.incibe.vulnerabilidades`, `vigilante.scraping.log`.
- **Cola de errores**: `vigilante.dlq`.
- **Publicación incremental (`--solo-modificados`)**: `publicar_cves` compara el `hash_contenido` de cada CVE con `cves_publicados` en PostgreSQL y solo envía a Kafka los nuevos o modificados. La actualización de `cves_publicados` se dispara en lotes tras recibir la confirmación `err is None` del callback `on_delivery`.
- **Resiliencia del consumidor (`mensajeria/consumidor.py`)**: utiliza `enable.auto.commit=False` y micro-lotes. Si un mensaje viene vacío, con UTF-8 corrupto, JSON malformado, tipo numérico inválido, EPSS no finito/fuera de `[0, 1]` o rompe el esquema de Polars, cae a validación uno a uno, aísla únicamente los mensajes defectuosos, los envía a `vigilante.dlq` (y los audita en `data/rechazados/kafka_consumidor.jsonl`) y confirma `flush(15)` antes del `commit` manual. Un EPSS ausente o nulo se permite. Permite reencolar mensajes corregidos con `--reprocesar-dlq`.
- **Persistencia opcional (`--postgres`)**: después de la validación Polars, solo los CVE de `vigilante.cves` se guardan en `cves_validados`; los otros topics no se insertan en esa tabla. PostgreSQL confirma cada lote antes de que el consumidor confirme los offsets Kafka. El hash SHA-256 del JSON canónico permite omitir el `UPDATE` si el contenido no cambió. El modo está apagado por defecto y acepta `--group-id` para probar con un grupo Kafka aislado.

Esta ruta cubre el tramo consumidor → procesamiento → PostgreSQL para los CVE cuando se activa explícitamente. No modifica la ruta de Logstash a Elasticsearch ni cambia el comportamiento de ejecución por defecto.

Para habilitarla en un entorno local con PostgreSQL preparado:

```bash
.venv/bin/python -m postgres.db --crear-tablas-base
.venv/bin/python -m mensajeria.consumidor --postgres --group-id bmt-consumidor-pg
```

La primera orden aplica el DDL idempotente, incluida la tabla nueva. La segunda usa un grupo Kafka separado; no
debe apuntarse a un grupo existente durante la prueba de recuperación.

---

## 6. Decisiones de diseño justificadas

1. **Excluir `epss*` del `hash_contenido`**: EPSS recalcula sus probabilidades cada día para prácticamente los 416.000 CVEs; incluirlo en el hash obligaría a reenviar y reindexar todo el catálogo diariamente en Kafka y Elasticsearch. Excluyéndolo, `--solo-modificados` solo propaga cambios reales de CVE/NVD/KEV/CWE.
2. **Polars en lugar de pandas**: menor consumo de memoria al integrar `416.625` CVEs y `3,3` millones de rangos `cve_cpe`, tipado estricto en `List(pl.String)` y escritura Parquet comprimida con `zstd`.
3. **Comprobación determinista frente a modelo de lenguaje**: decidir si un servicio está afectado comparando versiones y CPEs se ejecuta en código determinista y se persiste en `coincidencias` y `alertas_kev`; el modelo de lenguaje solo redacta y cita fuentes.
4. **Carga directa del inventario a PostgreSQL**: `activos.csv` e `inventario.jsonl` contienen pocos registros operativos con necesidad de upsert inmediato (`ON CONFLICT`), por lo que entran directamente a PostgreSQL sin pasar por Parquet ni esperar a ciclos masivos.
