# ingesta/cve · Carga masiva inicial de CVE, KEV, EPSS, cvelistV5 y CWE

Descarga reproducible de las fuentes **públicas** de vulnerabilidades y
normalización a Parquet. Es la carga histórica que **no** cubre el scraper de
INCIBE (ese solo captura la ventana de fechas que se le pide). La integración
final con INCIBE, KEV, EPSS y CWE la hace `procesamiento.pipeline`.

## Fuentes

| Fuente | URL | Qué aporta |
|---|---|---|
| NVD (JSON 2.0) | https://nvd.nist.gov/vuln/data-feeds | CVE, CVSS, CWE, **rangos CPE de versión afectada** |
| cvelistV5 | https://github.com/CVEProject/cvelistV5 | CVE JSON 5 con CNA/ADP, CVSS y referencias adicionales |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | CVEs explotadas realmente + ransomware |
| EPSS (FIRST) | https://www.first.org/epss/data_stats | Probabilidad de explotación a 30 días |
| MITRE CWE | https://cwe.mitre.org/data/index.html | Nombre, descripción y jerarquía `ChildOf` de cada CWE |

Se guarda siempre el original en `data/raw/` y el limpio en `data/clean/cve/`
(`data/` está en `.gitignore`; **nunca** se sube al repo).

## Uso

Desde la raíz del repo, con las dependencias de `ingesta/requirements.txt`:

```bash
# 1) Descarga (NVD 2002..año actual + recent/modified + KEV + EPSS + cvelistV5 + CWE)
python -m ingesta.cve.descargar --todo

# 2) Normalización a Parquet
python -m ingesta.cve.normalizar --todo

# 3) Calidad e integración final con INCIBE, KEV, EPSS y CWE
python -m procesamiento.pipeline
```

Opciones útiles:

```bash
# solo unos años del NVD
python -m ingesta.cve.descargar --nvd --desde-anio 2020

# solo fuentes pequeñas
python -m ingesta.cve.descargar --kev --epss --cwe

# release diario de cvelistV5 y catálogo CWE
python -m ingesta.cve.descargar --cvelistv5 --cwe

# repetir una descarga ya existente
python -m ingesta.cve.descargar --nvd --forzar
```

La descarga es **reanudable**: si el fichero existe se omite. Los feeds del NVD
se verifican con el `sha256` de su `.meta` sobre el `.part` antes de renombrarlo;
KEV, EPSS y los ZIP de cvelistV5/CWE se validan antes de darlos por buenos. Se
respeta `pausa_segundos` entre peticiones HTTP. El asset de cvelistV5 se
resuelve con la API de GitHub (`releases/latest`, patrón
`_all_CVEs_at_midnight.zip`).

## Qué genera

```
data/raw/
  nvd/nvdcve-2.0-<anio>.json.gz
  nvd/nvdcve-2.0-recent.json.gz
  nvd/nvdcve-2.0-modified.json.gz
  kev/known_exploited_vulnerabilities-<fecha>.json
  epss/epss_scores-<fecha>.csv.gz
  cvelistv5/<release>_all_CVEs_at_midnight.zip
  cwe/cwec-<fecha>.xml.zip
  cve/_descargas.json               manifiesto con URL y sha256

data/clean/cve/
  cve-<anio>.parquet                1 fila por CVE del NVD
  cpe-<anio>.parquet                1 fila por rango CPE afectado
  cve.parquet                       NVD + cvelistV5 deduplicado por CVE
  cve_cpe.parquet                   todos los rangos CPE
  cvelistv5.parquet                 registros CVE JSON 5
  kev.parquet                       catálogo KEV
  epss.parquet                      EPSS del día
  cwe.parquet                       catálogo CWE con jerarquía
  _manifest.json                    recuentos y ficheros usados

data/rechazados/
  cve.jsonl                         filas del NVD descartadas por calidad
  cvelistv5.jsonl                   registros CVE JSON 5 inválidos
  kev.jsonl                         entradas KEV inválidas
  epss.jsonl                        puntuaciones EPSS inválidas
```

`cve.parquet` es la tabla común que consume `procesamiento.pipeline`. Si un CVE
está en NVD y en cvelistV5 se queda el `modificado` más reciente y, en empate,
la fila del NVD (que aporta los rangos CPE).

El esquema completo está en [`contrato-salida-cve.md`](contrato-salida-cve.md).

## Cómo se procesa el NVD

Los feeds anuales llegan a 300-600 MB descomprimidos. Para no cargarlos enteros
en memoria:

1. `ijson` recorre `vulnerabilities.item.cve` en streaming.
2. Cada CVE se escribe como una línea NDJSON (una para `cve`, otra por rango
   `cpe`).
3. Polars `scan_ndjson(...).sink_parquet(...)` convierte a Parquet en streaming.

Así el pico de memoria es de un año, no del histórico completo.

## Incremental (día a día)

La carga inicial usa los ficheros anuales. Para el día a día:

- NVD: `nvdcve-2.0-modified.json.gz` y `nvdcve-2.0-recent.json.gz`.
- cvelistV5: release diario `_all_CVEs_at_midnight.zip`.
- KEV, EPSS y CWE: se descargan enteros cada día (son pequeños).

La deduplicación se hace por `cve_id` quedándose con `modificado` más reciente;
los rangos CPE del CVE actualizado sustituyen a los anteriores. El JSONL de
INCIBE sigue siendo append-only y se resuelve por `scraped_at`.

Antes de escribir cada fila se valida de forma determinista: `CVE-YYYY-NNNN`,
CVSS en `0..10`, EPSS/percentil en `0..1` (sin `NaN`/`inf`/booleanos) y fechas
ISO no futuras. Los descartes se guardan en `data/rechazados/`.

## Volumen orientativo

- NVD 2002..actual: ~300.000 CVE y varios cientos de miles de rangos CPE.
- cvelistV5: ~300.000 registros CVE JSON 5.
- KEV: ~1.800 CVEs.
- EPSS: una puntuación por CVE (~300.000 filas), ~3 MB comprimido.
- CWE: ~1.000 debilidades con jerarquía.

## Atribución

- NVD y CISA KEV: datos públicos del Gobierno de EE. UU.
- EPSS: FIRST, citar la fuente.
- Los CVE son del programa CVE (MITRE).
- cvelistV5: CVE Program (MITRE).
- CWE: MITRE, catálogo de debilidades de software.
