# ingesta/cve · Carga masiva inicial de CVE, KEV y EPSS

Descarga reproducible de las fuentes **públicas** de vulnerabilidades y
normalización a Parquet. Es la carga histórica que **no** cubre el scraper de
INCIBE (ese solo captura la ventana de fechas que se le pide).

## Fuentes

| Fuente | URL | Qué aporta |
|---|---|---|
| NVD (JSON 2.0) | https://nvd.nist.gov/vuln/data-feeds | CVE, CVSS, CWE, **rangos CPE de versión afectada** |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | CVEs explotadas realmente + ransomware |
| EPSS (FIRST) | https://www.first.org/epss/data_stats | Probabilidad de explotación a 30 días |

Se guarda siempre el original en `data/raw/` y el limpio en `data/clean/cve/`
(`data/` está en `.gitignore`; **nunca** se sube al repo).

## Uso

Desde la raíz del repo, con las dependencias de `ingesta/requirements.txt`:

```bash
# 1) Descarga (NVD 2002..año actual + recent/modified + KEV + EPSS)
python -m ingesta.cve.descargar --todo

# 2) Normalización a Parquet
python -m ingesta.cve.normalizar --todo
```

Opciones útiles:

```bash
# solo unos años del NVD
python -m ingesta.cve.descargar --nvd --desde-anio 2020

# solo fuentes pequeñas
python -m ingesta.cve.descargar --kev --epss

# repetir una descarga ya existente
python -m ingesta.cve.descargar --nvd --forzar
```

La descarga es **reanudable**: si el fichero existe se omite. Los feeds del NVD
se verifican con el `sha256` de su `.meta` sobre el `.part` antes de renombrarlo;
KEV y EPSS se validan (JSON/CSV) antes de darlos por buenos. Se respeta
`pausa_segundos` entre peticiones HTTP.

## Qué genera

```
data/raw/
  nvd/nvdcve-2.0-<anio>.json.gz
  nvd/nvdcve-2.0-recent.json.gz
  nvd/nvdcve-2.0-modified.json.gz
  kev/known_exploited_vulnerabilities-<fecha>.json
  epss/epss_scores-<fecha>.csv.gz
  cve/_descargas.json               manifiesto con URL y sha256

data/clean/cve/
  cve-<anio>.parquet                1 fila por CVE del año
  cpe-<anio>.parquet                1 fila por rango CPE afectado
  cve.parquet                       todos los años
  cve_cpe.parquet                   todos los rangos CPE
  kev.parquet                       catálogo KEV
  epss.parquet                      EPSS del día
  cve_enriquecido.parquet           CVE + KEV + EPSS
  _manifest.json                    recuentos y ficheros usados

data/rechazados/
  cve.jsonl                         filas del NVD descartadas por calidad
  kev.jsonl                         entradas KEV inválidas
  epss.jsonl                        puntuaciones EPSS inválidas
```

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
- KEV y EPSS: se descargan enteros cada día (son pequeños).

La deduplicación se hace por `cve_id` quedándose con `modificado` más reciente;
los rangos CPE del CVE actualizado sustituyen a los anteriores. El JSONL de
INCIBE sigue siendo append-only y se resuelve por `scraped_at`.

Antes de escribir cada fila se valida de forma determinista: `CVE-YYYY-NNNN`,
CVSS en `0..10`, EPSS/percentil en `0..1` (sin `NaN`/`inf`/booleanos) y fechas
ISO no futuras. Los descartes se guardan en `data/rechazados/`.

## Volumen orientativo

- NVD 2002..actual: ~300.000 CVE y varios cientos de miles de rangos CPE.
- KEV: ~1.800 CVEs.
- EPSS: una puntuación por CVE (~300.000 filas), ~3 MB comprimido.

## Atribución

- NVD y CISA KEV: datos públicos del Gobierno de EE. UU.
- EPSS: FIRST, citar la fuente.
- Los CVE son del programa CVE (MITRE).
