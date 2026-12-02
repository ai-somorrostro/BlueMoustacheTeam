# Contrato de salida · carga masiva de CVE

Ficheros Parquet en `data/clean/cve/`. Un fichero por tabla; las particiones
anuales se combinan en un único Parquet. `data/` no se sube al repo. La capa
`procesamiento/` consume estos ficheros y publica `data/processed/cves.parquet`.

Reglas comunes:

- `cve_id` es el identificador canónico `CVE-YYYY-NNNN`.
- Fechas en ISO 8601 tal cual las publica la fuente (UTC cuando la fuente lo da).
- Los campos que no existen se escriben como `null`; no se inventan.
- Cada tabla es regenerable a partir de `data/raw/` sin volver a la red.
- Deduplicación: una fila por `cve_id`; si un CVE se modifica (incluidos los
  feeds `recent`/`modified`) se queda la versión con `modificado` más reciente,
  y sus rangos CPE reemplazan a los de la versión anterior. Entre NVD y
  cvelistV5, a igual `modificado` gana NVD (aporta los CPE).
- Control de calidad: los identificadores, puntuaciones y fechas inválidas se
  descartan y se anotan en `data/rechazados/cve.jsonl` (NVD),
  `cvelistv5.jsonl`, `kev.jsonl` o `epss.jsonl`.

---

## `cve-<anio>.parquet` / `cve.parquet` (NVD + cvelistV5)

Las particiones `cve-<anio>.parquet` solo contienen NVD. `cve.parquet` combina
NVD y cvelistV5 con el esquema común de abajo; `fuente` indica el origen de la
fila ganadora (`nvd` o `cvelistv5`).

| Campo | Tipo | Nulo | Descripción |
|---|---|---|---|
| `cve_id` | string | no | `CVE-2024-12345` |
| `anio` | int | no | Año del identificador (`CVE-YYYY-...`) |
| `fuente` | string | no | `nvd` o `cvelistv5` |
| `publicado` | string | sí | `published` del NVD o `datePublished` de CVE JSON 5 |
| `modificado` | string | sí | `lastModified` del NVD o `dateUpdated` de CVE JSON 5 |
| `estado` | string | sí | `vulnStatus` del NVD o `state` de CVE JSON 5 |
| `descripcion` | string | sí | Descripción en inglés (o la primera) |
| `cvss_v40_puntuacion` | float | sí | CVSS 4.0 baseScore |
| `cvss_v40_gravedad` | string | sí | Severidad CVSS 4.0 |
| `cvss_v40_vector` | string | sí | Vector CVSS 4.0 |
| `cvss_v31_puntuacion` | float | sí | CVSS 3.1 baseScore |
| `cvss_v31_gravedad` | string | sí | Severidad CVSS 3.1 |
| `cvss_v31_vector` | string | sí | Vector CVSS 3.1 |
| `cvss_v30_puntuacion` | float | sí | CVSS 3.0 baseScore |
| `cvss_v30_gravedad` | string | sí | Severidad CVSS 3.0 |
| `cvss_v30_vector` | string | sí | Vector CVSS 3.0 |
| `cvss_v2_puntuacion` | float | sí | CVSS 2.0 baseScore |
| `cvss_v2_gravedad` | string | sí | Severidad CVSS 2.0 |
| `cvss_v2_vector` | string | sí | Vector CVSS 2.0 |
| `cwe` | list[string] | sí | CWE-xxx citados, sin duplicados |
| `referencias` | list[struct{url, tags}] | sí | Referencias sin duplicados; `tags` conserva las etiquetas del NVD (`Patch`, `Vendor Advisory`, `Exploit`...) |

Cuando la fuente publica varias métricas CVSS se prefiere la de tipo
`Primary`; si no hay, la primera. En cvelistV5 se leen los contenedores `cna` y
`adp` en ese orden.

---

## `cvelistv5.parquet` (CVE Program)

Mismo esquema que `cve.parquet`, con `fuente="cvelistv5"`. Es la fuente de
contraste: registros CVE JSON 5 con CNA/ADP, CVSS, CWE y referencias que el NVD
puede no haber analizado todavía. No aporta rangos CPE.

---

## `cpe-<anio>.parquet` / `cve_cpe.parquet` (NVD)

Una fila por cada `cpeMatch` de las `configurations`. Es la tabla que permite
comparar la versión del inventario con el rango afectado.

| Campo | Tipo | Nulo | Descripción |
|---|---|---|---|
| `cve_id` | string | no | CVE al que pertenece el rango |
| `anio` | int | no | Año del identificador (`CVE-YYYY-...`) |
| `criteria` | string | sí | CPE 2.3 completo |
| `match_criteria_id` | string | sí | `matchCriteriaId` del NVD |
| `vulnerable` | bool | sí | `true` si el CPE está afectado |
| `inicio_incluido` | string | sí | `versionStartIncluding` |
| `inicio_excluido` | string | sí | `versionStartExcluding` |
| `fin_incluido` | string | sí | `versionEndIncluding` |
| `fin_excluido` | string | sí | `versionEndExcluding` |
| `operador` | string | sí | `AND`/`OR` del nodo |
| `negado` | bool | sí | `negate` del nodo |
| `config_idx` | int | no | Índice de la configuración del CVE |
| `node_id` | string | no | Ruta jerárquica del nodo (`0`, `0.1`, `0.1.0`...) |
| `modificado` | string | sí | `lastModified` del CVE del que procede el rango |

---

## `kev.parquet` (CISA KEV)

| Campo | Tipo | Nulo | Descripción |
|---|---|---|---|
| `cve_id` | string | no | CVE del catálogo |
| `fabricante` | string | sí | `vendorProject` |
| `producto` | string | sí | `product` |
| `nombre` | string | sí | `vulnerabilityName` |
| `fecha_alta` | string | sí | `dateAdded` (YYYY-MM-DD) |
| `descripcion` | string | sí | `shortDescription` |
| `accion_requerida` | string | sí | `requiredAction` |
| `fecha_limite` | string | sí | `dueDate` |
| `ransomware` | string | sí | `knownRansomwareCampaignUse` |
| `notas` | string | sí | `notes` |
| `cwe` | list[string] | sí | `cwes` |

---

## `epss.parquet` (FIRST EPSS)

| Campo | Tipo | Nulo | Descripción |
|---|---|---|---|
| `cve_id` | string | no | CVE puntuado |
| `epss` | float | no | Probabilidad 0-1 a 30 días |
| `percentil` | float | no | Percentil 0-1 |
| `fecha` | string | sí | `score_date` del fichero |

---

## `cwe.parquet` (MITRE CWE)

| Campo | Tipo | Nulo | Descripción |
|---|---|---|---|
| `cwe_id` | string | no | `CWE-79` |
| `nombre` | string | sí | Nombre corto de la debilidad |
| `descripcion` | string | sí | Descripción completa |
| `abstraccion` | string | sí | `Base`, `Class`, `Variant`, `Pillar`, `Compound`... |
| `estructura` | string | sí | `Simple` o `Composite` |
| `estado` | string | sí | `Draft`, `Incomplete`, `Stable`, `Deprecated`... |
| `padres` | list[string] | sí | CWE padre(s) con relación `ChildOf` |

---

## Integración final

La ingesta no escribe `cve_enriquecido.parquet`. `procesamiento.pipeline` hace
el `left join` por `cve_id` de `cve.parquet` con `kev.parquet`, `epss.parquet`,
`cwe.parquet` y el JSONL de INCIBE, aplica las reglas de `procesamiento.calidad`
y genera `data/processed/cves.parquet`.

Prioridad recomendada: `en_kev` > `epss` > CVSS > criticidad del activo.

---

## `_manifest.json`

```json
{
  "generado_at": "2026-12-01T12:00:00+00:00",
  "cve_total": 300000,
  "cpe_rangos_total": 900000,
  "cvelistv5_total": 300000,
  "kev_total": 1810,
  "epss_total": 300000,
  "cwe_total": 1000,
  "anios": ["2002", "..."],
  "fuentes": {
    "nvd": ["..."],
    "cvelistv5": ["..."],
    "kev": ["..."],
    "epss": ["..."],
    "cwe": ["..."]
  }
}
```

---

## Limitaciones

- El NVD puede tardar en analizar CVEs recientes (`vulnStatus` distinto de
  `Analyzed`); esos CVE pueden no tener CVSS ni CPE todavía.
- Los rangos CPE describen productos, no versiones exactas; si `criteria` no
  casa con el inventario, el resultado es **indeterminado**, nunca
  “no afectado” por defecto.
- EPSS y KEV son una foto del día: hay que refrescarlos para priorizar bien.
