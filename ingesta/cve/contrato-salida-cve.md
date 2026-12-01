# Contrato de salida · carga masiva de CVE

Ficheros Parquet en `data/clean/cve/`. Un fichero por tabla; las particiones
anuales se combinan en un único Parquet. `data/` no se sube al repo.

Reglas comunes:

- `cve_id` es el identificador canónico `CVE-YYYY-NNNN`.
- Fechas en ISO 8601 tal cual las publica la fuente (UTC cuando la fuente lo da).
- Los campos que no existen se escriben como `null`; no se inventan.
- Cada tabla es regenerable a partir de `data/raw/` sin volver a la red.
- Deduplicación: una fila por `cve_id` y año; si un CVE se modifica se queda la
  versión con `modificado` más reciente.

---

## `cve-<anio>.parquet` / `cve.parquet` (NVD)

| Campo | Tipo | Nulo | Descripción |
|---|---|---|---|
| `cve_id` | string | no | `CVE-2024-12345` |
| `anio` | int | no | Año del feed |
| `fuente` | string | no | `nvd` |
| `publicado` | string | sí | `published` del NVD |
| `modificado` | string | sí | `lastModified` del NVD |
| `estado` | string | sí | `vulnStatus` (Analyzed, Awaiting Analysis...) |
| `descripcion` | string | sí | Descripción en inglés (o la primera) |
| `cvss_v40_puntuacion` | float | sí | CVSS 4.0 baseScore |
| `cvss_v40_gravedad` | string | sí | Severidad CVSS 4.0 |
| `cvss_v40_vector` | string | sí | Vector CVSS 4.0 |
| `cvss_v31_puntuacion` | float | sí | CVSS 3.1 baseScore |
| `cvss_v31_gravedad` | string | sí | Severidad CVSS 3.1 |
| `cvss_v31_vector` | string | sí | Vector CVSS 3.1 |
| `cvss_v2_puntuacion` | float | sí | CVSS 2.0 baseScore |
| `cvss_v2_gravedad` | string | sí | Severidad CVSS 2.0 |
| `cvss_v2_vector` | string | sí | Vector CVSS 2.0 |
| `cwe` | list[string] | sí | CWE-xxx citados, sin duplicados |
| `referencias` | list[string] | sí | URLs de referencia, sin duplicados |

Cuando la fuente publica varias métricas CVSS se prefiere la de tipo
`Primary`; si no hay, la primera.

---

## `cpe-<anio>.parquet` / `cve_cpe.parquet` (NVD)

Una fila por cada `cpeMatch` de las `configurations`. Es la tabla que permite
comparar la versión del inventario con el rango afectado.

| Campo | Tipo | Nulo | Descripción |
|---|---|---|---|
| `cve_id` | string | no | CVE al que pertenece el rango |
| `anio` | int | no | Año del feed |
| `criteria` | string | sí | CPE 2.3 completo |
| `match_criteria_id` | string | sí | `matchCriteriaId` del NVD |
| `vulnerable` | bool | sí | `true` si el CPE está afectado |
| `inicio_incluido` | string | sí | `versionStartIncluding` |
| `inicio_excluido` | string | sí | `versionStartExcluding` |
| `fin_incluido` | string | sí | `versionEndIncluding` |
| `fin_excluido` | string | sí | `versionEndExcluding` |
| `operador` | string | sí | `AND`/`OR` del nodo |
| `negado` | bool | sí | `negate` del nodo |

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

## `cve_enriquecido.parquet`

Es `cve.parquet` con un `left join` por `cve_id` contra KEV y EPSS:

- `en_kev` (bool): el CVE está en el catálogo KEV.
- `kev_fabricante`, `kev_producto`, `kev_nombre`, `kev_fecha`,
  `kev_accion`, `kev_fecha_limite`, `kev_ransomware`.
- `epss`, `epss_percentil`, `epss_fecha`.

Prioridad recomendada: `en_kev` > `epss` > CVSS > criticidad del activo.

---

## `_manifest.json`

```json
{
  "generado_at": "2026-12-01T12:00:00+00:00",
  "cve_total": 300000,
  "cpe_rangos_total": 900000,
  "kev_total": 1810,
  "epss_total": 300000,
  "anios": ["2002", "..."],
  "fuentes": {"nvd": ["..."], "kev": ["..."], "epss": ["..."]}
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
