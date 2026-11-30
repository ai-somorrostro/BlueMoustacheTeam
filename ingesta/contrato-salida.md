# Contrato de salida de la ingesta

Un fichero JSONL por fuente en `data/clean/<fuente>.jsonl`. Cada línea es un
objeto JSON completo (UTF-8, sin comas finales). `data/` no se sube al repo.

Ficheros:

| Fichero | Fuente |
|---|---|
| `data/clean/incibe_avisos.jsonl` | Avisos de INCIBE-CERT |
| `data/clean/incibe_vulnerabilidades.jsonl` | Vulnerabilidades (CVE) de INCIBE-CERT |

Reglas comunes a todos los registros:

- Los campos que no existen en la página se escriben como `null` (no se omite
  la clave), salvo en `incibe_avisos`, que puede no traer algún campo opcional.
- Fechas en ISO 8601: `YYYY-MM-DD` (día) o `YYYY-MM-DDTHH:MM:SS+00:00`.
- `hash` es SHA-256 del registro sin `scraped_at` ni `hash`. Sirve para detectar
  cambios: si cambia, se escribe una línea nueva.
- `scraped_at` es el instante de la descarga, en UTC.

---

## `incibe_avisos.jsonl`

| Campo | Tipo | Nulo | Descripción | Ejemplo |
|---|---|---|---|---|
| `fuente` | string | no | Nombre de la fuente | `incibe_avisos` |
| `url` | string | no | Página de detalle del aviso | `https://www.incibe.es/.../aviso-x` |
| `id` | string | sí | Identificador del aviso | `INCIBE-2026-955` |
| `titulo` | string | sí | Título | `Cross-Site Scripting almacenado...` |
| `fecha` | string | sí | Fecha de publicación (ISO) | `2026-11-26` |
| `importancia_num` | int | sí | Importancia 1-5 | `3` |
| `importancia_texto` | string | sí | Importancia en texto | `Media` |
| `recursos_afectados` | string | sí | Productos y versiones afectadas | `JobRouter 2025.1.11` |
| `descripcion` | string | sí | Descripción del aviso (multilínea) | `Se ha identificado...` |
| `solucion` | string | sí | Solución indicada (multilínea) | `Actualizar a 2025.1.14` |
| `detalle` | string | sí | Detalle técnico (multilínea) | `CVE-2026-135899: ...` |
| `cves` | array de objeto | sí | CVEs citados en el aviso (puede ser `[]`) | ver abajo |
| `referencias` | array de objeto | sí | Enlaces externos (puede ser `[]`) | ver abajo |
| `etiquetas` | array de string | sí | Etiquetas del aviso | `["XSS", "JobRouter"]` |
| `hash` | string | no | SHA-256 del contenido | `9f2c...` |
| `scraped_at` | string | no | Instante de descarga (UTC) | `2026-11-26T11:23:44+00:00` |

`cves[]`: `{ "id": "CVE-2026-135899", "severidad": "Media", "explotacion": "No", "fabricante": "JOBROUTER" }` (los cuatro string, anulables).

`referencias[]`: `{ "texto": "Aviso del fabricante", "url": "https://..." }`.

---

## `incibe_vulnerabilidades.jsonl`

| Campo | Tipo | Nulo | Descripción | Ejemplo |
|---|---|---|---|---|
| `fuente` | string | no | Nombre de la fuente | `incibe_vulnerabilidades` |
| `url` | string | no | Detalle del CVE (minúsculas en la URL) | `.../vulnerabilidades/cve-2026-138335` |
| `id` | string | sí | CVE en mayúsculas | `CVE-2026-138335` |
| `fecha` | string | sí | Fecha de publicación (ISO) | `2026-11-30` |
| `fecha_modificacion` | string | sí | Última modificación (ISO) | `2026-11-30` |
| `gravedad` | string | sí | Gravedad CVSS v4.0 en texto | `MEDIA` |
| `gravedad_num` | int | sí | Gravedad 0-5 según el gráfico | `3` |
| `cwe` | objeto | sí | Clasificación CWE | ver abajo |
| `descripcion` | string | sí | Descripción completa (multilínea) | `*** Pendiente de traducción *** ...` |
| `cvss` | objeto | sí | Métricas CVSS v4, v3 y v2 | ver abajo |
| `referencias` | array de objeto | sí | Enlaces externos (puede ser `[]`) | ver abajo |
| `idioma` | string | sí | Idioma del listado | `Inglés` |
| `hash` | string | no | SHA-256 del contenido | `4b1e...` |
| `scraped_at` | string | no | Instante de descarga (UTC) | `2026-11-30T09:15:02+00:00` |

`gravedad_num`: `0` o `1` = pendiente de análisis, `2` = baja, `3` = media,
`4` = alta, `5` = crítica.

`cwe`: `{ "id": "CWE-22", "nombre": "Limitación incorrecta de nombre de ruta a un directorio restringido (Path Traversal)", "url": "https://cwe.mitre.org/data/definitions/22.html" }`. Los tres string anulables.

`cvss`: siempre con las tres claves (`v4`, `v3`, `v2`), aunque alguna venga vacía:

```json
{
  "v4": {
    "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P",
    "puntuacion": 5.5,
    "gravedad": "MEDIA",
    "metricas": {"AV": "A través de red", "AC": "Bajo", "AT": "Ninguno",
                 "PR": "Ninguno", "UI": "Ninguno", "VC": "Bajo", "VI": "Bajo",
                 "VA": "Bajo", "SC": "Ninguno", "SI": "Ninguno",
                 "SA": "Ninguno", "E": "POC"}
  },
  "v3": {"vector": "CVSS:3.1/...", "puntuacion": 7.3, "gravedad": "ALTA",
         "metricas": {"AV": "...", "AC": "...", "PR": "...", "UI": "...",
                      "S": "...", "C": "...", "I": "...", "A": "..."}},
  "v2": {"vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "puntuacion": 7.5,
         "gravedad": "ALTA",
         "metricas": {"AV": "...", "AC": "...", "Au": "...",
                      "C": "...", "I": "...", "A": "..."}}
}
```

- `vector`: string CVSS en bruto, tal cual lo publica INCIBE.
- `puntuacion`: número decimal o `null`.
- `metricas`: valores en español, con la clave corta entre paréntesis del
  vector (`AV`, `AC`, `AT`, `PR`, `UI`, `S`, `C`, `I`, `A`, `Au`, ...). Si la
  página no trae desglose, el objeto queda `{}`.

`referencias[]`: `{ "texto": "https://...", "url": "https://..." }`.

---

## Notas para el mapping

- `cves`, `referencias`, `etiquetas` y el objeto `cvss` son estructuras
  anidadas: en Logstash conviene `json`/`split` o dejarlas como objeto y
  aplanarlas después en PostgreSQL con `jsonb`.
- `descripcion`, `detalle`, `solucion` y `recursos_afectados` llevan saltos de
  línea: usar `grok` con `(?m)` o `kv`, o tratarlos como texto.
- El campo que une avisos y vulnerabilidades es el CVE: `cves[].id` en avisos
  frente a `id` en vulnerabilidades.
- El scraper de vulnerabilidades es incremental y acotado: por defecto solo
  recorre 3 páginas del listado. La cobertura masiva de CVE llega por las
  descargas de cvelistV5 y NVD, no por este scraper.
