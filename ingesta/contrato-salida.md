# Contrato de salida de la ingesta

Un fichero JSONL por fuente en `data/clean/<fuente>.jsonl`. Cada línea es un
objeto JSON completo (UTF-8, sin comas finales). `data/` no se sube al repo.

Ficheros:

| Fichero | Fuente |
|---|---|
| `data/clean/incibe_avisos.jsonl` | Avisos de INCIBE-CERT |
| `data/clean/incibe_vulnerabilidades.jsonl` | Vulnerabilidades (CVE) de INCIBE-CERT |

Los registros descartados no van a `data/clean/`: se anotan en
`data/rechazados/<fuente>.jsonl`, **fuera del directorio que lee Logstash**,
para que un rechazo nunca contamine la salida limpia.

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

## Alcance y limitaciones del scraper de vulnerabilidades

- El filtro es por **fecha de publicación** (`field_vul_publication_date`). Un CVE
  publicado fuera de la ventana **no se captura**, aunque se modifique después.
- Los cambios solo se detectan releyendo con `--refrescar` dentro de la ventana;
  fuera de ella no hay detección.
- El JSONL es **append-only**: un mismo `url` puede tener varias líneas (una por
  versión con hash distinto). El consumidor debe quedarse con la última por
  `scraped_at`.
- `fecha_modificacion > fecha` indica que la ficha cambió; no implica que el
  CVE sea nuevo.
- La cobertura de los ~300.000 CVE históricos viene de cvelistV5 y NVD, no de
  este scraper.

### Modo ventana (--dias / --desde --hasta)

```
python -m ingesta.ejecutar incibe_vulnerabilidades --dias 2
python -m ingesta.ejecutar incibe_vulnerabilidades --desde 2026-11-23 --hasta 2026-11-30
```

- `--dias N`: ventana de los últimos **N días contando hoy**.
  - `desde = hoy - (N - 1) días`, `hasta = hoy`.
  - `--dias 1` = solo hoy; `--dias 2` = ayer y hoy; etc.
- `--desde AAAA-MM-DD --hasta AAAA-MM-DD`: ventana explícita (ambas obligatorias).
- En modo ventana se recorren **todas** las páginas del rango (no se corta al
  encontrar páginas ya conocidas, para recuperar ejecuciones interrumpidas).
- Límites de seguridad (configurables en `fuentes.yml`):
  - `max_paginas_ventana: 100` — aborta si la ventana estimada tiene más páginas.
  - `max_dias_ventana: 3` — aborta si la ventana supera 3 días.
  - `--forzar` ignora ambos límites.
- Antes de descargar ningún detalle se escribe en el log la estimación:
  `paginas_estimadas`, `cves_estimados`, `peticiones_estimadas`, `segundos_estimados`.

### Control de calidad en el scraping

Reglas deterministas (sin LLM). Lo marcado como **previsto** todavía no está
implementado; el resto sí.

1. **Dato crudo (implementado)**: el HTML de cada URL se guarda en
   `data/raw/<fuente>/<sha256_contenido>.html`, con el SHA-256 del contenido
   como nombre, así el mismo HTML no se guarda dos veces. Cada descarga se
   anota en `data/raw/<fuente>/index.jsonl` (append-only) con `url`,
   `descargado_at`, `sha256_contenido` y `ruta`: la URL y la fecha van en el
   índice, no en el nombre del fichero. Si falla el parsing, se puede
   reprocesar sin volver a descargar.
2. **Validación básica en la extracción** — **previsto, aún no implementado**
   (hoy `Fuente.validar()` deja pasar todos los registros; los scrapers lo
   sobrescribirán en los pasos siguientes):
   - ID con formato `^CVE-\d{4}-\d{4,}$` (mayúsculas forzadas).
   - CVSS `puntuacion` entre 0 y 10 (si existe).
   - Fechas parseadas a ISO 8601 (`YYYY-MM-DD`) y no futuras.
3. **Textos limpios (implementado)**: UTF-8 sin restos de HTML (`get_text` de
   bs4).
4. **Campos opcionales marcados (implementado)**: si una sección no existe en
   la página (`solucion`, `recursos_afectados`, `cves`), el campo sale como
   `null` o lista vacía; **no se inventa ni se rellena**.
5. **Deduplicación por hash (implementado)**: el hash SHA-256 del contenido
   (sin `scraped_at` ni `hash`) detecta cambios; solo se escribe línea nueva si
   el hash difiere.
6. **Rechazos (implementado)**: lo descartado se anota en
   `data/rechazados/<fuente>.jsonl` con `tipo` (`descarga`, `parseo` o
   `validacion`), `motivo`, `url` y `html_hash`. Dentro de una ejecución no se
   repite el mismo `(url, html_hash, tipo)`. Al arrancar se cargan los rechazos
   previos de `parseo` y `validacion` (deterministas) para no reescribirlos;
   los de `descarga` **no** se cargan, porque un timeout o un 5xx puede ser
   transitorio y ese registro debe reintentarse.
7. **Informe final (implementado)**: `items_nuevos`, `sin_cambios`, `errores`,
   `peticiones`, `duracion`, `validados`, `rechazados_total` (desglosado por
   tipo) y `total_fuente_estimado`, calculado como
   `(última página del paginador + 1) × items por página`. En modo ventana el
   paginador da el total de la **ventana filtrada**, no el de toda la fuente:
   el log lo marca con `total_alcance=ventana_filtrada` (frente a
   `fuente_completa`) y `total_es_estimacion=si`. Es siempre una
   **estimación**.
