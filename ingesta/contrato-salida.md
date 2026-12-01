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

- Todas las fuentes (incluida `incibe_avisos`) escriben siempre todas las
  claves del esquema: los campos escalares u objetos que no existen en la
  página se escriben como `null` (nunca se omite la clave).
- Los arrays (`cves`, `cve_ids`, `referencias`, `etiquetas`) siempre son
  `[]` cuando están vacíos (nunca `null`).
- Fechas en ISO 8601: `YYYY-MM-DD` (día) o `YYYY-MM-DDTHH:MM:SS+00:00`.
- `hash` es SHA-256 del JSON canonicalizado del registro sin `scraped_at` ni
  `hash` (`sort_keys=True`, `ensure_ascii=False`, `separators=(",", ":")`).
  Sirve para detectar cambios: si cambia, se escribe una línea nueva.
- `scraped_at` es el instante de la descarga, en UTC.
- Los campos `tiene_*` son derivados de los datos de la página, no se inventan.
  Entran en el `hash`, así que la primera ejecución tras añadirlos apunta una
  línea nueva por URL (el JSONL es append-only).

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
| `cves` | array de objeto | no | CVEs citados en el aviso (siempre array, `[]` si vacío) | ver abajo |
| `cve_ids` | array de string | no | Lista plana sin duplicados de `cves[].id` (`[]` si vacío) | `["CVE-2026-135899"]` |
| `referencias` | array de objeto | no | Enlaces externos (siempre array, `[]` si vacío) | ver abajo |
| `etiquetas` | array de string | no | Etiquetas del aviso (siempre array, `[]` si vacío) | `["XSS", "JobRouter"]` |
| `tiene_solucion` | bool | no | `true` si `solucion` trae contenido | `true` |
| `tiene_recursos` | bool | no | `true` si `recursos_afectados` trae contenido | `true` |
| `tiene_cves` | bool | no | `true` si `cves` no está vacío | `true` |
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
| `referencias` | array de objeto | no | Enlaces externos (siempre array, `[]` si vacío) | ver abajo |
| `idioma` | string | sí | Idioma del listado | `Inglés` |
| `tiene_cwe` | bool | no | `true` si `cwe.id` existe | `true` |
| `tiene_referencias` | bool | no | `true` si `referencias` no está vacío | `true` |
| `tiene_descripcion` | bool | no | `true` si hay descripción (aunque esté sin traducir) | `true` |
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

### Log de la ejecución

El log (`data/logs/scraping.log`) usa timestamp ISO 8601 con zona horaria
(`+00:00` o `+01:00`) y pares `clave=valor` puros para que Logstash los lea con
`grok` + `kv` (sin adornos ni valores sin comillas con espacios). Todas las
líneas de una misma ejecución comparten `run_id` y llevan `evento`:

- `evento=estimacion` (opcional, antes de descargar detalles; solo
  vulnerabilidades).
- `evento=error` (si falla una URL concreta): el texto del error va
  entrecomillado como `error="..."`.
- `evento=resumen` (obligatoria en todas las fuentes, al terminar).

**1) Estimación (antes de descargar detalles; solo vulnerabilidades):**

```
2026-12-01T10:30:00+00:00 INFO evento=estimacion run_id=a1b2c3d4e5f6 fuente=incibe_vulnerabilidades modo=ventana ventana_desde=2026-11-30 ventana_hasta=2026-11-30 paginas_estimadas=1 cves_estimados=12 peticiones_estimadas=14 segundos_estimados=35
```

`modo` (`actual` o `ventana`), `ventana_desde` y `ventana_hasta` (solo presentes
en modo `ventana`; se omiten si no hay ventana), `paginas_estimadas`,
`cves_estimados`, `peticiones_estimadas` y `segundos_estimados` (cota superior:
1 petición de robots + listados + detalles, a `pausa_segundos` cada una).

**2) Error puntual en una URL (si ocurre):**

```
2026-12-01T10:30:05+00:00 ERROR evento=error run_id=a1b2c3d4e5f6 fuente=incibe_avisos etapa=descarga url=https://www.incibe.es/.../aviso-x error="timeout en descarga"
```

**3) Resumen final (todas las fuentes, al terminar):**

```
2026-12-01T10:30:12+00:00 INFO evento=resumen run_id=a1b2c3d4e5f6 fuente=incibe_vulnerabilidades paginas=1 items_nuevos=12 sin_cambios=0 errores=0 peticiones=0 duracion_s=0.7 validados=12 rechazados_total=0 rechazados_descarga=0 rechazados_parseo=0 rechazados_validacion=0 total_fuente_estimado=430308 total_alcance=fuente_completa total_es_estimacion=true
```

- `run_id`: identificador único de la ejecución.
- `paginas`: páginas de listado recorridas. `items_nuevos`: registros escritos
  en `data/clean/`. `sin_cambios`: ya conocidos con el mismo hash.
  `errores`: fallos contabilizados. `peticiones`: descargas HTTP realizadas.
  `duracion_s`: duración en segundos (float sin sufijo).
- `validados`: registros que pasaron `validar()` y se escribieron.
- `rechazados_total` y su desglose `rechazados_descarga`,
  `rechazados_parseo`, `rechazados_validacion` (cada uno una clave suelta).
- `total_fuente_estimado`: `(última página del paginador + 1) × items por
  página`; `total_es_estimacion=true` indica que es estimación. Ver el punto 7
  de "Control de calidad".

### Control de calidad en el scraping

Reglas deterministas (sin LLM). Todas están implementadas.

1. **Dato crudo (implementado)**: el HTML de cada URL se guarda en
   `data/raw/<fuente>/<sha256_contenido>.html`, con el SHA-256 del contenido
   como nombre, así el mismo HTML no se guarda dos veces. Cada descarga se
   anota en `data/raw/<fuente>/index.jsonl` (append-only) con `url`,
   `descargado_at`, `sha256_contenido` y `ruta`: la URL y la fecha van en el
   índice, no en el nombre del fichero. Si falla el parsing, se puede
   reprocesar sin volver a descargar.
2. **Validación determinista en la extracción (implementado)**: cada scraper
   sobrescribe `validar()`; lo rechazado va a `data/rechazados/`, nunca a
   `data/clean/`. Criterio: se rechaza **solo lo objetivamente inválido**; lo
   que falta se marca con los campos `tiene_*` y no se rechaza. El motivo es una
   cadena corta y estable para poder agrupar los rechazos en el informe.

   | Comprobación | Motivo | Fuente |
   |---|---|---|
   | ID ausente | `id_ausente` | ambas |
   | ID distinto de `^CVE-\d{4}-\d{4,}$` | `id_invalido` | vulnerabilidades |
   | Fecha que no es ISO válida (`YYYY-MM-DD`) | `fecha_invalida` | ambas |
   | Fecha posterior a hoy + 1 día (zona horaria) | `fecha_futura` | ambas |
   | `fecha_modificacion` anterior a `fecha` | `fecha_modificacion_anterior` | vulnerabilidades |
   | CVSS `puntuacion` fuera de 0-10 | `cvss_fuera_de_rango` | vulnerabilidades |
   | `importancia_num` fuera de 1-5 | `importancia_fuera_de_rango` | avisos |
   | `gravedad_num` fuera de 0-5 | `gravedad_fuera_de_rango` | vulnerabilidades |

   - "Hoy" se inyecta: parámetro `hoy` de `validar()` o atributo `hoy` de la
     clase del scraper. Si no se fija, se usa la fecha del sistema (los tests
     nunca dependen del reloj).
   - **No** se rechaza por campos que faltan: `solucion`, `recursos_afectados`
     o `cves` vacíos (avisos) y `cwe`, `referencias` o descripción ausente,
     incluida `*** Pendiente de traducción ***` (vulnerabilidades). Solo se
     marcan con `tiene_*`.
   - Los avisos **no** comprueban el formato del ID: `INCIBE-2026-955` es el
     único ejemplo disponible. Solo se rechaza si falta; el patrón queda
     pendiente de fijar con una muestra amplia.
   - Prueba en seco del 1/12/2026: 0 rechazos en los fixtures, en los 12
     registros de `data/clean/incibe_vulnerabilidades.jsonl` y en los 12
     detalles reales de `data/raw/incibe_vulnerabilidades/`.
3. **Textos limpios (implementado)**: UTF-8 sin restos de HTML (`get_text` de
   bs4).
4. **Campos opcionales sin inventar (implementado)**: si una sección no existe
   en la página (`solucion`, `recursos_afectados`, `cves` en avisos; `cwe`,
   `referencias`, `descripcion` en vulnerabilidades), el campo sale como `null`
   o lista vacía; **no se inventa ni se rellena**. Además, cada registro lleva
   un booleano `tiene_*` por sección (`tiene_solucion`, `tiene_recursos`,
   `tiene_cves`; `tiene_cwe`, `tiene_referencias`, `tiene_descripcion`): `false`
   no es un error, es un aviso para el consumidor y para el informe.
5. **Deduplicación por hash (implementado)**: el hash SHA-256 del contenido
   (sin `scraped_at` ni `hash`) detecta cambios; solo se escribe línea nueva si
   el hash difiere.
6. **Rechazos (implementado)**: lo descartado se anota en
   `data/rechazados/<fuente>.jsonl` con `tipo` (`descarga`, `parseo` o
   `validacion`), `motivo`, `url` y `html_hash`. El mecanismo existe desde el
   principio, pero hasta el paso 3 `validar()` dejaba pasar todo: solo había
   rechazos de `descarga` y `parseo`. Desde el paso 3 se aplican las reglas del
   punto 2 y también se rechaza por `validacion`. Dentro de una ejecución no se
   repite el mismo `(url, html_hash, tipo, motivo)` en el JSONL, aunque sí se
   contabiliza en los contadores de la ejecución. Al arrancar se cargan los
   rechazos previos de `parseo` y `validacion` (deterministas) para no reescribirlos;
   los de `descarga` **no** se cargan, porque un timeout o un 5xx puede ser
   transitorio y ese registro debe reintentarse.
7. **Informe final (implementado)**: `evento=resumen`, `run_id`,
   `items_nuevos`, `sin_cambios`, `errores`, `peticiones`, `duracion_s`,
   `validados`, `rechazados_total` y su desglose en claves sueltas
   `rechazados_descarga`, `rechazados_parseo` y `rechazados_validacion`, más
   `total_fuente_estimado`, calculado como `(última página del paginador + 1)
   × items por página`. Se calcula en las fuentes que definen
   `ITEMS_POR_PAGINA` **y** fijan `self.ultima_pagina` desde el paginador:
   `incibe_vulnerabilidades` (12 por página) e `incibe_avisos` (9 por página).
   En modo ventana el paginador da el total de la **ventana filtrada**, no el
   de toda la fuente: el log lo marca con `total_alcance=ventana_filtrada`
   (frente a `fuente_completa`) y `total_es_estimacion=true`. Es siempre una
   **estimación**.
