# Documento de consultas de Elasticsearch — Blue Mustache Team

> Documento para Diego, 9/12/2026, actualizado para la PR B5 el 11/12/2026. Estado: **las 11 consultas están ejecutadas, con resultado real e interpretación, incluida la Q6b corregida (119 rangos, `cves_distintos: 119`). La Q6b fue confirmada por Diego ejecutándola en Kibana el 11/12/2026 (`took: 79 ms`, 119 rangos, `cves_distintos: 119`), mismo resultado que la comprobación de Íñigo del 9/12 (`took: 67 ms`).**
> Cómo ejecutarlas: en Kibana Dev Tools (g4-lk, usuario personal `diego`, rol `bmt_developer`) o desde **g4-lk** con la función `es()` del contexto (usuario `elastic`, solo para operaciones).
> Hora de los servidores: **UTC** (Madrid − 1 h). No pegar secretos en las salidas.
> Los CVE `Rejected` (18.854) **ya se borraron** de `vigilante-cves` el 10/12 (conteo posterior 0; evidencia en `docs/evidencias/2026-12-10-borrar-rejected-vigilante-cves.md`): por eso varias queries llevan `must_not estado: Rejected`, que queda como precaución. El filtro `NOT estado: Rejected` del dashboard Panorama queda también como precaución.

## Qué cubre cada consulta (rúbrica BDA, Queries 10 %)

| Requisito de la rúbrica | Dónde se demuestra |
|---|---|
| `bool` con `must`, `filter`, `should`, `must_not` | Q1 (`filter` + `must_not`), Q4/Q5 (`must`), Q6b (`should`) |
| Por qué `filter` y no `must` | Ver nota tras Q1: `filter` no puntúa, se cachea y es más rápido; `must` solo cuando la relevancia importa |
| Agregaciones con sub-agregaciones | Q2, Q3, Q8, Q9, Q10 (cada una con su pregunta) |
| `fuzziness`, `highlight`, `slop` | Q4 (`fuzziness: AUTO` + `highlight`), Q5 (`match_phrase` con `slop: 2`) |
| `_source` filtrado y paginación | Q1 (`_source` limitado), Q11 (`search_after`; `from/size` solo hasta 10.000) |
| Campo `version` | Q6 (rangos CPE del NVD) |
| Campo `nested` | Q7 (`cves` en INCIBE) y Q8 (`fuentes` en historial, opcional) |

Nota sobre el historial: `pregunta` es solo `text`, así que **no se puede agregar** en "preguntas frecuentes". En Q8 se usan `cve_ids` y `herramientas` (keyword, sí agregables). Añadir `pregunta.keyword` requiere `PUT _mapping` y coordinarlo con Íñigo porque toca la plantilla.

---

## Q1. ¿Qué CVE críticos de 2026 están en KEV y tienen EPSS > 0,5?

```json
GET /vigilante-cves/_search
{
  "size": 10,
  "_source": ["cve_id", "publicado", "cvss_v31_puntuacion", "epss", "epss_percentil", "kev_fabricante", "kev_producto", "kev_fecha_limite"],
  "query": {
    "bool": {
      "filter": [
        { "term": { "en_kev": true } },
        { "term": { "anio": 2026 } },
        { "range": { "epss": { "gt": 0.5 } } },
        { "range": { "cvss_v31_puntuacion": { "gte": 9 } } }
      ],
      "must_not": [
        { "term": { "estado": "Rejected" } }
      ]
    }
  },
  "sort": [{ "epss": { "order": "desc" } }]
}
```

**Por qué `filter` y no `must`:** aquí no nos interesa la puntuación de relevancia, solo si el CVE cumple o no cumple cada condición. `filter` no calcula `_score`, se cachea y es más rápido; `must` se reserva para búsqueda por texto (Q4/Q5).
**Cómo se interpreta:** la lista es el orden de parcheo urgente: en KEV (explotado en la realidad) + EPSS alto (probabilidad alta) + CVSS ≥ 9. Si sale vacía, no es un error: significa que en 2026 no hay ningún CVE que cumpla las cuatro condiciones a la vez; bajar el umbral de EPSS a 0,1 y repetir.
**Resultado real (9/12/2026, Kibana Dev Tools, usuario diego):** `took: 21 ms`, **12 hits** en total. Top 3 por EPSS: 1) **CVE-2026-111497** — Google Brotli, EPSS 0,99987, CVSS 9,8, fecha límite KEV 2026-11-10; 2) **CVE-2026-72898** — Metabase, EPSS 0,98208, CVSS 10, límite 2026-08-14; 3) **CVE-2026-93616** — Check Point Multiple Products, EPSS 0,91605, CVSS 9,8, límite 2026-09-25. Interpretación: solo 12 CVE cumplen las cuatro condiciones a la vez, y el primero es casi seguro que se explote (EPSS ≈ 1). Ojo: varias fechas límite KEV ya han pasado (agosto-noviembre 2026), así que si alguno afectara al inventario iría con retraso.

## Q2. ¿Qué fabricantes tienen más CVE en KEV y, dentro de cada uno, qué productos?

```json
GET /vigilante-cves/_search
{
  "size": 0,
  "query": { "bool": { "filter": [{ "term": { "en_kev": true } }] } },
  "aggs": {
    "por_fabricante": {
      "terms": { "field": "kev_fabricante", "size": 10 },
      "aggs": {
        "por_producto": {
          "terms": { "field": "kev_producto", "size": 5 },
          "aggs": {
            "epss_maximo": { "max": { "field": "epss" } }
          }
        }
      }
    }
  }
}
```

**Cómo se interpreta:** el primer nivel dice qué fabricantes concentran las vulnerabilidades explotadas; el segundo, qué producto suyo es el más atacado; el `max` de EPSS dice cuál es el peor caso dentro de ese producto. Es la agregación con dos sub-agregaciones que pide la rúbrica.
**Resultado real (9/12/2026):** `took: 35 ms`, **1.810 CVE en KEV** en total. Top 3 fabricantes: 1) **Microsoft, 391** — Windows 175 (EPSS máx. 0,998), Office 30 (0,999) y Exchange Server 17 (0,99999, el peor caso); 2) **Cisco, 104** — IOS / IOS XE 14 y ASA/FTD 6 (EPSS máx. 0,99992); 3) **Apple, 96** — Multiple Products 55. Después: Adobe 83 (Flash Player 33), Google 77 (Chromium V8 41), Oracle 46, Apache 43, Ivanti 38, Fortinet 32 y Linux Kernel 32. Interpretación: Microsoft concentra el 21,6 % de los KEV (391/1.810), y el número de CVE no lo es todo — hay que mirar el EPSS máximo, porque un fabricante con pocos CVE puede tener uno con EPSS ≈ 1.

## Q3. ¿Cómo evoluciona por mes el número de CVE publicados y su gravedad?

```json
GET /vigilante-cves/_search
{
  "size": 0,
  "track_total_hits": true,
  "query": { "bool": { "must_not": [{ "term": { "estado": "Rejected" } }] } },
  "aggs": {
    "por_mes": {
      "date_histogram": { "field": "publicado", "calendar_interval": "month" },
      "aggs": {
        "por_gravedad": { "terms": { "field": "cvss_v31_gravedad", "size": 10 } }
      }
    }
  }
}
```

**Cómo se interpreta:** cada cubo es un mes; dentro, el reparto por gravedad. Un mes con muchos CVE pero casi todos de gravedad baja no es tan urgente como un mes con pocos pero críticos. Ojo: los CVE antiguos se republican/modifican, así que `publicado` no es lo mismo que "cuando nos enteramos".
**Resultado real (9/12/2026):** `took: 218 ms`, **459 cubos mensuales, de 1988-10 a 2026-12**, hits ≥ 10.000 (la query se ejecutó sin `track_total_hits`; con `track_total_hits: true`, ya añadido a la query de arriba, sale el total exacto en vez de "≥ 10.000"). Últimos meses de 2026: ene 4.302, feb 4.616, mar 6.234, abr 5.810, may 6.936, jun 7.942, jul 9.774, ago 12.271, sep 14.926, oct 17.051, **nov 17.239** (el mes con más CVE), dic 630 (mes incompleto, a 9/12). Por año: 2024: 39.987, 2025: 48.152, **2026: 107.731** (nov: CRITICAL 1.121, HIGH 5.664, MEDIUM 6.048, LOW 770). Interpretación: la serie sube muy fuerte en la segunda mitad de 2026, no es una subida suave. Y un aviso para el documento: tal como está, la query devuelve 459 meses y en Kibana no se lee; para el dashboard conviene añadir un `range` en `publicado` (por ejemplo, últimos 24 meses) y dejar esta versión completa solo como consulta histórica. Además, en los meses antiguos la sub-agregación sale vacía muchas veces: muchos CVE viejos no tienen `cvss_v31_gravedad` (el total de la sub-agregación, ~285.000, es menor que el total de CVE).

## Q4. Buscar avisos de INCIBE sobre "desbordamiento de búfer" aunque esté mal escrito

```json
GET /vigilante-incibe-avisos/_search
{
  "size": 10,
  "_source": ["id", "titulo", "fecha", "gravedad", "url_incibe"],
  "query": {
    "bool": {
      "must": [
        {
          "multi_match": {
            "query": "desbordamiento de buffer",
            "fields": ["titulo", "descripcion"],
            "fuzziness": "AUTO"
          }
        }
      ]
    }
  },
  "highlight": {
    "fields": {
      "titulo": {},
      "descripcion": { "fragment_size": 150, "number_of_fragments": 2 }
    }
  }
}
```

**Cómo se interpreta:** `fuzziness: AUTO` permite 1-2 letras distintas (según la longitud de la palabra), así que encuentra "desbordamiento" aunque se escriba "desbordamieto". `highlight` marca en qué fragmento aparece el término, para comprobar a ojo que el resultado es pertinente y no un falso positivo del fuzzy.
**Resultado real (9/12/2026):** `took: 405 ms`, **64 hits**, `max_score: 9,74`. Primero: **INCIBE-2023-0220** — "Desbordamiento de búfer y ejecución remota de código en Enterprise LaserJet MFP de HP" (2023-06-13), con `highlight` en título y descripción (`<em>desbordamiento</em> de <em>búfer</em>`). Segundo: INCIBE-2026-027, HPE Telco Service Orchestrator (2026-01-14). Tercero: INCIBE-2023-0439, desbordamiento del búfer del montón SOCKS5 de Project curl. Interpretación: el fuzzy funciona y el `highlight` confirma que los primeros resultados son pertinentes, no solo coincidencias por una letra; 64 avisos sobre 1.597 es un tema recurrente, no un caso aislado.

## Q5. Avisos con la frase "ejecución remota de código" con palabras intercaladas

```json
GET /vigilante-incibe-avisos/_search
{
  "size": 10,
  "_source": ["id", "titulo", "fecha", "gravedad"],
  "query": {
    "bool": {
      "must": [
        {
          "match_phrase": {
            "descripcion": {
              "query": "ejecución remota de código",
              "slop": 2
            }
          }
        }
      ]
    }
  }
}
```

**Cómo se interpreta:** `match_phrase` exige las palabras en orden, pero `slop: 2` permite hasta 2 palabras intercaladas o desplazadas (por ejemplo "ejecución remota e inmediata de código"). Con `slop: 0` sería la frase exacta. Si hay demasiados resultados, bajar a `slop: 1`.
**Resultado real (9/12/2026):** `took: 148 ms`, **141 hits**. Primero: **INCIBE-2022-0780** — "[Actualización 06/06/2022] 0day de ejecución remota de código en Confluence Server y en Data Center de Atlassian" (2022-06-03). Segundo: INCIBE-2025-0100, ejecución de código remoto en MITRE Caldera. Interpretación: el `slop: 2` se nota — entran variantes como "ejecución de código remoto" (palabras en otro orden), que con `slop: 0` no entrarían. 141 avisos sobre 1.597 es casi el 9 % del índice, así que la RCE es uno de los tipos más frecuentes en INCIBE.

## Q6. ¿Qué rangos de versiones del NVD afectan a Apache httpd 2.4.25?

Índice `vigilante-cve-cpe` (~3,3 M de rangos, un documento por rango). Los campos `inicio_*` / `fin_*` son de tipo `version`, así que `2.4.25` se compara como versión, no como texto: `2.4.9` < `2.4.25` < `2.4.100`.

```json
GET /vigilante-cve-cpe/_search
{
  "size": 10,
  "_source": ["cve_id", "criteria", "version_producto", "inicio_incluido", "inicio_excluido", "fin_incluido", "fin_excluido", "vulnerable"],
  "query": {
    "bool": {
      "filter": [
        { "term": { "fabricante": "apache" } },
        { "term": { "producto": "http_server" } },
        { "term": { "vulnerable": true } },
        { "range": { "inicio_incluido": { "lte": "2.4.25" } } }
      ],
      "should": [
        { "range": { "fin_excluido": { "gt": "2.4.25" } } },
        { "bool": { "must_not": [{ "exists": { "field": "fin_excluido" } }] } }
      ],
      "minimum_should_match": 1
    }
  },
  "sort": [{ "cve_id": { "order": "asc" } }]
}
```

**Cómo se interpreta:** el `should` cubre los dos casos del límite superior: o el rango termina (excluido) después de 2.4.25, o no tiene fin declarado (afecta a 2.4.25 en adelante). La Q6 reproduce en ES la lógica del comprobador y sirve para contrastarlo; el comprobador compara en Python porque el tipo `version` de Elasticsearch sigue el formato semver y versiones como 5.0.51a (MySQL) o 4.7p1 (OpenSSH) no lo cumplen, así que ES las ordena mal. El "afectado" no lo decide el LLM.
**Resultado real (9/12/2026) — y corrección importante:** `took: 125 ms`, **101 hits** (rangos, no CVE distintos). Pero ojo: la primera versión de esta query tenía un fallo, y lo hemos pillado con el resultado. El primer hit es CVE-2001-1534, rango 1.3.11–1.3.20 (`fin_incluido: 1.3.20`), que **no** incluye a 2.4.25, y sin embargo salió: el `should` trataba "sin `fin_excluido`" como "sin límite superior", ignorando que sí había un `fin_incluido`. La versión corregida (abajo, Q6b) exige además que, si no hay `fin_excluido`, el `fin_incluido` sea ≥ 2.4.25 o no exista ninguno de los dos. Con la versión corregida hay que volver a comprobar que salen CVE-2019-0211, CVE-2021-40438 y CVE-2024-38475, los 3 en KEV de `intranet-rrhh` (el contexto dice 115 CVE para Apache 2.4.25; la Q6 cuenta rangos, así que el total no tiene por qué coincidir).
**Verificación de los 3 en KEV (9/12/2026, queries por `cve_id`):** CVE-2019-0211: 1 rango, 2.4.17–2.4.38, incluye 2.4.25. CVE-2021-40438: 1 rango, sin inicio, `fin_incluido: 2.4.48`, incluye 2.4.25 (este caso además lo habría perdido la Q6 original, porque filtraba `inicio_incluido <= 2.4.25` y aquí es `null`). CVE-2024-38475: 1 rango, 2.4.0–2.4.60 excluido, incluye 2.4.25. **Los 3 confirmados como afectados.** Lección para el documento: los rangos CPE tienen 4 límites (`inicio_incluido/excluido`, `fin_incluido/excluido`) y cualquiera puede ser `null`; una query correcta tiene que tratar los `null` en los dos extremos, no solo en el final.

## Q6b. Versión corregida de la Q6 (la que hay que entregar)

```json
GET /vigilante-cve-cpe/_search
{
  "size": 20,
  "track_total_hits": true,
  "_source": ["cve_id", "criteria", "version_producto", "inicio_incluido", "inicio_excluido", "fin_incluido", "fin_excluido"],
  "query": {
    "bool": {
      "filter": [
        { "term": { "fabricante": "apache" } },
        { "term": { "producto": "http_server" } },
        { "term": { "vulnerable": true } },
        {
          "bool": {
            "minimum_should_match": 1,
            "should": [
              { "term": { "version_producto": "2.4.25" } },
              {
                "bool": {
                  "filter": [
                    { "bool": { "minimum_should_match": 1, "should": [
                      { "range": { "inicio_incluido": { "lte": "2.4.25" } } },
                      { "range": { "inicio_excluido": { "lt": "2.4.25" } } },
                      { "bool": { "must_not": [ { "exists": { "field": "inicio_incluido" } }, { "exists": { "field": "inicio_excluido" } } ] } }
                    ] } },
                    { "bool": { "minimum_should_match": 1, "should": [
                      { "range": { "fin_excluido": { "gt": "2.4.25" } } },
                      { "range": { "fin_incluido": { "gte": "2.4.25" } } },
                      { "bool": { "must_not": [ { "exists": { "field": "fin_incluido" } }, { "exists": { "field": "fin_excluido" } } ] } }
                    ] } },
                    { "bool": { "minimum_should_match": 1, "should": [
                      { "exists": { "field": "inicio_incluido" } },
                      { "exists": { "field": "inicio_excluido" } },
                      { "exists": { "field": "fin_incluido" } },
                      { "exists": { "field": "fin_excluido" } }
                    ] } }
                  ]
                }
              }
            ]
          }
        }
      ],
      "must_not": [ { "term": { "negado": true } } ]
    }
  },
  "collapse": { "field": "cve_id" },
  "aggs": { "cves_distintos": { "cardinality": { "field": "cve_id" } } },
  "sort": [ { "cve_id": "asc" } ]
}
```

**Qué corrige:** los dos extremos del rango tratan los `null` (por abajo vale `inicio_incluido` ≤, `inicio_excluido` < o que no haya ningún inicio; por arriba, lo mismo con `fin_excluido` y `fin_incluido`). Así entra CVE-2021-40438 (sin inicio, `fin_incluido: 2.4.48`) y no entra CVE-2001-1534 (`fin_incluido: 1.3.20`). Exige al menos un límite (un `*` sin límites no dice qué versiones están afectadas, la misma regla que usa el comprobador), cubre el caso de versión exacta (`version_producto: 2.4.25`), excluye los rangos negados (`negado: true`), y cuenta CVE distintos, no rangos: `collapse` deja un hit por CVE y `cardinality` los cuenta.
**Qué debería salir:** los 3 en KEV (CVE-2019-0211, CVE-2021-40438 y CVE-2024-38475), y en `cves_distintos` un número cercano a los **115** del comprobador, algo por encima. La diferencia esperable son las configuraciones que solo afectan con una plataforma concreta (por ejemplo, Apache solo en Windows), que el comprobador descarta y esta consulta no. Contrastar los dos números es justo el tipo de análisis que da el 5.
**Resultado real (9/12/2026, comprobación de Íñigo; confirmado por Diego en Kibana el 11/12/2026):** `took: 67 ms` el 9/12 y `took: 79 ms` el 11/12, **119 rangos y `cves_distintos: 119`** en ambas ejecuciones (un rango por CVE). Salen los 3 en KEV de intranet-rrhh (CVE-2019-0211, CVE-2021-40438 y CVE-2024-38475) y ya no sale CVE-2001-1534 (rango 1.3.11–1.3.20), el falso positivo de la Q6 original: la corrección funciona en los dos extremos del rango.

Contraste con el comprobador: para el mismo Apache 2.4.25 el comprobador guarda 115 CVE en coincidencias. La diferencia exacta, 4, son CVE-2020-13938, CVE-2022-28330, CVE-2024-40898 y CVE-2024-43394: el NVD los publica como configuración AND con Windows (Apache vulnerable SOLO si corre en Windows). Esta consulta mira solo el rango del producto y los cuenta; el comprobador ve que la misma configuración exige una plataforma (CPE con vulnerable=false) que nmap no confirma, y los descarta para no dar un falso "afectado" (intranet-rrhh es Linux). Interpretación: las dos implementaciones coinciden en 115 de 119; las 4 de diferencia están explicadas y son justamente el filtro de plataforma, que solo existe en el comprobador. Por eso el "afectado" se decide en el comprobador y la Q6b queda como consulta de contraste y de exploración.

## Q7. ¿Qué CVE de INCIBE tienen solución publicada y gravedad alta?

Primero comprobar los valores reales de `cves.severidad` (no asumirlos):

```json
GET /vigilante-incibe-avisos/_search
{
  "size": 0,
  "aggs": { "severidades": { "nested": { "path": "cves" }, "aggs": { "valores": { "terms": { "field": "cves.severidad", "size": 10 } } } } }
}
```

Y después, con los valores confirmados:

```json
GET /vigilante-incibe-avisos/_search
{
  "size": 10,
  "_source": ["id", "titulo", "fecha", "gravedad", "cves.id", "cves.severidad"],
  "query": {
    "bool": {
      "filter": [
        { "term": { "tiene_solucion": true } },
        {
          "nested": {
            "path": "cves",
            "query": { "terms": { "cves.severidad": ["Alta", "Crítica", "crítica", "Critical", "High"] } }
          }
        }
      ]
    }
  }
}
```

**Cómo se interpreta:** `nested` es obligatorio porque `cves` es un campo anidado: sin él, Elasticsearch podría mezclar el `id` de un CVE con la severidad de otro del mismo aviso. `tiene_solucion` filtra los avisos que ya dan remedio.
**Resultado real, primera parte (9/12/2026):** `took: 4 ms`, 1.597 avisos, **3.189 entradas `cves` en total**. Valores de `cves.severidad`: **Crítica 1.466, "" (vacío) 1.159, Alta 325, Media 203, Medio 15, Baja 6, crítica (minúscula) 4, Medium 3, Critical 2, High 2** (más 4 en otros valores). Interpretación: los valores no están normalizados — hay mayúsculas/minúsculas, español/inglés ("Media" / "Medio" / "Medium") y, sobre todo, **1.159 entradas sin severidad**, más de un tercio. La query principal ya incluye ahora también "crítica", "Critical" y "High" (resultado 427 obtenido con `["Alta", "Crítica"]`; al re-ejecutarla con los términos ampliados puede subir unos pocos avisos). Los problemas de datos detectados (severidades sin normalizar, 1.159 vacías y entradas `cves` con `id: ""`) son una tarea para la ingesta de INCIBE, no para la consulta: hay que pasárselo a quien lleve el scraper.
**Resultado real, parte principal (9/12/2026):** `took: 96 ms`, **427 hits**. Primero: **INCIBE-2026-763** — "Múltiples vulnerabilidades en productos de Oracle" (2026-10-21), con 5 CVE de severidad Crítica. Y otro dato de calidad: ese mismo aviso trae 4 entradas `cves` vacías (`id: ""`, `severidad: ""`), igual que otros de la lista (BeyondTrust, Wazuh, Next.js). Es decir, el `nested` funciona, pero la ingesta está metiendo entradas vacías en `cves` que inflan el recuento de 3.189 y habría que filtrarlas.

## Q8. Uso del chatbot: consultas por día, por rol y latencia

```json
GET /vigilante-historial/_search
{
  "size": 0,
  "aggs": {
    "por_dia": {
      "date_histogram": { "field": "@timestamp", "calendar_interval": "day" },
      "aggs": {
        "por_rol": {
          "terms": { "field": "rol", "size": 10 },
          "aggs": {
            "latencia_media_ms": { "avg": { "field": "duracion_ms" } },
            "latencia_p95_ms": { "percentiles": { "field": "duracion_ms", "percents": [50, 95] } }
          }
        }
      }
    }
  }
}
```

**Cómo se interpreta:** cada día, cuántas preguntas hizo cada rol (invitado / analista / admin) y cuánto tardó el agente (media y p50/p95). Un p95 alto con media baja significa que la mayoría va bien pero algunas preguntas se atascan (normalmente, las que usan varias herramientas). A 9/12 solo hay 2 documentos de prueba: para tener datos, Íñigo debe pasar un token de la API a Diego por privado y hacer preguntas reales.
**Resultado real (9/12/2026):** `took: 3 ms`, **2 documentos, los dos del 9/12/2026**. Analista: 1 pregunta, 3.068 ms. Invitado: 1 pregunta, 354 ms. Interpretación: la query funciona, pero con 1 pregunta por rol el p50 y el p95 son el mismo valor y no dicen nada; los percentiles solo tendrán sentido con decenas de preguntas. Y el dato en sí ya es útil: la pregunta de analista tardó casi 9 veces más que la de invitado, pero no porque usara las 5 herramientas: usó una sola (`consultar_afectados`) y la del invitado ninguna. Tardó más porque llamó a una herramienta y el modelo hizo una segunda ronda; el invitado contestó directamente. Para el dashboard de mañana hace falta que Íñigo pase el token y se hagan preguntas reales.

## Q9. ¿Qué IPs dispararon más 401/429 por hora? (seguridad del proxy)

```json
GET /proxy-access-*/_search
{
  "size": 0,
  "query": { "bool": { "filter": [{ "terms": { "codigo": [401, 429] } }] } },
  "aggs": {
    "por_hora": {
      "date_histogram": { "field": "@timestamp", "calendar_interval": "hour" },
      "aggs": {
        "por_ip": {
          "terms": { "field": "ip", "size": 10 },
          "aggs": {
            "por_codigo": { "terms": { "field": "codigo", "size": 10 } },
            "por_ruta": { "terms": { "field": "ruta", "size": 5 } }
          }
        }
      }
    }
  }
}
```

**Cómo se interpreta:** muchos 401 desde una misma IP en una hora = posible fuerza bruta de tokens; muchos 429 = alguien chocando con el límite de peticiones de Nginx. La sub-agregación por ruta dice si atacan `/api/` o `/kibana/`. Las IP son datos personales: no copiarlas al documento, solo el recuento y la interpretación.
**Resultado real (9/12/2026):** `took: 304 ms`, **solo 2 hits en total** (401 o 429) en todo el rango. Uno a las 02:00 UTC en `/api/preguntar` y otro a las 11:00 UTC en una ruta interna de Kibana. Interpretación: no hay ráfaga ni fuerza bruta — son 2 errores aislados, probablemente de pruebas. Buena noticia para el dashboard de seguridad, pero también significa que la alerta de "muchos 401" no se podrá probar con datos reales hasta que haya más tráfico o se fuerce en pruebas. La query ya lleva `por_codigo` dentro de `por_ip` (junto a `por_ruta`), así que en la próxima ejecución se distinguirá cuántos 401 y cuántos 429 hay por hora y por IP, que es lo que necesita la alerta. El resultado de arriba se obtuvo con la versión sin esa sub-agregación, por eso los 2 hits no están distinguidos por código.

## Q10. ¿Qué ejecuciones de scraping tuvieron errores y cuánto duraron?

```json
GET /scraping-log-*/_search
{
  "size": 0,
  "query": { "bool": { "filter": [{ "range": { "errores": { "gt": 0 } } }] } },
  "aggs": {
    "por_fuente": {
      "terms": { "field": "fuente", "size": 10 },
      "aggs": {
        "duracion_media_s": { "avg": { "field": "duracion_s" } },
        "errores_maximos": { "max": { "field": "errores" } }
      }
    }
  }
}
```

**Cómo se interpreta:** qué fuente falla (INCIBE, NVD, KEV…) y si las ejecuciones con errores son también las más lentas. Si una fuente falla siempre, el problema es suyo (cambio de web, robots); si falla un día concreto, mirar `error` y `url` de ese `run_id`.
**Resultado real (9/12/2026):** `took: 86 ms`, **0 hits, 0 buckets**. Interpretación: en los índices de scraping retenidos (30 días) no hay ninguna ejecución con `errores > 0`. Es buena noticia — la ingesta va limpia — pero para el documento y para probar la alerta de "scraping con errores" habrá que forzar un error en pruebas o bajar el umbral, porque con datos reales no se puede demostrar que la alerta salta.

## Q11. Paginación de todos los CVE en KEV (`search_after`)

Primera página:

```json
GET /vigilante-cves/_search
{
  "size": 10,
  "_source": ["cve_id", "kev_fecha", "epss"],
  "query": { "bool": { "filter": [{ "term": { "en_kev": true } }] } },
  "sort": [{ "kev_fecha": { "order": "desc" } }, { "cve_id": { "order": "asc" } }]
}
```

Siguiente página: copiar el campo `sort` del último hit (por ejemplo `[1760000000000, "CVE-2024-12345"]`) en `search_after`, con la misma `sort` y la misma query:

```json
GET /vigilante-cves/_search
{
  "size": 10,
  "_source": ["cve_id", "kev_fecha", "epss"],
  "query": { "bool": { "filter": [{ "term": { "en_kev": true } }] } },
  "sort": [{ "kev_fecha": { "order": "desc" } }, { "cve_id": { "order": "asc" } }],
  "search_after": [1760000000000, "CVE-2024-12345"]
}
```

**Cómo se interpreta:** `from/size` solo llega hasta 10.000 resultados y se degrada al paginar muy hondo; `search_after` es un cursor estable y es la forma correcta de recorrer los 1.810 CVE en KEV (o los 436.000 CVE). La `sort` debe incluir un campo único (`cve_id`) como desempate, o dos CVE con la misma `kev_fecha` podrían repetirse o saltarse entre páginas.
**Resultado real, primera página (9/12/2026):** `took: 11 ms`, **1.810 hits** (coincide con la Q2, buena señal). Primeros: CVE-2026-125160 y CVE-2026-61500, ambos con `kev_fecha` 2026-11-30. Último hit de la página: CVE-2026-133275, `kev_fecha` 2026-11-25, `sort: [1795564800000, "CVE-2026-133275"]`. Se ve por qué hace falta el desempate por `cve_id`: hay varios CVE con la misma `kev_fecha` (por ejemplo, 4 con 2026-11-25 en esta misma página).
**Resultado real, segunda página (9/12/2026):** `took: 5 ms`, total sigue en 1.810. Primer hit: **CVE-2026-133303**, `kev_fecha` 2026-11-25, `sort: [1795564800000, "CVE-2026-133303"]`. No se repite el CVE-2026-133275 y el orden continúa (después, 2026-11-24 y 2026-11-23). El `search_after` funciona: sin el desempate por `cve_id`, los 5 CVE del 25/11 que quedan habrían podido repetirse o perderse.
