# Dashboards de Kibana

Dashboards creados el 10 y 11/12/2026 en Kibana (g4-lk, usuario `diego`).

Los dos primeros dashboards (Panorama de vulnerabilidades 2026 y Uso del chatbot) se subieron en la PR #34. Esta PR añade los dos siguientes (Seguridad del proxy y Estado de las VMs), actualiza la exportación a los 4 dashboards y documenta las 2 alertas creadas el 11/12.

## Ficheros

- `bmt-dashboards.ndjson`: exportación de los 4 dashboards desde Stack Management → Saved Objects, con "Include related objects" activado. Contiene los dashboards y sus visualizaciones. Lo exportó Diego el 11/12; en esta PR se sustituye el fichero de la PR #34, que solo llevaba 2 dashboards.
- `README.md`: este archivo. Explica cada gráfica y cada alerta.
- `docs/consultas-elasticsearch.md`: documento con las 11 consultas ejecutadas (Q1-Q11, incluida la Q6b corregida).
- `docs/evidencias/2026-12-10-borrar-rejected-vigilante-cves.md`: evidencia del borrado de los 18.854 CVE `Rejected` de `vigilante-cves` (10/12).
- Capturas en `docs/evidencias/`:
  - `2026-12-10-kibana-panorama-vulnerabilidades.png` (ya en el repo desde la PR #34)
  - `2026-12-10-kibana-uso-chatbot.png` (ya en el repo desde la PR #34)
  - `2026-12-10-kibana-preguntas-latencia-rol.png` (ya en el repo desde la PR #34)
  - `2026-12-11-kibana-seguridad-proxy.png` (nueva en esta PR)
  - `2026-12-11-kibana-estado-vms.png` (nueva en esta PR)
  - `2026-12-11-alerta-401-403-proxy.png` (nueva en esta PR)
  - `2026-12-11-alerta-nuevo-cve-kev.png` (nueva en esta PR)

## Cómo importar

1. En Kibana: Stack Management → Saved Objects → Import.
2. Selecciona `bmt-dashboards.ndjson`.
3. Comprueba que se crean los 4 dashboards y sus visualizaciones.

Las 2 alertas no van en el `.ndjson`: son reglas de Kibana (Stack Management → Rules), no Saved Objects de dashboard. Se documentan abajo y sus capturas son la evidencia.

## Data views necesarias

Creadas el 10/12 en Stack Management → Data Views (antes solo existía `metricbeat-*`):

- `vigilante-cves` (54 campos, campo temporal `publicado`)
- `vigilante-cve-cpe` (28 campos, `@timestamp`)
- `vigilante-historial` (18 campos, `@timestamp`)
- `proxy-access-*` (12 campos, `@timestamp`: `@timestamp`, `@version`, `bytes`, `codigo`, `host`, `ip`, `message`, `metodo`, `path`, `ruta`, `tiempo_respuesta`, `usuario`)

`metricbeat-*` ya existía por defecto y es la que usa el dashboard Estado de las VMs.

Sin estas data views, las visualizaciones no muestran datos.

## Dashboard 1. Panorama de vulnerabilidades 2026

Antes se llamaba "Riesgo del inventario". Rango de tiempo: "This year until now" (2026). Data views: `vigilante-cves` y `vigilante-cve-cpe`.

Nota: en Stack Management → Saved Objects el dashboard sigue apareciendo con su nombre anterior, "Riesgo del inventario". Es el mismo dashboard, renombrado en la vista de dashboards.

Filtro fijado en el dashboard: `NOT estado: Rejected`. Los 18.854 CVE `Rejected` ya se borraron de `vigilante-cves` el 10/12 (conteo posterior 0, evidencia en `docs/evidencias/2026-12-10-borrar-rejected-vigilante-cves.md`), así que el filtro queda como precaución. Con ese filtro, los números del 10/12 no cambiaron (243 en KEV y 11.125 críticos, igual que sin filtro), lo que indica que en 2026 casi no hay CVE `Rejected` entre esos.

### CVE por gravedad (último año)

Barras verticales. Data view `vigilante-cves`. Eje horizontal: Top values de `cvss_v31_gravedad`. Eje vertical: Count of records.

Resultado el 10/12 (aprox., leído del gráfico): HIGH ~40.000, MEDIUM ~39.000, CRITICAL ~11.000, LOW ~3.500, NONE casi 0. Total de registros del índice en 2026: 110.725.

Interpretación: la mayoría de CVE publicados en 2026 son HIGH y MEDIUM. La gravedad CVSS sola no dice si el CVE está explotado ni si afecta al laboratorio. Para priorizar hay que cruzarla con KEV y EPSS.

### CVE en KEV (2026)

Métrica. Data view `vigilante-cves`. Filtro KQL: `en_kev: true`. Métrica: Count of records.

Resultado el 10/12: 243.

Interpretación: 243 CVE publicados en 2026 están en el catálogo KEV de CISA, es decir, explotados en la realidad. Son el subconjunto de 2026 de los 1.810 CVE en KEV de todo el histórico (Q2 del documento de consultas, 9/12).

### CVE críticos (CVSS >= 9, 2026)

Métrica. Data view `vigilante-cves`. Filtro KQL: `cvss_v31_puntuacion >= 9`. Métrica: Count of records.

Resultado el 10/12: 11.125.

Interpretación: coincide con la barra CRITICAL de "CVE por gravedad" (~11.000). Son los CVE con CVSS v3.1 de 9,0 o más publicados en 2026. No todos afectan al inventario: solo los que coinciden con un producto y versión del laboratorio (ver Q6b en `docs/consultas-elasticsearch.md`) son riesgo real para nosotros.

### CVE por mes y gravedad (2026)

Barras apiladas por mes. Data view `vigilante-cves`. Eje horizontal: `publicado`, histograma mensual. Eje vertical: Count of records. Desglose: `cvss_v31_gravedad`.

Resultado: la serie sube muy fuerte en la segunda mitad de 2026. Por mes, según la Q3 ejecutada el 9/12: ene 4.302, feb 4.616, mar 6.234, abr 5.810, may 6.936, jun 7.942, jul 9.774, ago 12.271, sep 14.926, oct 17.051, nov 17.239 (mes récord), dic 630 (mes incompleto a 9/12). Por año: 2024, 39.987; 2025, 48.152; 2026, 107.731 (sin `Rejected`).

Interpretación: en noviembre de 2026, por gravedad: CRITICAL 1.121, HIGH 5.664, MEDIUM 6.048, LOW 770. Un mes con muchos CVE pero casi todos de gravedad baja no es tan urgente como un mes con pocos pero críticos. Aviso: `publicado` es la fecha de publicación del CVE, no la fecha en que nos enteramos.

### Fabricantes con más CVE en KEV (2026)

Barras verticales. Data view `vigilante-cves`. Filtro KQL: `en_kev: true`. Eje horizontal: Top 10 values de `kev_fabricante`. Eje vertical: Count of records. La barra "Other" se quitó para que se vean los 10 primeros.

Resultado el 10/12 (aprox.): Microsoft ~28, Cisco ~20, Google ~10, Fortinet ~9, Ivanti ~8, Citrix ~6, Adobe ~5, Check Point ~5, Mitel ~5, SonicWall ~5.

Interpretación: es la Q2 del documento de consultas, pero solo para 2026. En todo el histórico (Q2, 9/12): Microsoft 391 de 1.810 (21,6 %), Cisco 104, Apple 96, Adobe 83, Google 77. El número de CVE no lo es todo: hay que mirar el EPSS máximo dentro de cada fabricante.

### Rangos CPE por fabricante

Barras verticales. Data view `vigilante-cve-cpe` (índice de ~3,3 millones de rangos, un documento por rango). Eje horizontal: Top 10 values de `fabricante`. Eje vertical: Count of records. La barra "Other" se quitó.

Resultado el 10/12 (aprox.): Qualcomm ~410.000, Cisco ~230.000, Microsoft ~230.000, Linux ~175.000, Intel ~115.000, Apple ~110.000, Adobe ~100.000, Mozilla ~90.000, Juniper ~85.000, IBM ~80.000.

Interpretación: esto no son CVE distintos, son rangos de versiones. Un mismo CVE puede tener varios rangos. No hay que leerlo como "Qualcomm es lo más peligroso", sino como "el NVD describe muchísimos rangos de Qualcomm". El riesgo real para el laboratorio lo decide el comprobador, que cruza estos rangos con el inventario escaneado con nmap (481 coincidencias, 4 en KEV, a 9/12).

## Dashboard 2. Uso del chatbot

Rango de tiempo: Last 30 days. Data view: `vigilante-historial` (18 campos). Campos usados: `rol`, `herramientas`, `duracion_ms`, `cve_ids`, `@timestamp`.

Aviso sobre la muestra: al empezar la sesión del 10/12 había solo 3 preguntas en el historial (1 por rol, del 9/12). Durante la mañana el equipo hizo pruebas y a las 10:28 ya había 9. Los números son el corte de las 10:28 del 10/12. Con tan pocas preguntas, las medias no son estadística fiable: son una foto de las pruebas.

### Preguntas por rol

Barras verticales. Eje horizontal: Top values de `rol`. Eje vertical: Count of records.

Resultado: al inicio, 1 de analista, 1 de invitado y 1 de admin. En el corte de las 10:28, total 9: analista 8 y admin 1.

Interpretación: el uso es casi todo de analista, que es el rol que puede ver el inventario y usar herramientas. El rol invitado no tiene acceso al inventario.

### Latencia media por rol (ms)

Barras verticales. Eje horizontal: Top values de `rol`. Eje vertical: Average of `duracion_ms`.

Resultado: al inicio, admin ~4.350 ms, analista 3.068 ms, invitado 354 ms. En el corte de las 10:28, admin ~4.450 ms y analista ~4.050 ms.

Interpretación: el invitado va casi 10 veces más rápido porque no usa herramientas y el modelo contesta directamente. El analista (y el admin) tardan más porque llaman a una herramienta y el modelo hace una segunda ronda. Con más preguntas habrá que mirar la mediana y el p95, no solo la media.

### Herramientas usadas

Barras verticales. Eje horizontal: Top values de `herramientas`. Eje vertical: Count of records.

Resultado el 10/12: `consultar_afectados` 6 veces, `buscar_documentacion` 1, `detalle_cve` 1, `priorizar` 1. Al inicio solo salía `consultar_afectados` 2 veces.

Interpretación: la herramienta que más se usa es `consultar_afectados`, que cruza una pregunta con el inventario. El invitado no usa ninguna herramienta, por eso no aparece en este gráfico. Una pregunta puede usar varias herramientas.

### Preguntas por día y rol

Barras apiladas por día. Eje horizontal: `@timestamp`, histograma diario. Eje vertical: Count of records. Desglose: `rol`.

Resultado: 9/12, 1 pregunta; 10/12, 8 preguntas.

Interpretación: es la Q8 del documento de consultas en forma de gráfico. De momento solo sirve para ver que el uso se concentra en los días de pruebas.

### CVE distintos citados

Métrica. Métrica: Unique count of `cve_ids`.

Resultado el 10/12: 14. Al principio de la sesión salía 1.

Interpretación: en las respuestas se han citado 14 CVE distintos. Es un conteo de valores distintos del campo `cve_ids`, no de preguntas. Si una respuesta cita el mismo CVE que otra, cuenta una sola vez.

### Total de preguntas

Métrica. Métrica: Count of records.

Resultado el 10/12: 9 (a las 10:28). Al crearlo salía 3 en el editor y 2 en el dashboard antes de refrescar: era el historial creciendo en vivo mientras el equipo probaba el chatbot, no un error del panel. Al darle a Refresh, el total subió a 9 y cuadró con el resto de paneles.

Interpretación: es el número de documentos en `vigilante-historial` en el rango de tiempo del dashboard (últimos 30 días).

## Dashboard 3. Seguridad del proxy

Creado el 10/12. Rango de tiempo: Last 7 days. Data view: `proxy-access-*` (12 campos, `@timestamp`). Campos usados: `codigo`, `ip`, `ruta`, `tiempo_respuesta` (en segundos), `@timestamp`.

La data view `proxy-access-*` se creó el 10/12 porque Lens no encontraba `proxy-access-*` como data view guardada, aunque en Discover sí se veían los documentos (202 documentos en los últimos 15 minutos en esa comprobación).

Aviso sobre las IPs: en este documento no se copia ninguna IP en números. La IP que domina el tráfico es la nuestra, la de la VPN, y las rutas son casi todas internas de Kibana, no rutas del asistente (`/api/`). Eso es lo normal: el proxy registra sobre todo el uso interno de Kibana del equipo.

### Códigos de estado en el tiempo

Barras por tiempo. Data view `proxy-access-*`. Eje horizontal: `@timestamp`, histograma. Eje vertical: Count of records. Desglose: `codigo`.

Resultado el 10/12: casi todo 200, con picos el 9/12 (~550 en un intervalo) y el 10/12 (~1.750 en un intervalo). El resto de códigos (302, 404, 301, 202, 204, 304, 499, 503, 401, 403, 422, 405, 201, 400, 504) son minoría.

Interpretación: los picos coinciden con las pruebas del equipo los días 9 y 10/12. No hay un patrón de errores sostenido.

### Top IPs

Barras verticales. Eje horizontal: Top values de `ip`. Eje vertical: Count of records.

Resultado el 10/12 (últimos 7 días): una IP domina con ~2.950 peticiones, la segunda ~400 y el resto son pequeñas (~40, ~30, ~10).

Interpretación: la IP que domina es la nuestra, la de la VPN. No hay una IP externa rara con mucho tráfico. Por eso este panel no se lee por el número concreto, sino como "el tráfico es nuestro".

### Top rutas

Barras verticales. Eje horizontal: Top values de `ruta`. Eje vertical: Count of records.

Resultado el 10/12: las primeras barras rondan ~440, ~410 y ~255 peticiones, con las etiquetas truncadas; son sobre todo rutas internas de Kibana (por ejemplo `/kibana/api/ui/counters/_report`).

Interpretación: las rutas más pedidas son internas de Kibana, no las del asistente (`/api/`). Es lo esperable cuando el equipo trabaja en Kibana.

### 401/403 por minuto

Barras por minuto. Data view `proxy-access-*`. Filtro KQL dentro de la visualización: `codigo: 401 or codigo: 403`. Eje horizontal: `@timestamp`, histograma de 1 minuto. Eje vertical: Count of records.

Resultado el 10/12: casi siempre 0, con picos de 2 el 9/12 y de 3 y 1 el 10/12.

Interpretación: confirma la Q9 del documento de consultas (solo 2 respuestas 401/429 en total entonces). No hay ráfagas ni intentos de fuerza bruta. En la presentación, este panel vale más como "401/403 por minuto: sin ráfagas" que con muchos números.

### Latencia p95 de `/api/`

Línea por tiempo. Data view `proxy-access-*`. Eje horizontal: `@timestamp`. Eje vertical: Percentile 95 de `tiempo_respuesta`. Filtro `ruta: /api/*` **dentro de la visualización** (no en el dashboard, para no filtrar el resto de paneles).

Resultado el 10/12: p95 el 9/12 ~1,6 s y el 10/12 ~2,9 s, ~6,1 s y ~3,8 s según el momento. Sin el filtro de `/api/`, el p95 de todas las rutas llega a picos de ~18 s el 3/12 y ~30 s el 4/12, que no son del asistente.

Interpretación: la latencia del asistente es de pocos segundos porque el modelo tiene que pensar y a veces llamar a herramientas. El p95 es más útil que la media aquí porque unas pocas peticiones lentas no deben esconderse en la media.

## Dashboard 4. Estado de las VMs

Creado y guardado el 11/12. Rango de tiempo: Today (últimas 24 horas). Data view: `metricbeat-*` (ya existía). Campos usados: `system.cpu.total.norm.pct`, `system.memory.used.pct`, `system.filesystem.used.pct`, `system.filesystem.mount_point`, `elasticsearch.node.name`, `host.name`, `@timestamp`.

Aviso sobre la lectura: las 3 primeras gráficas son apiladas por máquina. El total apilado es la suma de las 5 máquinas, así que hay que leer cada color por separado, no el total. Las 5 máquinas que salen son las de Elasticsearch (g4-es-node-1, g4-es-node-2, g4-es-node-3), la GPU (g4-gpu) y la de control con Kibana y Logstash (g4-logstash-kibana).

### CPU por VM (%)

Barras apiladas por tiempo. Eje horizontal: `@timestamp`. Eje vertical: Average de `system.cpu.total.norm.pct`. Desglose: `host.name`.

Resultado el 11/12: ~1 % por máquina (total apilado ~5 %).

Interpretación: las máquinas van muy sobradas de CPU en el uso normal del proyecto. No hay saturación.

### RAM usada por VM (%)

Barras apiladas por tiempo. Eje horizontal: `@timestamp`. Eje vertical: Average de `system.memory.used.pct`. Desglose: `host.name`.

Resultado el 11/12: ~85-95 % por máquina (total apilado ~460 %, que es la suma de las 5).

Interpretación: la RAM está alta en todas las máquinas, sobre todo en los nodos de Elasticsearch, que usan la memoria para caché y para el propio servicio. No es un error de la gráfica: con 4 GB por nodo de Elasticsearch, ir al 85-95 % es lo esperable. Hay que vigilarlo, pero no es una alarma por sí solo.

### Disco usado por VM (%)

Barras apiladas por tiempo. Eje horizontal: `@timestamp`. Eje vertical: Average de `system.filesystem.used.pct`, con filtro `system.filesystem.mount_point : "/"`. Desglose: `host.name`.

Resultado el 11/12: ~35 % por máquina (total apilado ~175 %).

Interpretación: hay disco de sobra en todas las máquinas. El filtro a `/` es para medir el disco raíz y no mezclar otros puntos de montaje.

### Nodos Elasticsearch activos

Barras verticales. Eje horizontal: Top values de `elasticsearch.node.name`. Eje vertical: Count of records.

Resultado el 11/12: salen los 3 nodos, g4-es-node-1, g4-es-node-2 y g4-es-node-3, con ~2.050 registros cada uno.

Interpretación: los 3 nodos del clúster están vivos y enviando métricas por igual. Si un nodo dejara de aparecer aquí, sería la primera señal de que el clúster no está completo.

## Alertas en Kibana

Creadas el 11/12 por Diego en Stack Management → Rules, tipo **Elasticsearch query**, estado **Enabled** y **sin acciones** (solo generan la alerta en Kibana). No van en el `.ndjson` de dashboards; sus capturas son la evidencia.

### 1. Alerta 401/403 proxy - más de 20 en 5 minutos

- Data view: `proxy-access-*`
- Query KQL: `codigo: (401 or 403 or 429)`
- Condición: `count() IS ABOVE 20 FOR THE LAST 5 minutes`
- Revisión: cada 1 minuto
- Prueba (Test query) el 11/12: 0 documentos en los últimos 5 minutos (con la query anterior, sin el 429)
- Estado el 11/12 tras la edición: 77 ejecuciones en las últimas 24 h, última respuesta Succeeded, 0 alertas, 0 activas

Interpretación: el umbral de 20 está muy por encima del ruido normal (picos de 2-3 por minuto el 10/12, ver Dashboard 3). Si salta, es una ráfaga real de errores de autenticación o de peticiones no permitidas y habrá que mirar el Top IPs y el Top rutas de ese momento. La query incluye también el 429, que es el código de rate limiting de Nginx: así la alerta cubre tanto los errores de autenticación (401/403) como alguien chocando con el límite de peticiones.

### 2. Alerta nuevo CVE en KEV

- Tipo: Elasticsearch query con **Query DSL** (corregido el 11/12 tras la revisión de la PR: antes era KQL sobre la data view `vigilante-cves*`)
- Índice: `vigilante-cves`
- Campo de tiempo: `kev_fecha`
- Query: `{"query":{"term":{"en_kev":true}}}`
- Condición: `count() IS ABOVE 0 FOR THE LAST 1 day`
- Revisión: cada 1 hora
- Opción activada: Exclude matches from previous runs, para no repetir la alerta con el mismo CVE cada hora
- Estado el 11/12 tras la edición: 2 ejecuciones en las últimas 24 h, última respuesta Succeeded, estado Ok (ya no Pending), 0 alertas, 0 activas

Interpretación: avisa cuando aparece un CVE nuevo en KEV, que es el subconjunto de CVE explotados en la realidad y por tanto lo primero que hay que revisar para el laboratorio. Al revisar cada hora y con ventana de 1 día, un CVE nuevo no se pierde aunque se publique de noche.

Por qué el campo de tiempo es `kev_fecha` y no `publicado`: la data view `vigilante-cves*` usa `publicado` como campo de tiempo, así que con la versión anterior un CVE antiguo que entrara hoy en KEV no disparaba la alerta, porque su fecha de publicación quedaba fuera de la ventana de 1 día. Con `kev_fecha` la ventana mira la fecha en que el CVE entró en KEV, no la fecha en que se publicó el CVE: un CVE de 2024 que entre hoy en KEV sí dispara la alerta, que es justo lo que se quiere detectar.

## Resumen para la presentación

Riesgo del inventario: en 2026 se publicaron más de 100.000 CVE, 11.125 críticos y 243 en KEV; la publicación se dispara en la segunda mitad del año y Microsoft concentra los CVE explotados. El riesgo concreto del laboratorio es mucho menor y está acotado por el comprobador: 481 coincidencias y 4 en KEV (a 9/12).

Uso del chatbot: el dashboard está construido y funciona con datos reales, pero a 10/12 solo hay 9 preguntas de prueba. Las conclusiones de latencia y herramientas son preliminares. La demostración en vivo de la presentación (15/12) es la que le dará datos de verdad.

Seguridad del proxy: el tráfico es casi todo nuestro (la IP que domina es la de la VPN) y las rutas son casi todas internas de Kibana. No hay ráfagas de 401/403: el panel vale más como "sin ráfagas" que con muchos números. La latencia p95 del asistente es de pocos segundos.

Estado de las VMs: CPU ~1 % por máquina, disco ~35 %, RAM alta (~85-95 %) pero esperable en los nodos de Elasticsearch, y los 3 nodos activos y enviando métricas por igual.

Alertas: dos reglas activas desde el 11/12, una para ráfagas de 401/403 en el proxy y otra para CVE nuevos en KEV. Ninguna ha saltado todavía, que es lo esperable.
