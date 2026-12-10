# Dashboards de Kibana

Dashboards creados el 10/12/2026 en Kibana (`https://192.168.136.231/kibana/`, usuario `diego`).

## Ficheros

- `bmt-dashboards.ndjson`: exportación de los 2 dashboards desde Stack Management → Saved Objects, con "Include related objects" activado. Contiene los dashboards y sus visualizaciones.
- `README.md`: este archivo. Explica cada gráfica.
- Capturas en `docs/evidencias/`:
  - `2026-12-10-kibana-panorama-vulnerabilidades.png`
  - `2026-12-10-kibana-uso-chatbot.png`
  - `2026-12-10-kibana-preguntas-latencia-rol.png`

## Cómo importar

1. En Kibana: Stack Management → Saved Objects → Import.
2. Selecciona `bmt-dashboards.ndjson`.
3. Comprueba que se crean los 2 dashboards y sus visualizaciones.

## Data views necesarias

Creadas el 10/12 en Stack Management → Data Views (antes solo existía `metricbeat-*`):

- `vigilante-cves` (54 campos, campo temporal `publicado`)
- `vigilante-cve-cpe` (28 campos, `@timestamp`)
- `vigilante-historial` (18 campos, `@timestamp`)

Sin estas data views, las visualizaciones no muestran datos.

## Dashboard 1. Panorama de vulnerabilidades 2026

Antes se llamaba "Riesgo del inventario". Rango de tiempo: "This year until now" (2026). Data views: `vigilante-cves` y `vigilante-cve-cpe`.

Filtro fijado en el dashboard: `NOT estado: Rejected`. Con ese filtro, los números del 10/12 no cambiaron (243 en KEV y 11.125 críticos, igual que sin filtro), lo que indica que en 2026 casi no hay CVE `Rejected` entre esos. El filtro queda puesto para que los totales no incluyan los 18.854 CVE `Rejected` que todavía están en `vigilante-cves`.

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

## Resumen para la presentación

Riesgo del inventario: en 2026 se publicaron más de 100.000 CVE, 11.125 críticos y 243 en KEV; la publicación se dispara en la segunda mitad del año y Microsoft concentra los CVE explotados. El riesgo concreto del laboratorio es mucho menor y está acotado por el comprobador: 481 coincidencias y 4 en KEV (a 9/12).

Uso del chatbot: el dashboard está construido y funciona con datos reales, pero a 10/12 solo hay 9 preguntas de prueba. Las conclusiones de latencia y herramientas son preliminares. La demostración en vivo de la presentación (15/12) es la que le dará datos de verdad.
