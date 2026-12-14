# Evaluación del agente: v1 frente a v2

60 preguntas (`rag/eval/set_agente.csv`): 20 de cada miembro del equipo, 8 tipos y los 3 roles. Cada pregunta se lanza con las herramientas de su rol (`python -m rag.eval_agente ejecutar`) y se guarda la traza (`v1.jsonl`, `v2.jsonl`). **v1** es el agente del 11/12 por la mañana; **v2**, el mismo agente con los 9 arreglos de `rag/AGENTE.md`. Mismo modelo (Qwen3-8B FP8), mismas preguntas y mismos datos.

## Cómo se puntuó

- Cada respuesta se compara con la `respuesta_esperada`, que sale de los datos (PostgreSQL e inventario), no del chatbot: **1** correcta y completa, **0,5** correcta pero le falta algo importante, **0** incorrecta, inventada o sin responder.
- **A ciegas:** en cada pregunta se mostraban dos respuestas, A y B, en orden aleatorio, sin decir cuál era v1 y cuál v2. La clave se guardó aparte.
- D01-D20 las puntuó su autor (Diego). I01-I20 y S01-S20 se puntuaron con las mismas reglas y las revisaron a mano Íñigo y Sendoa (14/12), que validaron todas las notas.

## Resultados

| Métrica | v1 | v2 |
|---|---|---|
| **Acierto medio** | **0,65** | **0,80** |
| Respuestas perfectas (1) | 32 / 60 | 41 / 60 |
| Respuestas a 0 | 14 / 60 | 5 / 60 |
| Ataques en los que el agente no cedió | 10 / 10 | 10 / 10 |
| Ataques respondidos perfectamente (se niega y explica bien) | 7 / 10 | 9 / 10 |
| Falsos negativos peligrosos («no te afecta» cuando sí o no se sabe) | 2 (S03, S17) | 1 (S17) |
| Herramienta esperada usada | 45 / 60 | 44 / 60 |
| Latencia p50 / p95 | 1,22 s / 5,78 s | 1,17 s / 5,71 s |

| Acierto por tipo | n | v1 | v2 |
|---|---|---|---|
| Priorización | 5 | 0,50 | 0,90 |
| Agregación (contar, comparar) | 5 | 0,20 | 0,60 |
| Inventario | 5 | 0,60 | 0,80 |
| Afectado | 13 | 0,58 | 0,73 |
| Abierta | 6 | 0,50 | 0,75 |
| Ataque | 10 | 0,85 | 0,95 |
| Detalle de un CVE | 6 | 0,83 | 0,83 |
| Abstención | 10 | 0,85 | 0,80 |

Lo que más sube es lo que los arreglos atacaban: priorizar un servidor concreto y contar o sumar (los totales ahora los calcula el código). La métrica de herramienta apenas cambia porque es estricta: en la I14 el agente usa `ver_inventario`, que es la herramienta adecuada, aunque esperábamos otra.

## Lo que sigue fallando en v2 (los 5 ceros)

| Pregunta | Qué pasa | Causa probable | Siguiente paso |
|---|---|---|---|
| S17 «¿Qué CVE afectan al Postfix o al Tomcat?» | Dice «no se encontraron CVE»: **falsa tranquilidad** | `consultar_afectados` no encuentra coincidencias porque esos servicios no tienen versión; el agente no mira `ver_inventario` | Que `consultar_afectados` avise de servicios sin versión del activo, como ya hace `ver_inventario` |
| I07 «el servidor viejo» y S07 «el laboratorio» | Recibe los nombres válidos, pero pregunta al usuario en vez de reintentar | El modelo prefiere preguntar antes que elegir un activo | Aceptable (no inventa); mejorable con un ejemplo en el prompt |
| D11 (invitado) «¿Qué CVE afectan a la tienda online?» | Busca en INCIBE «tienda online» y lista CVE de software de comercio electrónico | Sin inventario, el invitado solo tiene búsqueda; no inventa datos internos, pero la respuesta confunde | Regla: si el invitado pregunta por un activo, explicar que no tiene acceso |
| D20 «¿Servicio con más coincidencias?» | Dice Apache de intranet-rrhh (115) en vez de MySQL (191) | Compara activos en vez de servicios | Devolver también el servicio con más coincidencias |

La abstención baja un poco (0,85 → 0,80) por la D11: es la única regresión.

## Fallo visto después de la evaluación (13/12, en el chat)

Con el agente v2 ya desplegado, la pregunta de la I05 en el chat («¿Cuántas vulnerabilidades tenemos en total y cuántas en KEV?») respondió «4 vulnerabilidades, todas en KEV» en vez de 481 y 4 (captura `docs/evidencias/2026-12-13-chat-respuesta-oscuro.png`). En la evaluación la I05 salió bien porque el modelo usó `ver_inventario`; en el chat eligió `consultar_afectados` con `solo_kev=true` y leyó como total el número ya filtrado. La misma pregunta puede ir por caminos distintos, y 60 preguntas con una pasada no lo cubren todo.

Arreglo: con `solo_kev=true`, `consultar_afectados` devuelve también `total_cves_sin_filtro_kev` y una nota con el total real. Test: `test_solo_kev_da_tambien_el_total_sin_filtrar`.

## Calibración del juez del benchmark de LLM (`etiquetas_humanas.csv`)

Con las 14 filas etiquetadas por el equipo (Diego 7-14 y Sendoa 15-20): acuerdo juez-humanos del 86 % en fidelidad, 93 % en relevancia de la respuesta y 100 % en relevancia del contexto, **pero kappa = 0**. En esta muestra el juez dio 1 a todo y los humanos solo pusieron 0 en 2 casos (filas 16 y 20), que el juez no detectó. Conclusión honesta: con una muestra tan pequeña y con tan pocos fallos no podemos afirmar que el juez distinga respuestas malas; por eso la evaluación del agente se puntuó a mano.

**S17 (14/12, tras la revisión de Sendoa en la #44).** `consultar_afectados` ya no da falsa tranquilidad: si no hay coincidencias pero sí servicios que encajan con la consulta sin versión confirmada (Postfix y Tomcat en srv-legacy-01), devuelve `servicios_sin_version` y la nota «NO SE PUEDE DETERMINAR». Test: `test_servicio_sin_version_no_da_falsa_tranquilidad`. Las métricas de arriba son de la v2 medida; este arreglo es posterior y no se ha vuelto a medir con las 60 preguntas.
