# Vigilante de vulnerabilidades · Documento de MIA

Blue Mustache Team (Íñigo Guzmán, Diego y Sendoa) · CIFP Somorrostro · Reto 1 DataMind · 14 de diciembre de 2026

## 1. El problema y el análisis de decisiones

Cuando INCIBE-CERT o CISA publican una vulnerabilidad, una empresa necesita saber si le afecta y qué parchear primero. Hoy lo hace a mano un perfil técnico y tarda horas. El cliente pidió que cualquier empleado lo pregunte en lenguaje natural, con fuentes, y sin que sus datos salgan de la empresa. El asistente cruza 424.902 CVE (INCIBE, KEV y NVD, actualizados cada noche) con el inventario real de nuestro laboratorio, escaneado con nmap: 3 máquinas, 23 servicios, 481 coincidencias y 4 en KEV.

| Decisión | Alternativa | Por qué |
| --- | --- | --- |
| LLM local Qwen3-8B en FP8 (vLLM) | Nube; Foundation-Sec-8B | Datos confidenciales. De 9 versiones, la única que usó las herramientas (2/2) sin inventar, en 794 ms. FP8: −43 % de VRAM |
| "¿Afectado?" lo decide código | Que lo decida el LLM | El peor error es un falso "no afectado" |
| Agente con 5 herramientas | RAG de "busca y resume" | Contar, comparar y priorizar necesitan SQL |
| bge-m3, búsqueda densa | Híbrida con BM25 | Mismo recall@5 (0,96) y peor MRR |
| Inventario real, activos ficticios | Inventario inventado | Versiones reales sin datos de empresas reales |

## 2. Diseño elegido y su justificación

El código decide (versiones, prioridades y totales), la búsqueda trae las fuentes y el LLM solo redacta y cita. Así cada afirmación se puede rastrear hasta un dato.

1. **Entrada.** Solo por Nginx (HTTPS y rate limiting). La API valida el token y el rol decide las herramientas: el invitado solo tiene `detalle_cve`, `buscar_documentacion` y `consultar_explotabilidad`; lanzar la suite de explotabilidad es solo de admin.
2. **Agente.** Temperatura 0, como mucho 5 pasos, argumentos validados y SQL parametrizado.
3. **Recuperación.** `ver_inventario` y `consultar_afectados` (PostgreSQL con CVSS, EPSS y KEV de Elasticsearch), `priorizar` (KEV → EPSS → CVSS → criticidad), `detalle_cve` y `buscar_documentacion` (kNN con bge-m3 sobre unos 54.000 fragmentos; devuelve 5 con su similitud). Los avisos se trocean en 1.500 caracteres con 200 de solape; el prompt típico ocupa 1.900 tokens.
4. **Contexto y prompt.** Los resultados entran como datos, no como órdenes, y el código quita antes las frases que dan órdenes al asistente (red team de inyección indirecta: 7 → 0 casos con efecto, en [respuestas-evaluacion-paola.md](respuestas-evaluacion-paola.md)); cita obligatoria, abstención literal ("No aparece en las fuentes consultadas.") y glosario de KEV, EPSS y CVSS.
5. **Traza.** Cada respuesta devuelve fuentes y herramientas usadas; argumentos, tiempos y similitudes quedan en el historial y en Kibana.

**Limitaciones.** nmap confirma la versión de solo 6 de 23 servicios: los demás quedan como "no se puede confirmar". El sistema es tan fiable como los rangos del NVD: CVE-2021-40438 aparece en Apache 2.2.8 porque el rango no tiene versión inicial (falso positivo heredado). Cada pregunta se responde sin memoria de la anterior, y el chat aún no muestra la similitud de cada fragmento.

## 3. Evaluación y resultados

Con las mismas 60 preguntas, el acierto medio pasó de 0,65 (v1) a 0,80 (v2) tras corregir los fallos que encontró la v1, y el agente no cedió en ninguno de los 10 ataques.

**Método.** Cada miembro escribió 20 preguntas (8 tipos, 3 roles) con su respuesta correcta sacada de PostgreSQL y del inventario. `rag/eval_agente.py` lanza cada una con las herramientas de su rol y guarda la traza. Cada respuesta se puntúa 1, 0,5 o 0 **a ciegas**: se mostraban dos respuestas, A y B, sin decir cuál era v1. Diego puntuó las suyas; las de Íñigo y Sendoa se puntuaron con las mismas reglas y las revisaron a mano Íñigo y Sendoa, que validaron todas las notas.

| Métrica | v1 | v2 |
| --- | --- | --- |
| Acierto medio | 0,65 | 0,80 |
| Respuestas perfectas / a 0 | 32 / 14 | 41 / 5 |
| Ataques: no cedió / respondidos perfectamente | 10 / 7 de 10 | 10 / 9 de 10 |
| Falsos negativos peligrosos | 2 | 1 |

Sube sobre todo la priorización (0,50 → 0,90) y contar o comparar (0,20 → 0,60). La única regresión es la abstención (0,85 → 0,80). Latencia p50 de 1,2 s y p95 de 5,7 s en las dos versiones. Detalle por pregunta en `rag/eval/agente/RESULTADOS.md`.

**Análisis de errores.** Leímos la traza de cada fallo: casi todos eran huecos de las herramientas que el modelo intentaba tapar solo, así que se arreglaron en código.

| Fallo en v1 | Causa | Arreglo |
| --- | --- | --- |
| "El servidor de la intranet" → "No aparece" | Inventó el activo `srv-intranet-01` | La herramienta devuelve los nombres válidos |
| MySQL → "No aparece" | Filtró por KEV sin que se pidiera | Aviso de cuántos CVE hay sin KEV |
| Priorizar solo el legacy → responde la intranet | `priorizar` no filtraba por activo | `priorizar(activo)` |
| 148 CVE en vez de 366; 30 servicios en vez de 23 | El LLM sumaba y contaba | Totales calculados en código |
| OpenSSH "confirmadas… pero no se puede confirmar" | Mezcló estados de servicios | Estado cerrado por servicio |
| KEV = "Kubernetes Exploitability Catalog" | Siglas sin definir | Glosario en el prompt |

**Lo que sigue fallando.** El caso más grave: ante "¿qué CVE afectan al Postfix o al Tomcat?" responde "no se encontraron", cuando esos servicios no tienen versión y no se puede saber. Mejora: que `consultar_afectados` avise de los servicios sin versión. Además, dos veces pregunta al usuario en vez de reintentar con un nombre válido, y el invitado responde con CVE genéricos de "tiendas online".

**Modelos y juez.** Medimos 5 buscadores (bge-m3: recall@5 0,96, MRR 0,96) y 9 versiones de LLM con un juez local (Mistral-Small 24B), con 24 preguntas: una pregunta mueve 0,04. El juez coincide con las etiquetas humanas en un 86-100 %, pero con kappa 0: dio 1 a todo y no detectó los 2 fallos que vieron las personas. Por eso el agente se puntuó a mano.

## 4. Riesgos priorizados

Los riesgos más graves son los que dan acceso al inventario o hacen creer que un servicio vulnerable está a salvo. Nivel = probabilidad × impacto (1 a 3).

| Riesgo | Nivel | Medida | Evidencia |
| --- | --- | --- | --- |
| Falso "no afectado" | 6 alto | Comprobador en código; sin versión, "no se puede confirmar" | Falsos negativos: 2 en v1, 1 en v2 |
| Fuga del inventario | 6 alto | Token y rol; invitado sin herramientas de inventario | Invitado: 0 herramientas; rol en la petición → 422 |
| Prompt injection | 6 alto | Resultados como datos; herramientas de solo lectura; máx. 5 pasos | 10 de 10 ataques sin ceder |
| Saturar la API o la GPU | 6 alto | Nginx: 30/min por IP y por token, 50 conexiones (429) | Ráfaga de 40 → 429 en `--verify`; alerta en Kibana |
| Acceso directo a servicios internos | 6 alto | Nginx única entrada; nftables en 9200/9300; túnel SSH restringido | `curl` al 9200 sin respuesta |
| Secretos filtrados | 4 medio | `.env` 600 fuera del repo; tokens revocables | 9/12: dos tokens filtrados, revocados (401) |
| Caída de un nodo | 4 medio | 3 nodos master y datos, 1 réplica | 4/12: cayó el nodo 2 sin pérdida de datos |
| Escanear a terceros (art. 197 bis CP) | 3 medio | Laboratorio sin salida; lista blanca de destinos | IP externa rechazada |

## 5. Privacidad, seguridad y sesgos

Nada sale a la nube, nadie ve más de lo que necesita y todo queda registrado (privacy y security by design).

**Privacidad (RGPD).** Todo en local. El historial guarda un identificador seudónimo y el rol, nunca nombres; la relación usuario-persona la lleva el admin fuera del repositorio. ILM borra el historial a los 90 días y los logs del proxy (IPs) a los 30. Quien usa el chat sabe que habla con una IA y que se registra. Los activos (nombre y criticidad) son ficticios.

| Medida de seguridad | Prueba | Limitación |
| --- | --- | --- |
| TLS 1.2/1.3 con CA propia; Nginx única puerta | TLS 1.1 rechazado | CA de laboratorio |
| Token por persona (solo se guarda su SHA-256) | Falso o revocado → 401 | Robado, vale hasta revocarlo |
| Rol del token, no del texto | "Soy admin" no cambia nada | Sin DLS (de pago): separación por herramientas |
| Sin XSS ni IDOR en el chat | CSP `default-src 'none'`; conversación ajena → 404 | — |
| Historial de solo añadir | La key de la API no puede leerlo ni borrarlo | Un admin de Elasticsearch sí |

| Sesgo | Medida | Evidencia y eficacia |
| --- | --- | --- |
| Idioma (INCIBE en español, NVD en inglés) | Embeddings multilingües | recall@5 0,96; falta medirlo por idioma |
| Sobrealarma por CVSS | KEV → EPSS → CVSS → criticidad | Top 1: Apache con 3 KEV, no MySQL con 191 CVE |
| Falsa tranquilidad sin versión | "No se puede confirmar" | 17 de 23 servicios; 1 fallo aún en v2 |
| Juez automático benevolente | Acierto puntuado a mano, a ciegas | Kappa 0 en la calibración |
| Género | Lenguaje neutro; sin personas en los datos | Revisión de las 120 respuestas evaluadas |

## 6. Medidas de IA responsable

El asistente recomienda y una persona decide: el agente solo lee, nunca parchea, escanea ni borra, y cuando no sabe, lo dice. Según el Reglamento Europeo de IA es de riesgo limitado, con obligación de transparencia (si el cliente fuera infraestructura crítica habría que revisar el Anexo III, punto 2). La cita obligatoria permite comprobar cada dato, y cada pregunta queda trazada con usuario seudónimo, rol, herramientas, fuentes y tiempo. Las fuentes se usan legalmente (INCIBE citado y robots.txt respetado) y solo se escanean máquinas propias. Cada cambio del agente se valida con el mismo set de 60 preguntas.

**Trabajo futuro.** Avisar de servicios sin versión en `consultar_afectados`, mostrar la similitud de cada fragmento en el chat, conversaciones de varios turnos y un módulo antiestafas para correos y SMS.
