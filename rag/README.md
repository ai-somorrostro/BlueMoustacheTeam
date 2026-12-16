# rag · fragmentos y embeddings para el asistente

`fragmentos.py` prepara lo que el agente RAG buscará por significado: lee CVE y avisos de INCIBE de Elasticsearch, los
trocea, calcula el embedding de cada trozo con `bmt-embed` (BAAI/bge-m3 en vLLM, 1024 dimensiones) y los guarda en
`vigilante-fragmentos` (`dense_vector`, similitud coseno).

El agente también puede consultar verificaciones guardadas de Log4Shell. La ejecución está restringida a una suite
fija de dos perfiles y a `CVE-2021-44228`; requiere autorización `admin`, usa el servicio ejecutor autenticado y
persiste los resultados en PostgreSQL. La herramienta de consulta es de solo lectura y devuelve ambos perfiles de
la suite más reciente. El agente no recibe shell, opciones Docker ni argumentos de red.

## Decisiones (en corto)

- **Qué se vectoriza:** todo INCIBE (avisos y vulnerabilidades) y una **selección de CVE**: los de CISA KEV, los
  publicados en los últimos 2 años, los que tienen ficha en INCIBE y los del inventario (`--cves-extra`). Vectorizar los
  416.625 CVE no compensa en nodos de 4 GB, y la pregunta "¿estoy afectado por CVE-X?" se resuelve buscando por ID, sin
  vectores. `--cves todos` existe para la muestra o si sobra memoria.
- **Troceado:** un CVE es un solo fragmento (descripciones cortas). Los avisos (24 a 4.420 caracteres, mediana 1.732) se
  parten en trozos de hasta 1.500 caracteres con 200 de solape, cortando en fin de párrafo o de frase. Cada trozo lleva
  delante su cabecera (CVE o título del aviso) para no perder de qué habla.
- **Texto del CVE:** ID, gravedad CVSS (la versión más nueva), gravedad INCIBE, descripción (en español si la hay), CWE,
  si está en KEV (acción y fecha límite) y EPSS. bge-m3 es multilingüe: una pregunta en español encuentra textos en inglés.
- **Idempotente:** `_id = fuente:id:n`; relanzarlo sobrescribe.
- **Seguridad:** API key `bmt-ingest` (lee y escribe `vigilante-*`, no borra), CA del equipo, secretos fuera del repo
  (`~/bmt-secrets/es-ingest.env`, `~/bmt-secrets/vllm.env`). Corre en g4-gpu porque `bmt-embed` solo escucha en
  `127.0.0.1`.
- **Sin saturar ES:** lee primero todos los documentos (un scroll abierto mientras se escribe caduca) y hace una pausa de 1 s tras cada lote (`--pausa`). Motivo: el 4/12, escribir 165.201 vectores sin pausa saturó el disco de los nodos y g4-es-node-2 salió del clúster (siguió funcionando con 2 nodos y réplicas). Para cargas grandes, además, se prepara el índice desde g4-lk con `elastic`: sin réplica ni refresco durante la carga, y se restauran al acabar.
- **Trozos sobrantes:** si un documento pasa a tener menos trozos (un aviso de 3 a 2), se borran los que sobran con `_delete_by_query` (revisión de Diego). Para eso la key `bmt-ingest` tiene el privilegio `delete` **solo en `vigilante-fragmentos`** (índice derivado que se puede regenerar), nunca en los índices de datos ni `delete_index`.
- **CVE de cada aviso:** se buscan también en el texto (descripción, detalle, solución, recursos afectados), no solo en los campos estructurados; así un aviso queda enlazado con sus CVE aunque INCIBE solo los nombre en el texto.
- **Sin CVE rechazados:** los CVE con estado `Rejected` (retirados por su autor) nunca se vectorizan, y cada carga de CVE borra antes los fragmentos de los que ya estaban cargados o que el NVD ha rechazado después (revisión de Diego: el 9/12 había 1.178 en `vigilante-fragmentos`). Solo se borran fragmentos de fuente `cves`; los avisos de INCIBE que citen uno se quedan. Para purgar sin vectorizar nada: `--purgar-rechazados`.
- **Robustez** (revisión de Sendoa): reintenta si ES responde 429/502/503/504, la cabecera se acota a 300 caracteres y no escribe `None` si falta la gravedad.

## Uso (en g4-gpu)

```bash
python3 -m venv ~/venv-rag && ~/venv-rag/bin/pip install -q -r rag/requirements.txt
~/venv-rag/bin/python -m pytest -q rag/tests          # pruebas sin red
~/venv-rag/bin/python -m rag.fragmentos --prueba      # 3 docs por fuente: enseña los fragmentos, no escribe
~/venv-rag/bin/python -m rag.fragmentos               # carga normal
~/venv-rag/bin/python -m rag.fragmentos --purgar-rechazados   # solo borra fragmentos de CVE Rejected
~/venv-rag/bin/python -m rag.buscar "¿hay vulnerabilidades críticas en routers D-Link?"   # búsqueda kNN de prueba
```

Autor: Íñigo Guzmán.

## Benchmark (método del repo del profesor)

`benchmark.py` sigue el esquema de `ai-somorrostro/reto_1_1-2627-Rag-Modal-Multimodal-OCR`: un set de preguntas fijo,
las mismas métricas (`recall@5`, `recall@10`, `MRR@10`, latencia p50/p95, recall@5 por tipo) y una fila por versión en
`rag/eval/results.csv`. Todo en memoria en g4-gpu: **no escribe en Elasticsearch**.

- **Corpus** (`~/bmt-data/eval/corpus.jsonl`, fuera de Git): INCIBE completo + CVE de KEV + los 2.000 CVE más recientes.
- **Preguntas** (`rag/eval/preguntas.jsonl`): una por documento elegido al azar (semilla 42), generadas por el LLM local
  y revisadas a mano (`revisar_manual: false` cuando están bien). La respuesta correcta es el documento (`fuente:id`).
- **Versiones:** V0 denso bge-m3 · V2 BM25 (bm25s, stemmer y stopwords en español) · V3 híbrido BM25 + denso con RRF
  (k=60) · E1/E2 denso con otros modelos de embeddings (Qwen3-Embedding-0.6B, multilingual-e5-large-instruct).

```bash
~/venv-rag/bin/python -m rag.benchmark corpus
~/venv-rag/bin/python -m rag.benchmark preguntas
~/venv-rag/bin/python -m rag.benchmark evaluar --version V0 --tecnica denso --solo-revisadas
~/venv-rag/bin/python -m rag.benchmark evaluar --version V2 --tecnica bm25 --solo-revisadas
~/venv-rag/bin/python -m rag.benchmark evaluar --version V3 --tecnica hibrido --solo-revisadas
```

### Resultados del 4/12 (24 preguntas revisadas, corpus de 4.240 fragmentos)

| Versión | Técnica | Modelo | recall@5 | MRR@10 | Vectorizar el corpus |
|---|---|---|---|---|---|
| **V0** | **denso** | **bge-m3** | **0,96** | **0,96** | **488 fragmentos/s** |
| V2 | BM25 | — | 0,83 | 0,77 | — |
| V3 | híbrido RRF | bge-m3 | 0,96 | 0,91 | — |
| E1 | denso | Qwen3-Embedding-0.6B | 0,96 | 0,91 | 357 fragmentos/s |
| E2 | denso | multilingual-e5-large-instruct | 0,79 | 0,75 | 427 fragmentos/s |

**Decisión: búsqueda densa con bge-m3.** Es el mejor en las tres métricas. BM25 falla cuando la pregunta está en
español y el texto en inglés (recall@5 de 0,4 en vulnerabilidades), y por eso el híbrido no mejora al denso: solo baja el
MRR. e5 recorta los textos a 512 tokens y es el peor. 6 de las 30 preguntas generadas se descartaron en la revisión
manual (demasiado genéricas o repetidas, motivo en `preguntas.jsonl`). La q01 (dos CVE del kernel Linux casi iguales)
falla con todos los modelos. Matiz: las preguntas las generó un LLM a partir de los textos, lo que favorece un poco la
búsqueda densa; el set grande del Vi 11 llevará preguntas escritas a mano.

`--solo-revisadas` usa solo las 24 preguntas válidas (las filas de `results.csv`). Los vectores del corpus se guardan en
caché con una huella de su contenido: si se regenera el corpus se recalculan solos (`--recalcular` para forzarlo).
Mejoras de la revisión de Sendoa (PR #24). Los modelos candidatos se sirvieron temporalmente con vLLM en `127.0.0.1:8002` (8 % de la GPU, misma API key, sin
internet) y se pararon al acabar.

## Benchmark de LLM generadores (6/12)

`benchmark_llm.py` compara el LLM que redacta la respuesta con el mismo método del profesor (`rag_lab/judge.py`):
mismas 24 preguntas y **mismo contexto para todos** (los 5 mejores fragmentos de bge-m3), y un **LLM juez** que vota
sí/no con razonamiento en tres criterios (fidelidad, relevancia de la respuesta y relevancia del contexto). Los prompts y
el esquema JSON del juez son los del profesor, sin cambios.

- **Candidatos (6 modelos, 9 versiones):** tres de ~8B de familias distintas (Qwen3-8B de Alibaba, el de producción;
  Granite-4.1-8B de IBM; Foundation-Sec-8B-Instruct de Cisco, especializado en ciberseguridad, más su versión Reasoning)
  y dos pequeños para ver si el tamaño importa (Qwen3-4B-Instruct-2507 y Phi-4-mini-instruct de Microsoft). Los tres
  primeros en **bf16** y **FP8**; como FP8 no perdía calidad, los nuevos solo en FP8 (`--quantization fp8` /
  `fp8_per_tensor` de vLLM, cuantización al vuelo, sin descargar otro modelo). Todos con licencia abierta (Apache 2.0 o
  MIT) y sin acceso restringido; Mistral se deja fuera porque es la familia del juez. Todos con `--max-model-len 8192` y
  1.024 tokens de salida (3.072 en Reasoning, que piensa antes de responder; su `<think>` se quita antes de juzgar).
- **Juez:** Mistral-Small-3.2-24B-Instruct-2506 en FP8 (RedHatAI, Apache 2.0). Más grande que los evaluados y de **otra
  familia** (ni Qwen ni Llama), para que no prefiera las respuestas "de los suyos".
- **Todo local** en g4-gpu, con `vllm@llm` parado durante la prueba.

```bash
~/venv-rag/bin/python -m rag.benchmark_llm generar --version L2 --etiqueta "Qwen3-8B fp8" --modelo cand-llm --url http://127.0.0.1:8003/v1 --vram-gb 8.8 --max-tokens 1024
~/venv-rag/bin/python -m rag.benchmark_llm juzgar --version L2      # juez en 127.0.0.1:8004
~/venv-rag/bin/python -m rag.benchmark_llm resumen                  # rag/eval/results_llm.csv
~/venv-rag/bin/python -m rag.benchmark_llm calibracion              # plantilla de etiquetas humanas / kappa
```

### Resultados (24 preguntas, juez Mistral-Small-3.2-24B FP8)

| Versión | Modelo | Fidelidad | Rel. respuesta | Rel. contexto | Latencia p50 | tokens/s | VRAM pesos |
|---|---|---|---|---|---|---|---|
| L1 | Qwen3-8B bf16 | 0,92 | 1,00 | 0,96 | 1.010 ms | 73,6 | 15,27 GiB |
| **L2** | **Qwen3-8B fp8** | **0,92** | **1,00** | **0,96** | **794 ms** | **96,0** | **8,8 GiB** |
| L3 | Foundation-Sec-8B-Instruct bf16 | 0,92 | 1,00 | 0,96 | 1.668 ms | 72,8 | 15,01 GiB |
| L4 | Foundation-Sec-8B-Instruct fp8 | 1,00 | 1,00 | 0,96 | 1.123 ms | 106,1 | 8,5 GiB |
| L5 | Foundation-Sec-8B-Reasoning bf16 | 0,88 | 1,00 | 0,96 | 5.549 ms | 75,2 | 15,01 GiB |
| L6 | Foundation-Sec-8B-Reasoning fp8 | 0,88 | 1,00 | 0,96 | 3.732 ms | 114,5 | 8,5 GiB |
| L7 | Granite-4.1-8B fp8 | 0,96 | 1,00 | 0,96 | 2.333 ms | 99,2 | 8,22 GiB |
| L8 | Qwen3-4B-Instruct-2507 fp8 | 0,88 | 1,00 | 0,96 | 641 ms | 150,7 | 4,43 GiB |
| L9 | Phi-4-mini-instruct fp8 | 0,83 | 0,96 | 0,96 | 358 ms | 139,0 | 4,21 GiB |

| Modelo | Invenciones reales (revisión manual) | Herramientas (buscar_cve) | Tokens por respuesta |
|---|---|---|---|
| **Qwen3-8B (bf16 y fp8)** | **0** | **2/2** | ~75 |
| Foundation-Sec-8B-Instruct | 1-2 | 0/2 | ~80 |
| Foundation-Sec-8B-Reasoning | 2-3 | — | ~270 |
| Granite-4.1-8B | 1 (se equivoca de CVE: CVE-2026-1367 por CVE-2026-136716) | 2/2 | 260 |
| Qwen3-4B-Instruct-2507 | ~1 | 2/2 | 129 |
| Phi-4-mini-instruct | 3-4 (dice "no" cuando el contexto dice que sí; XSS como "redirección") | 0/2 | 64 |

**Cómo leerlo:**
- Con 24 preguntas, cada fallo vale 0,04: las diferencias de fidelidad (0,88-1,00) son de 1 a 3 preguntas. Con una
  muestra tan pequeña y sin análisis estadístico (haría falta un análisis pareado con intervalos de confianza o más
  preguntas), **estos números no permiten concluir** que un modelo sea más fiel que otro; por eso la decisión se apoya
  también en la revisión manual de invenciones y en el uso de herramientas (revisión de Diego). Relevancia de la
  respuesta = 1,00 en todos es un techo (preguntas generadas a partir de los textos); el set del Vi 11, escrito a mano,
  lo romperá. Relevancia del contexto igual en los 6 es lo esperable, porque todos reciben el mismo contexto: solo
  sirve de control de consistencia del juez entre ejecuciones, no demuestra que el juez acierte; eso lo medirá la
  calibración con etiquetas humanas (revisión de Diego).
- **Revisión manual de los "no fiel":** unos 6 son errores del juez, que castiga **omisiones** ("no menciona el CVSS",
  "no lista todos los modelos") aunque la definición de fidelidad solo pide que lo dicho esté en el contexto, y un caso
  donde niega que CWE-79 sea XSS. Las invenciones reales son de Foundation-Sec: "ejecutar código arbitrario" que no está
  en el contexto (L3 q18), CVSS de otro CVE (L5 q15), "autenticados" en vez de "no autenticados" (L6 q29). **Qwen3-8B
  no tiene ninguna invención real ni en bf16 ni en FP8.** Ese sesgo del juez es lo que mide la calibración con
  etiquetas humanas (`rag/eval/etiquetas_humanas.csv`, kappa de Cohen).
- **FP8:** -43 % de VRAM y más rápido en los tres modelos, sin pérdida de calidad observada en este set (misma advertencia de tamaño de muestra).
- **Tamaño:** los de ~4B (Qwen3-4B, Phi-4-mini) ocupan la mitad (~4,4 GiB) y son más rápidos, pero inventan más; Phi-4-mini
  además no usa herramientas. Granite-4.1-8B es la alternativa más seria (usa herramientas), pero escribe respuestas muy
  largas (2,3 s de mediana) y confundió un identificador de CVE.
- **Reasoning:** 3-5 veces más lento sin ganar fidelidad. Descartado.
- **Tool calling** (el agente lo necesita): con una herramienta `buscar_cve`, Foundation-Sec-8B-Instruct y Phi-4-mini
  **0/2** (responden de memoria, con riesgo de inventar CVE recientes); Qwen3-8B, Granite-4.1-8B y Qwen3-4B **2/2**
  (piden la herramienta con el ID exacto).

**Decisión: Qwen3-8B en FP8 para producción**, el único sin invenciones reales que además usa herramientas y responde
en menos de un segundo (`infra/vllm/instancias/llm.env`: `--quantization fp8_per_tensor`, el nombre
nuevo de `fp8` en vLLM 0.34, y `VLLM_GPU_UTIL` de 0,70 a 0,45). El modelo especializado en ciberseguridad empata en
fidelidad, pero no usa herramientas y es el que inventa; Qwen3-8B FP8 ocupa la mitad que en bf16 y es nativo en español
con 16K de contexto.

**Detalles técnicos:** el juez FP8 pre-cuantizado compila un kernel con NVRTC en la A800 (Ampere) y hay que pasarle
`LD_LIBRARY_PATH` a `site-packages/nvidia/cu13/lib` del venv de vLLM; con su tokenizer Mistral no se puede enviar
`chat_template_kwargs` (por eso `chat(sin_thinking=False)` para el juez).
