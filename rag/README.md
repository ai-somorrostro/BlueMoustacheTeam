# rag · fragmentos y embeddings para el asistente

`fragmentos.py` prepara lo que el agente RAG buscará por significado: lee CVE y avisos de INCIBE de Elasticsearch, los
trocea, calcula el embedding de cada trozo con `bmt-embed` (BAAI/bge-m3 en vLLM, 1024 dimensiones) y los guarda en
`vigilante-fragmentos` (`dense_vector`, similitud coseno).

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
