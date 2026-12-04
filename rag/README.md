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
- **Robustez** (revisión de Sendoa): reintenta si ES responde 429/502/503/504, la cabecera se acota a 300 caracteres y no escribe `None` si falta la gravedad.

## Uso (en g4-gpu)

```bash
python3 -m venv ~/venv-rag && ~/venv-rag/bin/pip install -q -r rag/requirements.txt
~/venv-rag/bin/python -m pytest -q rag/tests          # pruebas sin red
~/venv-rag/bin/python -m rag.fragmentos --prueba      # 3 docs por fuente: enseña los fragmentos, no escribe
~/venv-rag/bin/python -m rag.fragmentos               # carga normal
~/venv-rag/bin/python -m rag.buscar "¿hay vulnerabilidades críticas en routers D-Link?"   # búsqueda kNN de prueba
```

Autor: Íñigo Guzmán.
