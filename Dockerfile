# Imagen de la API del Vigilante (FastAPI + agente RAG). Lee las dependencias de los requirements.txt
# del repo (versiones fijadas). No lleva secretos: se montan en tiempo de ejecución (docker-compose.yml).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PYTHONPATH=/app

WORKDIR /app
COPY api/requirements.txt api/requirements.txt
COPY rag/requirements.txt rag/requirements.txt
COPY postgres/requirements.txt postgres/requirements.txt
RUN pip install -r api/requirements.txt -r rag/requirements.txt -r postgres/requirements.txt

COPY api/ api/
COPY rag/ rag/
COPY postgres/ postgres/
COPY mensajeria/ mensajeria/
COPY infra/elasticsearch/templates/ infra/elasticsearch/templates/
COPY infra/postgres/sql/ infra/postgres/sql/

# Usuario sin privilegios: los secretos se leen de ~/bmt-secrets, que se monta en solo lectura
RUN useradd --create-home --uid 10001 bmt
USER bmt

EXPOSE 8080
CMD ["uvicorn", "--factory", "api.main:app_produccion", "--host", "0.0.0.0", "--port", "8080", \
     "--root-path", "/api", "--no-server-header", "--limit-concurrency", "20"]
