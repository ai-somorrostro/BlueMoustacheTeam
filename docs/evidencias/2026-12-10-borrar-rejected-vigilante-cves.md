# Borrado de CVE Rejected de `vigilante-cves` — evidencia

- **Fecha:** 2026-12-10
- **Herramienta:** Kibana Dev Tools (g4-lk)
- **Usuario:** diego
- **Índice:** `vigilante-cves`
- **Consulta:** `{"query": {"term": {"estado": "Rejected"}}}`

## 1. Conteo antes de borrar

```json
{
  "count": 18854,
  "_shards": {
    "total": 1,
    "successful": 1,
    "skipped": 0,
    "failed": 0
  }
}
```

## 2. Borrado

```http
POST vigilante-cves/_delete_by_query?conflicts=proceed
{
  "query": {
    "term": {
      "estado": "Rejected"
    }
  }
}
```

Respuesta:

```json
{
  "statusCode": 504,
  "error": "Gateway Time-out",
  "message": "Elasticsearch did not respond within 30 seconds. Kibana stopped waiting, but Elasticsearch may still be processing the request, so check its status before retrying. On self-managed Kibana, increase elasticsearch.requestTimeout to wait longer."
}
```

El 504 fue solo Kibana cortando la espera a los 30 segundos. No se reintentó el borrado.

## 3. Conteo después de borrar

```json
{
  "count": 0,
  "_shards": {
    "total": 1,
    "successful": 1,
    "skipped": 0,
    "failed": 0
  }
}
```

## Interpretación

Elasticsearch siguió borrando por detrás tras el 504. El conteo posterior a 0 confirma que se borraron los **18.854** CVE con `estado: Rejected` de `vigilante-cves`.
