# API keys de Elasticsearch

Ningún servicio entra en Elasticsearch con usuario y contraseña: cada uno tiene **su propia API key**, con un rol que le da solo lo que necesita y **caducidad de 60 días**. El listado completo está en [`api-keys.json`](api-keys.json) (13 keys activas a 12/12/2026), sacado con `GET /_security/api_key?active_only=true`. Esa llamada **nunca devuelve el secreto**: solo nombre, id, fechas, creador y permisos.

Los roles se crean con `infra/security/setup_security.sh` (ficheros en `infra/security/roles/`). Los secretos viven solo en las máquinas que los usan, en ficheros `.env` con permisos `600`, fuera del repositorio.

## Qué puede hacer cada key

| Key | Quién la usa | Puede | No puede | Caduca |
|---|---|---|---|---|
| `bmt-logstash` | Logstash (g4-lk) | Crear e indexar en `vigilante-cves`, `vigilante-cve-cpe` y los dos índices de INCIBE; **solo añadir** (`create_doc`) en `scraping-log-*` y `proxy-access-*`; `monitor` del clúster | Leer, borrar o reescribir los logs; tocar el historial | 2027-01-29 |
| `bmt-ingest` | Ingesta y fragmentos del RAG (g4-gpu) | Leer, crear e indexar en `vigilante-*`; **borrar solo en `vigilante-fragmentos`** (trozos sobrantes al recalcular) | Borrar en cualquier otro índice; gestionar el clúster | 2027-01-29 |
| `bmt-api-reader` | API del chat (g4-gpu) | **Solo leer** `vigilante-*` | Escribir o borrar nada | 2027-01-29 |
| `bmt-api-historial` | API del chat (g4-gpu) | **Solo añadir** (`create_doc`) en `vigilante-historial*` y `vigilante-conversaciones` | Leer, modificar o borrar el historial: la auditoría no se puede manipular desde la API | 2027-02-07 |
| `bmt-metricbeat-<máquina>` (5, una por máquina) | Metricbeat | Solo añadir en `metricbeat-*`; leer ILM y pipelines | Tocar los datos del proyecto | 2027-01-30 |
| `Alerting: …` (4) | Reglas de Kibana | Las crea Kibana sola con los permisos del usuario que creó la regla | — | No caducan |

## Ejemplos de uso

Cada servicio lee su key del `.env` como `ES_API_KEY_ENCODED` (el `id:secreto` en Base64) y la manda en la cabecera `Authorization`.

Lectura permitida con la key de la API (responde el número de CVE):

```bash
curl -s --cacert ~/bmt-secrets/es-certs/ca.crt \
  -H "Authorization: ApiKey $ES_API_KEY_ENCODED" \
  "https://192.168.136.222:9200/vigilante-cves/_count"
```

Escritura denegada con esa misma key (responde **403** `security_exception`):

```bash
curl -s --cacert ~/bmt-secrets/es-certs/ca.crt \
  -H "Authorization: ApiKey $ES_API_KEY_ENCODED" -H 'Content-Type: application/json' \
  -X POST "https://192.168.136.222:9200/vigilante-cves/_doc" -d '{"prueba": true}'
```

Con `bmt-api-historial`, leer el historial también da **403**: la API puede escribir la auditoría, pero no leerla ni borrarla (comprobado el 9/12).

## Revocar y rotar

Si una key se filtra, se invalida al momento (como administrador, en g4-lk) y se crea otra con `setup_security.sh`:

```bash
es() { curl -s --cacert ~/bmt-secrets/es-certs/ca.crt -K <(printf 'user = "elastic:%s"\n' "$(cat ~/bmt-secrets/elastic.pass)") -H 'Content-Type: application/json' "https://192.168.136.222:9200$1" "${@:2}"; }
es "/_security/api_key" -X DELETE -d '{"name": "bmt-api-reader"}'
```

Después se copia el secreto nuevo al `.env` del servicio y se reinicia. Al caducar (60 días) se repite el mismo proceso.

## Limitaciones que hemos visto

1. **Las reglas de alerta corren con los permisos de quien las creó.** Kibana crea una key `Alerting: …` por regla. Dos se crearon con `elastic` (superusuario), así que esas reglas tienen todos los permisos. Mejora: recrearlas con un usuario de rol limitado, como las de Diego, que van con su usuario `diego`.
2. **La separación por rol del chat no está en Elasticsearch.** `bmt-api-reader` lee todo `vigilante-*`; quién ve el inventario lo decide la API, dando o no herramientas al agente según el rol del token. La seguridad a nivel de documento o de campo (DLS/FLS) es de pago, así que separamos por índices y por herramientas.
3. **Lectura amplia de la ingesta.** `bmt-ingest` puede crear índices `vigilante-*` nuevos porque la carga inicial los crea; en un sistema estable bastaría con escribir en los existentes.
