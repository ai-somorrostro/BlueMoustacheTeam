# infra/security · Usuarios, roles y API keys de Elasticsearch

Script idempotente que deja el control de acceso del clúster `bmt-vigilante` en un estado conocido,
aplicando el **principio de mínimo privilegio**: cada persona y cada servicio solo puede hacer lo que necesita.

## Modelo de acceso

| Identidad | Tipo | Rol | Puede | No puede |
|---|---|---|---|---|
| `elastic` | superusuario | `superuser` | todo | se usa solo para emergencias y para este script |
| `inigo` | usuario personal | `bmt_admin` + `kibana_admin` + `monitoring_user` | administrar el clúster, índices del proyecto y Kibana; ver Stack Monitoring | gestionar seguridad (`manage_security`) |
| `diego`, `sendoa` | usuarios personales | `bmt_developer`, `monitoring_user` | gestionar `vigilante-*`, plantillas, leer logs (`scraping-log-*`, `proxy-access-*`) y métricas, Kibana (espacio default); ver Stack Monitoring (`monitoring_user`, rol integrado de Elastic: lectura de `.monitoring-*`) | tocar seguridad ni otros índices |
| `bmt-logstash` | API key | `bmt_logstash_writer` | indexar en `vigilante-cves`, `vigilante-cve-cpe`, `vigilante-incibe-avisos` y `vigilante-incibe-vulnerabilidades`; añadir logs a `scraping-log-*` y `proxy-access-*` | leer, borrar, reescribir logs, tocar `vigilante-fragmentos` o `vigilante-historial`, gestionar plantillas |
| `bmt-api-reader` | API key | `bmt_api_reader` | leer `vigilante-*` | escribir, borrar, leer logs |
| `bmt-api-historial` | API key | `bmt_api_historial` | añadir documentos (`create_doc`) a `vigilante-historial` | leer, reescribir o borrar el historial, tocar cualquier otro índice |
| `bmt-ingest` | API key | `bmt_ingest_writer` | leer, crear índices e indexar en `vigilante-*` | borrar documentos o índices, cambiar mappings |
| `bmt-metricbeat-<máquina>` | API key (una por máquina, 5) | `bmt_metricbeat_writer` | añadir métricas a `metricbeat-*` y, en los nodos ES, a `.monitoring-es-*` para Stack Monitoring; leer estadísticas del clúster y de los índices (`monitor`) | leer documentos, borrar, gestionar plantillas/ILM/dashboards |
| `kibana_system` | usuario reservado | `kibana_system` | conexión Kibana → ES | (gestionado por `infra/kibana`) |

Decisiones:
- **Usuarios personales** para tener trazabilidad (quién hizo qué) y dejar de compartir `elastic`.
- **API keys para servicios**, no contraseñas: se revocan sin afectar a nadie, caducan (60 días por defecto) y sus privilegios se definen en el propio JSON del rol.
- **El agente RAG solo lee**: aunque el LLM sufriera una prompt injection a través de un aviso scrapeado, la API key no permite modificar ni borrar datos.
- **El historial lo escribe otra key, solo en modo append**: la API guarda cada pregunta con `bmt-api-historial` (`create_doc` en `vigilante-historial` y nada más). El agente sigue usando `bmt-api-reader`, que no escribe en ningún sitio, y el historial no se puede reescribir ni borrar desde la API (sirve de auditoría; lo borra ILM a los 90 días).
- **Logs solo en modo append** (`create_doc`): Logstash puede añadir logs pero no reescribirlos ni borrarlos. Por eso los pipelines de logs usan `action => "create"`: con `action => "index"` Elasticsearch exige el permiso `index` aunque no haya `_id` y responde 403 (lo detectó Diego en la carga de prueba del 3/12).
- **Logstash por índice exacto, no por patrón**: solo puede escribir en los 4 índices de datos que carga. `vigilante-fragmentos` (embeddings) y `vigilante-historial` (consultas al asistente) quedan fuera aunque empiecen por `vigilante-`. Lo necesita `index` (y no solo `create_doc`) porque los CVE e INCIBE se actualizan con `document_id` y `version_type => external_gte`.
- `inigo` no tiene `manage_security`: los cambios de seguridad pasan por este script (revisado por PR), no por clics en Kibana.
- Datos mínimos: los usuarios solo llevan nombre de pila, sin correo.

Convención de índices: datos del vigilante en `vigilante-*` (`vigilante-cves`, `vigilante-cve-cpe`,
`vigilante-incibe-avisos`, `vigilante-incibe-vulnerabilidades`, `vigilante-fragmentos`, `vigilante-historial`),
logs en índices diarios `scraping-log-AAAA.MM.dd` y `proxy-access-AAAA.MM.dd` (plantillas e ILM en
`infra/elasticsearch/templates`, PR #13) y métricas en `metricbeat-*`. Cambiar la convención implica editar `roles/*.json`.
La convención anterior de data streams `logs-*-bmt` se retiró el 2/12/2026; una comprobación asegura que Logstash ya no puede escribir ahí.

## Ficheros

```
infra/security/
├── setup_security.sh        script idempotente
├── roles/*.json             un fichero por rol (el nombre del fichero es el nombre del rol)
└── README.md
```

## Uso

Se lanza en g4-lk como `g4`, sin sudo, desde `~/bmt-infra/security`. Usa `~/bmt-secrets/elastic.pass`
y la CA de `~/bmt-secrets/es-certs/ca.crt`. Requiere `curl`, `jq` y `openssl`.

```bash
bash setup_security.sh                          # aplicar todo y verificar
bash setup_security.sh --verify                 # solo verificar privilegios de las API keys
bash setup_security.sh --rotate-keys            # invalidar y regenerar las API keys
bash setup_security.sh --reset-password diego   # nueva contraseña inicial para un usuario
bash setup_security.sh --rotate-elastic         # rotar la contraseña de elastic
```

Qué hace en cada ejecución:
1. Crea o actualiza todos los roles de `roles/`.
2. Crea los usuarios personales que falten con contraseña aleatoria; a los existentes solo les actualiza roles.
   Si un usuario ya cambió su contraseña inicial, borra el fichero `*.initial.pass`.
3. Crea las API keys que falten; a las existentes les actualiza los privilegios desde el JSON sin cambiar el secreto.
4. Verifica con `_has_privileges` (sin escribir datos) que cada API key tiene lo que debe y **no** tiene lo que no debe.

## Secretos (nunca en Git ni en chats)

| Fichero en g4-lk | Contenido |
|---|---|
| `~/bmt-secrets/users/<usuario>.initial.pass` | contraseña inicial; el usuario la cambia en Kibana (avatar → Edit profile) |
| `~/bmt-secrets/apikeys/<key>.env` | `ES_API_KEY_ID`, `ES_API_KEY` (id:clave, para Logstash) y `ES_API_KEY_ENCODED` (cliente Python) |

Permisos 700 en las carpetas y 600 en los ficheros. Las credenciales nunca se pasan por la línea de comandos
(no aparecen en `ps`): curl las lee de un fichero temporal con `-K` y los cuerpos JSON van por stdin.

## Uso de las API keys en los servicios

Logstash (keystore, nunca en el `.conf`):
```
output {
  elasticsearch {
    hosts    => ["https://192.168.136.208:9200", "https://192.168.136.191:9200", "https://192.168.136.222:9200"]
    api_key  => "${ES_API_KEY}"
    ssl_certificate_authorities => ["/etc/logstash/certs/ca.crt"]
    manage_template => false
  }
}
```

Python (API / Prefect), con la clave en `.env`:
```python
from elasticsearch import Elasticsearch
es = Elasticsearch(
    ["https://192.168.136.208:9200", "https://192.168.136.191:9200", "https://192.168.136.222:9200"],
    api_key=os.environ["ES_API_KEY_ENCODED"],
    ca_certs="certs/ca.crt",
)
```

Si un servicio recibe un 403, el error indica el privilegio que falta: se añade al JSON del rol por PR
y se relanza el script (las keys existentes se actualizan solas).
