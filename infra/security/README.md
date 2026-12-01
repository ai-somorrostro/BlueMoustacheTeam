# infra/security · Usuarios, roles y API keys de Elasticsearch

Script idempotente que deja el control de acceso del clúster `bmt-vigilante` en un estado conocido,
aplicando el **principio de mínimo privilegio**: cada persona y cada servicio solo puede hacer lo que necesita.

## Modelo de acceso

| Identidad | Tipo | Rol | Puede | No puede |
|---|---|---|---|---|
| `elastic` | superusuario | `superuser` | todo | se usa solo para emergencias y para este script |
| `inigo` | usuario personal | `bmt_admin` + `kibana_admin` | administrar el clúster, índices del proyecto y Kibana | gestionar seguridad (`manage_security`) |
| `diego`, `sendoa` | usuarios personales | `bmt_developer` | gestionar `vigilante-*`, plantillas, leer logs y métricas, Kibana (espacio default) | tocar seguridad ni otros índices |
| `bmt-logstash` | API key | `bmt_logstash_writer` | indexar en `vigilante-*`, añadir logs a `logs-*-bmt` | leer, borrar, gestionar plantillas |
| `bmt-api-reader` | API key | `bmt_api_reader` | leer `vigilante-*` | escribir, borrar, leer logs |
| `bmt-ingest` | API key | `bmt_ingest_writer` | leer, crear índices e indexar en `vigilante-*` | borrar documentos o índices, cambiar mappings |
| `bmt-metricbeat-<máquina>` | API key (una por máquina, 5) | `bmt_metricbeat_writer` | añadir métricas a `metricbeat-*`, leer stats del nodo (`monitor`) | leer documentos, borrar, gestionar plantillas/ILM/dashboards |
| `kibana_system` | usuario reservado | `kibana_system` | conexión Kibana → ES | (gestionado por `infra/kibana`) |

Decisiones:
- **Usuarios personales** para tener trazabilidad (quién hizo qué) y dejar de compartir `elastic`.
- **API keys para servicios**, no contraseñas: se revocan sin afectar a nadie, caducan (60 días por defecto) y sus privilegios se definen en el propio JSON del rol.
- **El agente RAG solo lee**: aunque el LLM sufriera una prompt injection a través de un aviso scrapeado, la API key no permite modificar ni borrar datos.
- **Logs solo en modo append** (`create_doc`): Logstash puede añadir logs pero no reescribirlos ni borrarlos.
- `inigo` no tiene `manage_security`: los cambios de seguridad pasan por este script (revisado por PR), no por clics en Kibana.
- Datos mínimos: los usuarios solo llevan nombre de pila, sin correo.

Convención de índices: datos del vigilante en `vigilante-*` (p. ej. `vigilante-cves`, `vigilante-avisos`,
`vigilante-inventario`), logs en data streams `logs-<dataset>-bmt` (p. ej. `logs-nginx.access-bmt`)
y métricas en `metricbeat-*`. Cambiar la convención implica editar `roles/*.json`.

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
