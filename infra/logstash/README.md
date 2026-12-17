# Elasticsearch y Logstash · Vigilante

Configuración de Elasticsearch y Logstash 9.5.5 para cargar CVE e INCIBE,
recibir actualizaciones de Kafka e indexar los logs de scraping y del proxy.
El despliegue es nativo con systemd; no usa Docker. Los datos se validan con
los contratos de [ingesta](../../ingesta/contrato-salida.md) y
[CVE](../../ingesta/cve/contrato-salida-cve.md).

## Índices y plantillas

Todas las plantillas tienen `dynamic: strict`, un shard primario y una réplica.
Los analizadores `english` y `spanish` se aplican a los textos correspondientes;
los identificadores CVE usan un normalizer que los guarda en mayúsculas.

| Template | Índice(s) | Mapping y retención |
|---|---|---|
| `vigilante-cves` | `vigilante-cves` | CVE unificado: CVSS como `float`, vectores/gravedad como `keyword`, métricas enriquecidas como `flattened`, CWE y KEV/EPSS, referencias `nested`, fechas. Descripción inglesa y subcampo español. Sin rollover. |
| `vigilante-incibe` | `vigilante-incibe-avisos`, `vigilante-incibe-vulnerabilidades` | Contrato JSONL de INCIBE; CVE y referencias `nested`, métricas CVSS `flattened`, textos en español, flags `tiene_*`, `hash` y `scraped_at`. Sin rollover. |
| `vigilante-cve-cpe` | `vigilante-cve-cpe` | Un documento por rango CPE. Mantiene `criteria`, `config_idx`, `node_id` y flags; fabricante/producto son `keyword` y versiones/rangos usan `version`. Sin rollover. |
| `vigilante-fragmentos` | `vigilante-fragmentos` | Texto y metadatos de RAG; `embedding` de 1024 dimensiones con `cosine` para BAAI/bge-m3. Lo escribe el proceso de embeddings, no Logstash. |
| `scraping-log` | `scraping-log-AAAA.MM.dd` | Logs clave=valor con `evento`, `run_id`, `fuente`, recuentos, rechazos y duración. ILM borra a los 30 días; sin rollover. |
| `proxy-access` | `proxy-access-AAAA.MM.dd` | Accesos Nginx con `ip`, ruta, método, código, bytes, tiempo y usuario. ILM borra a los 30 días; sin rollover. |
| `vigilante-historial` | `vigilante-historial-000001` y siguientes | Alias de escritura `vigilante-historial`; rollover al alcanzar 10 GB por shard primario o 7 días y borrado a los 90 días. |

Las políticas ILM son `bmt-scraping-log-delete-30d`,
`bmt-proxy-access-delete-30d` y `bmt-vigilante-historial-rollover-90d`.
`apply_templates.sh` las instala, aplica las siete plantillas y crea el índice
inicial con alias de escritura para el historial. No habilita rollover para CVE,
CPE, INCIBE ni los índices diarios.

El esquema de `vigilante-historial` es provisional hasta que la API del chatbot
publique su contrato definitivo; no enviar campos fuera del mapping estricto.

### Aplicar las plantillas

En g4-logstash-kibana, desde la copia del repositorio, como `g4`:

```bash
cd ~/bmt-infra/elasticsearch/templates
bash apply_templates.sh
bash apply_templates.sh --verify
```

La aplicación de templates y políticas necesita credenciales administrativas
guardadas fuera del repositorio (`~/bmt-secrets/elastic.pass`) y la CA
(`~/bmt-secrets/es-certs/ca.crt`), además de `curl` y `jq` instalados en el
host. La API key de Logstash no puede administrar templates ni ILM.

## Exportación y carga inicial

Logstash no lee Parquet. En la máquina que tiene los Parquet procesados, desde
la raíz del repositorio y con Polars instalado:

```bash
python3 infra/logstash/export_processed_jsonl.py
```

El exportador hace streaming de `data/processed/cves.parquet` y
`data/processed/cve_cpe.parquet` a `data/logstash-import/cves.jsonl` y
`data/logstash-import/cve_cpe.jsonl`. Desglosa CPE 2.3 respetando los dos puntos
escapados y conserva también el `criteria` original. No limpia ni completa datos.

Copia además, sin transformarlos, estos JSONL de INCIBE:

- `data/clean/incibe_avisos.jsonl` → `incibe_avisos.jsonl`
- `data/clean/incibe_vulnerabilidades.jsonl` → `incibe_vulnerabilidades.jsonl`

Transfiere los cuatro ficheros a `${IMPORT_DIR}` en g4-logstash-kibana
(por defecto `/var/lib/logstash/import`). La GPU no acepta conexiones
entrantes; inicia la transferencia desde la GPU o usa otro método autorizado.
No se deben copiar `data/rechazados/` ni logs de ejecución al directorio de
importación de JSONL.

Los cuatro inputs de carga usan `mode => "read"`, `start_position => "beginning"`,
un `sincedb_path` propio y `file_completed_action => "log"`. El plugin registra
los ficheros completados bajo `/var/log/logstash/file-completed-*.log`. No
borres los sincedb para reintentar sin revisar primero: al eliminarlo se
reprocesa el fichero completo. Los IDs y versiones externas hacen que las
relecturas de CVE e INCIBE sean idempotentes.

## Pipelines y Kafka

`pipelines.yml` define seis pipelines independientes, con un worker por pipeline
y lotes de 125 eventos para limitar el uso de recursos:

| Pipeline | Entradas | Destino |
|---|---|---|
| `vigilante-cves` | `cves.jsonl` y Kafka | `vigilante-cves` |
| `vigilante-cve-cpe` | `cve_cpe.jsonl` | `vigilante-cve-cpe` |
| `vigilante-incibe-avisos` | `incibe_avisos.jsonl` y Kafka | `vigilante-incibe-avisos` |
| `vigilante-incibe-vulnerabilidades` | `incibe_vulnerabilidades.jsonl` y Kafka | `vigilante-incibe-vulnerabilidades` |
| `vigilante-scraping-log` | Kafka y ficheros manuales `manual-scraping-log-*.jsonl` | `scraping-log-AAAA.MM.dd` |
| `vigilante-proxy-access` | `/var/log/nginx/access.log` en tail | `proxy-access-AAAA.MM.dd` |

El broker y todos los topics se leen de variables del entorno, nunca se fijan en
los `.conf`. Logstash usa el listener `SASL_SSL`/`SCRAM-SHA-512` del broker;
el truststore se instala en el host y los valores secretos se guardan en el
keystore de Logstash. Los valores no secretos iniciales de
`logstash.env.example` son:

| Variable | Valor inicial |
|---|---|
| `KAFKA_BOOTSTRAP_SERVERS` | `192.168.136.231:9093` |
| `KAFKA_SECURITY_PROTOCOL` | `SASL_SSL` |
| `KAFKA_SASL_MECHANISM` | `SCRAM-SHA-512` |
| `KAFKA_SSL_TRUSTSTORE_LOCATION` | `/etc/logstash/certs/kafka.truststore.jks` |
| `KAFKA_SSL_TRUSTSTORE_TYPE` | `JKS` |
| `KAFKA_TOPIC_CVES` | `vigilante.cves` |
| `KAFKA_TOPIC_INCIBE_AVISOS` | `vigilante.incibe.avisos` |
| `KAFKA_TOPIC_INCIBE_VULNERABILIDADES` | `vigilante.incibe.vulnerabilidades` |
| `KAFKA_TOPIC_SCRAPING_LOG` | `vigilante.scraping.log` |
| `KAFKA_DLQ_TOPIC` | `vigilante.dlq` |

Los topics deben existir en Kafka o tener habilitada su creación automática.
`KAFKA_GROUP_PREFIX` permite cambiar el prefijo del consumer group. Se usa
`auto_offset_reset => "earliest"` para inicializar grupos nuevos y offsets
persistentes para los ya existentes. La cola persistente de Logstash reduce el
riesgo de perder eventos entre Kafka y Elasticsearch.

Los cuatro consumers Kafka y las seis salidas DLQ usan los mismos parámetros
SASL_SSL. La GPU debe enviar los logs como JSON, un objeto por línea, con este
formato:

```json
{"log_origen":"cve-normalizar.log","mensaje":"2026-12-03T10:15:30+01:00 INFO run_id=abc123 evento=fin duracion=1.2s"}
```

`mensaje` contiene la línea clave=valor original, que Logstash procesa con
grok y kv; `log_origen` se conserva como campo `keyword`. El fichero es solo
para recargas manuales: se importan objetos JSON con el mismo formato desde
`${SCRAPING_LOG_IMPORT_GLOB}`. Kafka es la fuente continua; no publiques y
copies simultáneamente el mismo conjunto de logs, pues se duplicarían. Para
reprocesar un fichero ya leído, usa un nombre nuevo o gestiona conscientemente
el sincedb dedicado.

### IDs, versiones y errores

- CVE: `document_id = cve_id`; el filtro Ruby convierte `modificado` a epoch en
  milisegundos UTC y el output usa `version_type => "external_gte"`.
- INCIBE (ambos JSONL): `document_id = SHA-256(url)` y la versión externa es
  `scraped_at` en milisegundos. Una actualización más reciente reemplaza la
  anterior aunque los mensajes lleguen desordenados.
- CPE: el ID determinista se deriva de los campos del rango; el exportador
  conserva las columnas del Parquet y no aplica transformaciones heurísticas.
- Logs mal formados, JSON inválido, campos de ID ausentes o fechas inválidas se
  envían a `vigilante.dlq` y se guardan además como JSONL en
  `${LOGSTASH_DLQ_DIR}` (por defecto `/var/lib/logstash/dead-letter`).
- Errores de mapping Elasticsearch 400/404 usan la DLQ nativa de Logstash,
  habilitada en `config/logstash.yml`. Los conflictos 409 de versiones
  externas se registran en el log de Logstash y se descartan: son mensajes
  antiguos o una repetición con la misma versión. Revisar los warnings durante
  la prueba de extremo a extremo.

El output Elasticsearch está configurado con `ilm_enabled => false`: el
rollover y borrado se controlan únicamente con las plantillas/políticas
aprobadas, no con la ILM automática del plugin.

La documentación del output Elasticsearch 12.1.6 también menciona permisos de
lectura en índices y monitorización de clúster para sus comprobaciones
periódicas de conectividad. El rol aprobado por el equipo es solo escritor;
confirmar los logs y el comportamiento del plugin con ese rol al desplegar.
No conceder permisos adicionales automáticamente: si aparece un 403,
coordinar el ajuste con Íñigo.

## Seguridad Kafka y logs del scraper/proxy

Antes del primer arranque, Íñigo debe proporcionar el truststore Kafka con la
CA del broker en `/etc/logstash/certs/kafka.truststore.jks`, propiedad
`root:logstash` y legible por el usuario `logstash`. No reutilizar la CA de
Elasticsearch salvo que el broker use explícitamente esa misma CA. El instalador
valida que estén cargados en `logstash-keystore` los secretos
`KAFKA_SASL_JAAS_CONFIG` y `KAFKA_SSL_TRUSTSTORE_PASSWORD`; no se guardan en
`logstash.env`, en los `.conf` ni en Git.

Tras instalar el paquete, coloca el truststore que proporcione Íñigo:

```bash
sudo install -o root -g logstash -m 640 /ruta/segura/kafka.truststore.jks \
  /etc/logstash/certs/kafka.truststore.jks
```

Añade los secretos de forma interactiva en el host. Para JAAS, introduce el
formato SCRAM estándar
(`org.apache.kafka.common.security.scram.ScramLoginModule required username="<usuario>" password="<contraseña>";`)
con las credenciales reales de Logstash. No pases secretos como argumentos ni
los pegues en el repositorio:

```bash
sudo -u logstash /usr/share/logstash/bin/logstash-keystore \
  --path.settings /etc/logstash add KAFKA_SASL_JAAS_CONFIG
sudo -u logstash /usr/share/logstash/bin/logstash-keystore \
  --path.settings /etc/logstash add KAFKA_SSL_TRUSTSTORE_PASSWORD
```

El pipeline de logs usa **grok** para la cabecera con timestamp y nivel,
después `kv` para los pares clave=valor y conversiones explícitas de enteros,
floats y booleanos. Incluye los campos de los logs históricos del scraper y de
`cve-descarga.log`/`cve-normalizar.log` (`ruta`, `bytes`, `fichero`,
`anio_defecto`, `cves`, `rangos_cpe`, `rechazados`, etc.); el template strict
los declara para evitar rechazos por mapping. También convierte el valor
histórico `total_es_estimacion=si` a booleano. `@timestamp` sale del timestamp
del evento.

La entrada manual se limita al patrón
`${SCRAPING_LOG_IMPORT_GLOB}` (por defecto
`/var/lib/logstash/import/manual-scraping-log-*.jsonl`), en modo `read`, con
sincedb propio y `file_completed_action => "log"`. No sigue el log local en
tail, por lo que no duplica el consumo continuo desde Kafka.

El pipeline preparado para Nginx espera una línea con este formato:

```nginx
log_format vigilante '$remote_addr $remote_user [$time_local] "$request" $status $body_bytes_sent $request_time';
```

`$request_time` es necesario para extraer `tiempo_respuesta`. El pipeline
permanece cargado aunque todavía no exista `/var/log/nginx/access.log`; la
verificación de salida proxy se activa cuando el fichero existe y no está vacío.

## Instalación y verificación

Sube el directorio `infra/logstash/` a `~/bmt-infra/logstash/` en
g4-logstash-kibana. Como `g4`, sin `sudo` (el script pide sudo una vez):

```bash
cd ~/bmt-infra/logstash
./install_logstash.sh
./install_logstash.sh --verify
```

En la primera ejecución el instalador deja preparado el paquete y el keystore,
pero no inicia el servicio si falta el truststore Kafka o alguno de los dos
secretos requeridos. Instala el truststore y añade los secretos según la
sección anterior; actualiza `/etc/logstash/logstash.env` con los valores no
secretos de `logstash.env.example` (el instalador conserva un `logstash.env`
existente) y vuelve a ejecutar el instalador después.

El instalador descarga Logstash 9.5.5 solo si hace falta, verifica el SHA-512
fijado en el script, aplica `apt-mark hold`, configura heap de 1 GB, TLS con la
CA, el keystore, `pipelines.yml`, configuraciones y un override systemd con
reinicio automático. No sobrescribe el `logstash.env` existente ni la API key.
La clave se lee de `~/bmt-secrets/apikeys/bmt-logstash.env` y se almacena en
`logstash-keystore`; el `.conf` y el repositorio no contienen credenciales.
El keystore se crea sin passphrase interactiva para que el servicio no necesite
otro secreto de arranque; queda propiedad de `logstash` con modo `0600`.
Cuando hay cambios, el instalador ejecuta
`logstash --config.test_and_exit` antes de reiniciar. El log de servicio queda
en `/var/log/logstash` y en `journalctl -u logstash`.

`--verify` comprueba el servicio, la API local de monitorización en `9600`, TLS
verificado contra los tres nodos y que los outputs Elasticsearch de CVE, CPE,
INCIBE y scraping hayan confirmado eventos. Si existe un access.log de Nginx
no vacío, comprueba también el output proxy. El rol writer no tiene permisos de
lectura para consultar `_count`; para revisar el recuento documental usar
Kibana Dev Tools con una cuenta autorizada. Ejecutar esta comprobación después
de copiar los JSONL y de que los productores publiquen al menos un mensaje.

Para comprobar los plugins realmente incluidos por el `.deb` instalado:

```bash
sudo /usr/share/logstash/bin/logstash-plugin list --verbose
```

Versiones listadas desde el `.deb` oficial 9.5.5 con
`logstash-plugin list --verbose`: Kafka integration 12.1.9, Elasticsearch
output 12.1.6, file input 4.4.7, KV 4.7.0, grok 4.4.4, fingerprint 3.5.0,
Ruby 3.1.8 y JSON Lines codec 3.2.2. Se consultó la documentación Elastic
versionada de Kafka 12.1.9 y las páginas de referencia de las demás versiones;
el instalador ejecuta `logstash --config.test_and_exit` con esos plugins
instalados antes de reiniciar.

## Privilegios que debe aplicar Íñigo

El API key `bmt-logstash` usa el rol `bmt_logstash_writer`. Solicitud aprobada
para el rol (no modificar `infra/security/roles/*.json` en esta tarea):

| Patrón | Privilegios de índice |
|---|---|
| `vigilante-*` | `index`, `create_index`, `auto_configure` |
| `scraping-log-*` | `index`, `create_index`, `auto_configure` |
| `proxy-access-*` | `index`, `create_index`, `auto_configure` |

No necesita `delete`, `manage`, `manage_ilm` ni permisos para crear plantillas.
Las plantillas, políticas ILM y el alias inicial se instalan por separado con
credenciales administrativas. Revisar la nota de monitorización del output
Elasticsearch en la sección de errores antes de la primera carga.

## Pruebas y evidencias

Comprobaciones reproducibles desde la raíz del repo:

```bash
python3 -m unittest discover -s infra/logstash/tests -v
python3 infra/logstash/export_processed_jsonl.py
```

En el host, guardar capturas y logs reales bajo `docs/evidencias/`, con nombres
`AAAA-MM-DD-logstash-<n>-<descripcion>.png` (y `.log` para salidas de consola).
No añadir capturas ficticias ni credenciales.

Evidencias comprobadas el 17/12/2026 en Kibana:

- `scraping-log-*` con 794 documentos en 13 índices diarios; Q10 repetida con
  datos: 22 avisos `nvd_sha_distinto`, sin errores registrados.
- ILM del historial con rollover ya ejecutado (000001 → 000002 → 000003) y
  política de 90 días; scraping-log gestionado con borrado a 30 días.
- Dashboard `Ingesta` con eventos por día, eventos por nivel y duración y
  elementos nuevos por ejecución.
- Alerta de RAM por encima del 85 % y acciones en las alertas del proxy y de
  KEV; la del proxy hecha saltar con 21 respuestas 401.
- Stack Monitoring no aparece: no hay índices `.monitoring-*`, porque
  Metricbeat solo envía métricas del sistema. Arreglo pendiente de acordar:
  módulo `elasticsearch` de Metricbeat con usuario de monitorización.

Evidencias pendientes del despliegue:

1. `AAAA-MM-DD-logstash-1-plantillas-y-ilm.png`: Dev Tools confirma los siete
   templates, las tres políticas y el alias de historial.
2. `AAAA-MM-DD-logstash-2-configuracion.png`: salida de
   `logstash --config.test_and_exit` y versiones de plugins instalados.
3. `AAAA-MM-DD-logstash-3-carga-inicial.png`: muestra de documentos CVE, CPE e
   INCIBE y logs `file_completed`.
4. `AAAA-MM-DD-logstash-4-kafka-y-logs.png`: eventos Kafka y parsing grok+kv
   visibles en los índices diarios.
5. `AAAA-MM-DD-logstash-5-verificacion.png`: `--verify`, estado systemd, salida
   de pipelines y prueba de TLS verificada.

La carga completa de los CVE y los rangos CPE debe hacerse solo tras
validar una muestra pequeña de documentos reales, los mappings estrictos y la
asignación de shards/replicas en el clúster.

## Documentación Elastic consultada

- [File input](https://www.elastic.co/docs/reference/logstash/plugins/plugins-inputs-file)
- [Kafka input](https://www.elastic.co/docs/reference/logstash/plugins/plugins-inputs-kafka)
- [Kafka output](https://www.elastic.co/docs/reference/logstash/plugins/plugins-outputs-kafka)
- [Kafka integration 12.1.9](https://www.elastic.co/docs/reference/logstash/versioned-plugins/v12-1-9-plugins-integrations-kafka)
- [Elasticsearch output](https://www.elastic.co/docs/reference/logstash/plugins/plugins-outputs-elasticsearch)
- [Grok filter](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-grok)
- [KV filter](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-kv)
- [Fingerprint filter](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-fingerprint)
- [Ruby filter](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-ruby)
- [JSON Lines codec](https://www.elastic.co/docs/reference/logstash/plugins/plugins-codecs-json_lines)
- [Logstash keystore](https://www.elastic.co/docs/reference/logstash/keystore)
