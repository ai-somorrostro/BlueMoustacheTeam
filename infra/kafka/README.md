# infra/kafka · cinta transportadora entre la ingesta y Logstash

Kafka 4.3.2 en modo KRaft (sin ZooKeeper), un solo nodo, en g4-logstash-kibana. La ingesta de Sendoa (en la
GPU) **deja** mensajes en los buzones (*topics*) y Logstash los **recoge** para guardarlos en Elasticsearch.
Si Logstash está parado, los mensajes esperan 7 días en Kafka: no se pierde nada.

## Tres puertas

| Puerta | Dirección | Para quién | Seguridad |
|---|---|---|---|
| CLIENTES | `192.168.136.231:9093` | los programas: ingesta (GPU) y Logstash | TLS (certificado de la CA del equipo) + usuario y contraseña (SCRAM-SHA-512) |
| INTERNO | `127.0.0.1:9092` | el propio Kafka y la administración | solo dentro de la máquina |
| CONTROLLER | `127.0.0.1:9094` | KRaft (organización interna) | solo dentro de la máquina |

Firewall (nftables, tabla `bmt_filter`, igual que en los nodos de Elasticsearch): al 9093 solo llegan la GPU
(`192.168.136.212`) y la propia g4-lk. El resto ni recibe respuesta (`drop`).

## Buzones y permisos

Topics (1 partición, 1 réplica porque hay un solo nodo; `auto.create.topics.enable=false`):
`vigilante.cves`, `vigilante.incibe.avisos`, `vigilante.incibe.vulnerabilidades`, `vigilante.scraping.log`, `vigilante.dlq`.

| Usuario | Programa | Puede | No puede |
|---|---|---|---|
| `bmt-ingesta` | ingesta y productor de Sendoa (GPU) | escribir en los 5 topics (lista exacta, no por prefijo); leer cves, los 2 de INCIBE y la DLQ; grupos `bmt-ingesta-*` | crear o borrar topics, tocar permisos |
| `bmt-logstash` | Logstash de Diego (g4-lk) | leer los 4 buzones de datos; escribir solo en la DLQ; grupos `logstash-vigilante-*` | escribir datos, usar grupos ajenos |

`allow.everyone.if.no.acl.found=false`: lo que no está permitido expresamente, está prohibido.
Kafka guarda solo el *hash* SCRAM de las contraseñas, nunca la contraseña.

**`super.users=User:ANONYMOUS`, por qué.** "Anónimo" es quien entra sin usuario, y eso solo es posible por las
puertas INTERNO y CONTROLLER, que escuchan únicamente en `127.0.0.1`: las usa el propio broker (KRaft) y la
administración desde g4-lk. Desde la red (CLIENTES) siempre hace falta usuario y contraseña. Quitarlo obligaría a
un usuario administrador SCRAM más para el broker, sin ganar seguridad real: quien ya está dentro de g4-lk como `g4`
tiene sudo y puede leer los secretos igualmente.

## Secretos (nunca en Git)

| Fichero | Dónde | Para |
|---|---|---|
| `~/bmt-secrets/kafka-certs/` | g4-lk | certificado, clave, keystore `.p12`, truststore `.jks` y sus contraseñas |
| `~/bmt-secrets/kafka-users/*.pass` | g4-lk | contraseñas de los dos usuarios |
| `~/bmt-secrets/kafka-logstash.env` | g4-lk | lo que Diego mete en el keystore de Logstash + cómo instalar el truststore |
| `~/bmt-secrets/kafka-ingesta.env` | g4-gpu | `KAFKA_BOOTSTRAP_SERVERS`, `KAFKA_USUARIO`, `KAFKA_PASSWORD`, `KAFKA_CA` para la ingesta |

En el repo, `config/server.properties` lleva `__KEYSTORE_PASS__`: el script pone la contraseña real al instalar.

## Uso

Desde **PowerShell en el portátil** (raíz del repo): `scp -r infra/kafka g4-lk:~/bmt-infra/`

En **g4-lk**, como `g4` (sin sudo):

```bash
cd ~/bmt-infra/kafka && sed -i 's/\r$//' install_kafka.sh config/* systemd/* firewall/* && bash -n install_kafka.sh
bash install_kafka.sh             # instala / actualiza y comprueba
bash install_kafka.sh --verify    # solo las 23 comprobaciones
```

Las comprobaciones incluyen 8 pruebas reales por la puerta CLIENTES (lo que cada usuario puede y lo que no) y
que la GPU llega al 9093 con TLS verificado. Relanzarlo sin cambios no reinicia Kafka. Las pruebas dejan un
mensaje `{"prueba":"permisos"}` en `vigilante.dlq`: se ignora.

## Operación

- Servicio `kafka` (usuario `kafka`, heap 512 MB, `Restart=on-failure`, endurecido con systemd) y `bmt-firewall` (carga las reglas antes que Kafka).
- Logs: `sudo journalctl -u kafka -f`. Datos en `/var/lib/kafka/datos` (retención 7 días).
- Ver mensajes de un buzón (desde g4-lk): `LOG_DIR=/tmp/kafka-cli /opt/kafka/bin/kafka-console-consumer.sh --bootstrap-server 127.0.0.1:9092 --topic vigilante.dlq --from-beginning --max-messages 5`

Autor: Íñigo Guzmán. Mejoras de la revisión de Diego (PR #15): permisos de la ingesta por lista exacta de topics, prueba de lectura de `vigilante.scraping.log`, huella SHA-512 con `sha512sum` y justificación de `super.users`.
