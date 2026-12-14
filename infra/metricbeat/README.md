# infra/metricbeat · Métricas de las 5 máquinas

Metricbeat 9.5.5 en las 5 máquinas del grupo 4, enviando a los data streams `metricbeat-*` del clúster
`bmt-vigilante` por HTTPS verificado contra la CA del equipo. Dashboards en Kibana y una alerta de disco.

| Máquina | Módulos |
|---|---|
| g4-logstash-kibana | `system`, `kibana` (estado de Kibana) |
| g4-es-node-1/2/3 | `system`, `elasticsearch` (heap JVM, GC, hilos del nodo local), `http` (`/_cluster/health` visto desde cada nodo, campos `http.es_health.*`) |
| g4-gpu | `system` |

## Decisiones de seguridad

- **Una API key por máquina** (`bmt-metricbeat-<máquina>`, rol `bmt_metricbeat_writer` en `infra/security`):
  si una máquina se compromete se revoca solo su key y en los logs de auditoría se sabe qué máquina escribió.
- **Mínimo privilegio**: la key solo puede añadir documentos (`create_doc`) a `metricbeat-*` y leer estadísticas
  (`monitor`). No puede leer datos, borrar ni tocar plantillas, ILM o dashboards. Se comprueba con
  `setup_security.sh --verify`.
- **Separación de tareas**: plantilla, ILM y dashboards se cargan una vez desde g4-lk con `elastic`
  (binario del .deb extraído en un temporal, sin sudo), nunca desde las máquinas monitorizadas.
- **Secretos fuera de los ficheros**: la key va en el keystore de Metricbeat (`/var/lib/metricbeat/metricbeat.keystore`),
  el yml solo tiene `${ES_API_KEY}`. Config en `/etc/metricbeat` con `root:root 600`.
- **Cadena de suministro**: el .deb se descarga una sola vez en g4-lk, se verifica su sha512 y se copia por SSH.
  Paquete con `apt-mark hold` (la versión tiene que ir a la par que el clúster).
- Sin Fleet ni Elastic Agent (decisión del equipo: todo por script y revisable en PR).

## Uso

En g4-lk como `g4`, sin sudo, desde `~/bmt-infra/metricbeat` (pide la contraseña de sudo una vez):

```bash
bash deploy_metricbeat.sh                    # todo e idempotente
bash deploy_metricbeat.sh g4-es-node-2       # solo una máquina (p. ej. tras redesplegar un nodo ES)
bash deploy_metricbeat.sh --setup            # forzar plantilla, ILM y dashboards
bash deploy_metricbeat.sh --verify           # ¿llegan métricas de las 5?
bash deploy_metricbeat.sh --test-alert       # umbral al 1 % para ver saltar la alerta
bash deploy_metricbeat.sh --alert-only       # restaurar la alerta al umbral de hosts.env
```

Requisitos: API keys creadas con `infra/security/setup_security.sh` y SSH sin contraseña desde g4-lk
(clave de control) a las 4 máquinas remotas, incluida g4-gpu (puerto **2204**; el 22 de esa IP es otra máquina).

## Alertas

Las dos son reglas *Elasticsearch query* sobre `metricbeat-*` que se evalúan cada minuto, con acción *Server log*.

**Clúster no verde** (`BMT · Clúster Elasticsearch no está en verde`): salta si en los últimos 2 min algún nodo ha
visto el clúster en `yellow` o `red`. Como cada nodo consulta su propio `/_cluster/health`, si se cae uno los
otros dos siguen informando: es la "luz amarilla" del clúster y queda registrada con el número de nodos y los
shards sin asignar.

**Disco**: regla `BMT · Disco por encima del umbral` (tipo *Elasticsearch query*): cada minuto busca en `metricbeat-*`
medidas de `system.filesystem.used.pct >= 0.85` de los últimos 5 min. Acción: conector *Server log*, que
escribe en `/var/log/kibana/kibana.log` (luego lo recogerá Logstash). Sin servicios externos.

## Ficheros

```
infra/metricbeat/
├── deploy_metricbeat.sh     orquestador (g4-lk)
├── node_metricbeat.sh       lo que se ejecuta como root en cada máquina
├── hosts.env                máquinas, roles, versión y umbral (sin secretos)
└── config/
    ├── metricbeat.yml       plantilla común (output, TLS, logging)
    └── modules/             system.yml, elasticsearch.yml, kibana.yml
```

## Evidencias (1/12/2026)

Despliegue real en las 5 máquinas: Metricbeat 9.5.5, 5 API keys, plantilla + ILM + dashboards, alerta.

| # | Qué demuestra | Cómo se reproduce (en g4-lk) | Fichero en `docs/evidencias/` |
|---|---|---|---|
| 1 | Llegan métricas de las 5 máquinas y de cada módulo esperado | `bash deploy_metricbeat.sh --verify` | `2026-12-01-metricbeat-verificacion.png` |
| 2 | Idempotencia: 2.ª ejecución sin reinicios ni duplicados | `bash deploy_metricbeat.sh` | `2026-12-01-metricbeat-idempotente.log` |
| 3 | Mínimo privilegio de las 5 keys (`_has_privileges`, 50 comprobaciones) | `bash ../security/setup_security.sh --verify` | `2026-12-01-metricbeat-privilegios.log` |
| 4 | Una key robada no sirve para leer ni borrar (403 real) | ver "Prueba de mínimo privilegio" | `2026-12-01-metricbeat-403.log`, `…-403.png` |
| 5 | Versión fijada (`apt-mark hold`) en las 5 | bucle `apt-mark showhold` | `2026-12-01-metricbeat-hold.png` |
| 6 | Autorreinicio: `kill -9` y systemd lo levanta | ver "Prueba de autorreinicio" | `2026-12-01-metricbeat-autorreinicio.log` |
| 7 | Dashboard de un nodo ES y de la GPU | Kibana > Dashboards > Host overview ECS | `2026-12-01-metricbeat-dashboard-es.png` (+ `-es-2` a `-es-5`, resto del panel), `…-dashboard-gpu.png` |
| 8 | La alerta salta y deja rastro en `kibana.log` | `bash deploy_metricbeat.sh --test-alert` | `2026-12-01-metricbeat-alerta.png`, `…-alerta-log.png` |
| 9 | Se cae un nodo ES: el resto sigue, Metricbeat ve `yellow`, salta la alerta y vuelve a `green` solo | `bash ../elasticsearch/test_failover.sh 3` | `2026-12-01-metricbeat-failover.log`, `…-failover-discover.png`, `…-failover-alerta-log.png` |

### Prueba de mínimo privilegio (403)

Con la key de una máquina (como si la robaran) se intenta leer `vigilante-*` y borrar un índice: Elasticsearch
responde **403** antes de mirar si el índice existe. El índice del DELETE no existe a propósito: aunque los
permisos estuvieran mal, no se borraría nada.

Resultado (1/12): autenticarse 200; leer `vigilante-*` 403; leer `metricbeat-*` 403 (ni siquiera puede leer
las métricas que escribe); borrar índice 403; crear plantilla 403; ver usuarios 403.

### Prueba de autorreinicio

`kill -9` del proceso principal de Metricbeat en un nodo; el unit del paquete trae `Restart=always`, así que
systemd lo levanta solo y las métricas siguen llegando.

Resultado (1/12, en g4-lk): PID matado con `kill -9`, a los 23 s `active` con PID nuevo y `NRestarts: 1`.

### Prueba de la alerta

Con `--test-alert` (umbral 0.01) la regla saltó en menos de 2 min y el conector escribió en `kibana.log`:
`Server log: [BMT] Disco >= 0.01 (fracción) en los últimos 5 min: 23 medidas. g4-es-node-3 / 0.0293; …`
con las 5 máquinas. Después `--alert-only` la devolvió a 0.85. Uso real de disco el 1/12: entre el 3 % y el 15 %.

## Qué pasa si se cae un nodo de Elasticsearch

| Pieza | Comportamiento |
|---|---|
| Clúster | Sigue respondiendo con 2 de 3 nodos (mayoría para elegir master, 1 réplica de cada shard): `yellow` |
| Kibana | Tiene los 3 nodos en `elasticsearch.hosts`: sigue funcionando |
| Metricbeat (resto de máquinas) | Tiene los 3 nodos en el output y reparte la carga: sigue enviando a los dos vivos |
| Metricbeat del nodo caído | Si solo ha caído el proceso de ES, sigue enviando sus métricas de sistema por los otros nodos |
| Alertas | Salta `Clúster no verde`; al volver el nodo (systemd lo reinicia) el clúster vuelve a `green` y la alerta se recupera |

Límites conocidos: con 2 nodos caídos el clúster pierde la mayoría y deja de aceptar escrituras (no hay
solución con 3 nodos); g4-lk (Kibana, alertas) es una sola máquina.

## Problemas encontrados y solución

| Problema | Causa | Solución |
|---|---|---|
| `metricbeat setup`: *one or more modules must be configured* | el setup exige un módulo aunque no recoja nada | la config temporal del setup declara `system/uptime` |
| `dpkg frontend lock` en g4-es-node-1 | `unattended-upgrades` instalando parches en ese momento | `node_metricbeat.sh` espera hasta 10 min (nunca se borra el lock) y asegura el `apt-mark hold` en cada ejecución |
| Módulo `http` guardaba `401` como estado del clúster; la 1.ª versión de la regla de salud falló en 19 ejecuciones (10:21-10:52 del 1/12) | el módulo `http` ignora `api_key`; el `401` numérico fijó `http.cluster_health.status` como número y la regla buscaba `green` en un campo numérico | la key va en la cabecera `Authorization: ApiKey` (`ES_API_KEY_B64` del keystore), campo nuevo `http.es_health.*` y se descartan las respuestas de error; desde entonces todas las ejecuciones `Succeeded` |
| `Host key verification failed` hacia g4-gpu | g4-lk nunca había conectado; además en 192.168.136.211 hay **dos SSH distintos** (22 y 2204) | se comparó la huella ED25519 de cada puerto con la leída dentro de la GPU desde un canal de confianza: solo el **2204** es g4-gpu; se guardó esa huella en `known_hosts` y se autorizó la clave de g4-lk |

## Limitaciones conocidas

- Las máquinas son LXC: CPU y memoria reflejan lo que el host expone al contenedor (lxcfs); `diskio` no se recoge.
  En el dashboard *Host overview* algunos indicadores de tipo reloj (CPU, memoria, load) salen con `-` aunque las gráficas
  de evolución sí tienen datos (pendiente de revisar qué campo usan esos indicadores).
- Las API keys caducan a los 60 días: relanzar `setup_security.sh` (crea las que falten) y después este script.
