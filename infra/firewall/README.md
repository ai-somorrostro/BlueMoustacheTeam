# Firewall de los nodos de Elasticsearch

Restringe quién puede hablar con el clúster `bmt-vigilante`. Es la segunda capa de seguridad, por encima del TLS y de los usuarios, roles y API keys (`infra/security/`): aunque una contraseña se filtrase, desde fuera de los servicios no se llega ni a la puerta.

## Qué se permite

| Puerto | Para qué sirve | Quién entra | El resto |
|---|---|---|---|
| 9300 | Transporte: los nodos se hablan entre ellos | Solo los 3 nodos | Se descarta y se cuenta (`bloqueado_9300`) |
| 9200 | API REST: consultas e indexación | Los 3 nodos, g4-logstash-kibana (Kibana, Logstash, Metricbeat, Nginx) y g4-gpu (ingesta, Prefect, API, embeddings) | Se descarta y se cuenta (`bloqueado_9200`) |
| Resto (SSH incluido) | | Sin tocar (`policy accept`) | |

Las IPs están en `firewall.env`. La GPU llega a los nodos con la **192.168.136.212**, no con la .211 (la .211 es solo la entrada SSH del puerto 2204 a través del NAT del host). Se comprobó el 2/12/2026 abriendo una conexión desde la GPU al nodo 1 y mirando con `ss` en el nodo la IP de origen.

Se cumple así lo que pide el plan del reto para BDA ("9200 solo desde Logstash, API, Kibana y el proxy; 9300 solo entre los 3 nodos") y el riesgo R7 (acceso directo a servicios internos), que se enseña en la Demo 1.

## Cómo está hecho

- **nftables con una tabla propia** (`inet bmt_filter`). No toca ninguna otra regla del sistema; para quitar el firewall basta con borrar la tabla. Se usa nftables y no `ufw` por eso mismo: `ufw` gestiona todo el firewall de la máquina.
- **Dos listas de IPs** (`es_nodos`, `es_clientes`) y seis reglas que se leen de arriba abajo:

```
iif "lo" accept                                   # localhost (Metricbeat local) siempre pasa
tcp dport 9300 ip saddr @es_nodos accept          # transporte: solo nodos
tcp dport 9300 counter name "bloqueado_9300" drop
tcp dport 9200 ip saddr @es_nodos accept          # API: nodos
tcp dport 9200 ip saddr @es_clientes accept       # API: g4-lk y GPU
tcp dport 9200 counter name "bloqueado_9200" drop
```

- **`drop` y no `reject`**: no se contesta nada, así quien escanea no sabe si hay un servicio detrás.
- **IPv6**: las reglas de permiso solo casan con IPv4, así que cualquier acceso por IPv6 al 9200 o 9300 acaba en el `drop` (salvo localhost).
- **Persistente**: servicio `bmt-firewall.service` (oneshot) que carga `/etc/bmt-firewall.nft` al arrancar, antes que Elasticsearch. `ExecStop` lleva el prefijo `-` de systemd para no fallar si la tabla ya no existe.

## Despliegue seguro

`deploy_firewall.sh` se lanza desde g4-lk y va **nodo a nodo**:

0. Valida `firewall.env` antes de tocar nada: IPv4 válidas en `ES_NODOS`, `ES_CLIENTES` y `GPU_SSH_HOST`, puerto SSH de la GPU entre 1 y 65535 y `ROLLBACK_SEG` entre 120 y 900 s.
1. Comprueba que el clúster está en verde con todos los nodos; si no, no toca nada.
2. Valida las reglas (`nft -c`) y las aplica, programando antes una **marcha atrás automática** (`systemd-run`, 180 s) que quita la tabla si nadie confirma.
3. Comprueba: SSH vivo, g4-lk llega al 9200 y el clúster sigue verde con 3 nodos en dos lecturas seguidas.
4. Solo entonces confirma: guarda las reglas, instala y activa el servicio, comprueba que está activo, habilitado y con la tabla cargada, y **cancela la marcha atrás lo último**. Si falla cualquiera de esos pasos, la marcha atrás sigue armada y además el script la ejecuta en el momento. Así nunca quedan reglas aplicadas sin persistencia ni rollback.

Si un nodo ya tenía las mismas reglas y la misma unit (`SIN_CAMBIOS`), no se toca, pero pasa **por las mismas comprobaciones** (SSH, 9200 desde g4-lk, clúster verde estable) y además se comprueba que no quede ninguna marcha atrás pendiente. Así ningún nodo se da por protegido sin haberlo validado.

Si algo falla en un nodo, el script se para y ese nodo se abre solo. La marcha atrás siempre **abre** (fail-open): nunca puede dejar un nodo incomunicado. Tanto la marcha atrás automática como `--rollback` quitan la tabla, desactivan el servicio y **retiran** `/etc/bmt-firewall.nft` (lo renombran a `.retirado-<fecha>`, que queda como prueba), para que una reactivación manual del servicio no vuelva a cargar una configuración que se quiso quitar.

Las mejoras de robustez (cancelar la marcha atrás lo último, rollback inmediato si falla la confirmación, retirar el fichero, `ExecStop` tolerante, mismas comprobaciones en `SIN_CAMBIOS` y validación de `firewall.env`) salieron de la revisión de Diego en la PR #11.

## Uso

En g4-lk, como g4, sin sudo (lo pide una vez), desde `~/bmt-infra/firewall`:

```bash
bash deploy_firewall.sh              # aplica en los 3 nodos y verifica
bash deploy_firewall.sh --verify     # solo comprobaciones
bash deploy_firewall.sh --rollback   # EMERGENCIA: quita el firewall de los 3 nodos
```

El log queda en `~/bmt-infra/evidencias/<fecha>-firewall-<modo>.log`. Para cambiar las IPs permitidas, editar `firewall.env` y relanzar.

### Acceso al 9200 desde un portátil

Ya no se puede atacar el 9200 directamente desde la VPN. Opciones:
- Kibana → Dev Tools (https://192.168.136.231:5601).
- Túnel SSH a través de g4-lk y luego `https://localhost:9200`:

```bash
ssh -L 9200:192.168.136.208:9200 g4-lk
```

## Pruebas

### Prueba manual en el nodo 3 (2/12/2026)

Antes de automatizarlo se aplicó a mano, regla a regla, en el nodo 3, con una marcha atrás de 10 minutos programada (`systemd-run`), y se quitó al terminar.

| Prueba | Antes | Con el firewall | Tras quitarlo |
|---|---|---|---|
| Portátil (VPN) → 9200 | True | **False** | True |
| g4-lk → 9300 | ABIERTO | **CERRADO** | |
| g4-lk → 9200 | | **ABIERTO** | |
| GPU → 9200 | | **ABIERTO** | |
| Salud del clúster | | **green, 3 nodos, 0 shards sin asignar** | |
| Contadores | | **bloqueado_9200: 5 paquetes · bloqueado_9300: 4 paquetes** | |

Capturas:
- [Portátil al 9200: antes, con firewall y tras quitarlo](../../docs/evidencias/2026-12-02-firewall-manual-1-portatil-9200.png)
- [Salud del clúster y pruebas desde g4-lk y la GPU](../../docs/evidencias/2026-12-02-firewall-manual-2-glk-gpu-y-salud.png)
- [Contadores de paquetes descartados](../../docs/evidencias/2026-12-02-firewall-manual-3-contadores.png)

Los contadores son la prueba de que esas conexiones las paró el firewall y no otra cosa.

### Prueba con el script en los 3 nodos

`deploy_firewall.sh` aplicó las reglas nodo a nodo (208, 191, 222). En cada uno comprobó dos lecturas seguidas del clúster en green con 3 nodos antes de confirmar. Verificación final: **16 OK, 0 FALLO** (servicio enabled y sin marcha atrás pendiente en los 3; g4-lk y la GPU llegan al 9200; g4-lk no llega al 9300). Desde el portátil (VPN), `Test-NetConnection 192.168.136.208 -Port 9200` da **False**.

Log completo: [2026-12-02-firewall-aplicar.log](../../docs/evidencias/2026-12-02-firewall-aplicar.log)

## Limitaciones

- La 192.168.136.212 es la salida NAT del host. Si el host la usa también para las GPUs de otros grupos, también llegarían a nuestro 9200; aun así les frenan el TLS y la autenticación.
- No protege de quien ya tenga la contraseña de `g4`: entraría por SSH en g4-lk, que está permitido. Para eso están los usuarios personales, los roles y las API keys con mínimo privilegio.
- Si el profesor necesita consultar el clúster desde su equipo, hay que añadir su IP a `ES_CLIENTES`.
