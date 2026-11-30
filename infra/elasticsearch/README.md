# infra/elasticsearch · Clúster de 3 nodos

Despliegue reproducible por scripts (sin Docker) del clúster `bmt-vigilante`: Elasticsearch 9.5.5 en 3 LXC,
con TLS en transporte y HTTP mediante CA propia, y alta disponibilidad con recuperación automática.

| Nodo | IP | Roles |
|---|---|---|
| g4-es-node-1 | 192.168.136.208 | master, data, ingest |
| g4-es-node-2 | 192.168.136.191 | master, data, ingest |
| g4-es-node-3 | 192.168.136.222 | master, data, ingest |

## Ficheros

| Fichero | Qué hace |
|---|---|
| `nodes.env` | Configuración común sin secretos (versión, heap, nombre del clúster, IPs). |
| `bootstrap_cluster.sh` | Forma el clúster desde cero. **Borra los datos de los 3 nodos.** Solo la primera vez. |
| `deploy_es_node.sh <1\|2\|3> [--wipe]` | Despliega o redespliega un nodo de forma independiente. |
| `node_setup.sh` | Lo ejecuta `deploy_es_node.sh` como root dentro del nodo. No usar a mano. |
| `test_failover.sh <1\|2\|3>` | Prueba de alta disponibilidad: tumba un nodo y mide la recuperación. |

Todo se lanza desde g4-lk (máquina de control), como `g4`, desde `~/bmt-infra/elasticsearch`.
Los scripts piden la contraseña de sudo una sola vez y la pasan por stdin (nunca en la línea de comandos).

## Qué configura `node_setup.sh`

1. Paquete oficial `.deb` con la versión fijada y `apt-mark hold` (sin actualizaciones accidentales).
2. Certificados de la CA del equipo en `/etc/elasticsearch/certs-bmt/` (permisos 640, grupo elasticsearch).
3. Keystore limpio; heap de 1,5 GB (con 2 GB hubo OOM en LXC de 4 GB).
4. `elasticsearch.yml` idéntico en los 3 nodos salvo nombre e IP, con TLS `verification_mode: full`.
5. **Reinicio automático** (drop-in de systemd `10-autorestart.conf`): `Restart=on-failure`, `RestartSec=30s`,
   máximo 5 intentos en 10 minutos para no entrar en bucle si la configuración está rota. Un `systemctl stop`
   manual no lo relanza, así no interfiere con el mantenimiento.
6. Servicio `enabled`: arranca solo al encender la máquina.

## Alta disponibilidad

- **Quórum**: los 3 nodos son elegibles como master y hace falta mayoría (2 de 3). El clúster aguanta la caída
  de **1 nodo** sin perder servicio. Con 2 caídos se detiene a propósito para evitar un *split-brain*
  (dos clústeres escribiendo por separado); aguantar 2 caídas exigiría 5 nodos.
- **Réplicas**: todos los índices tienen 1 réplica, así que cada shard existe en 2 nodos distintos y la caída
  de un nodo no pierde datos (el clúster pasa a amarillo y sigue respondiendo).
- **Clientes**: Kibana y los servicios conocen las 3 IPs y cambian de nodo solos.
- **Recuperación**: el nodo caído vuelve solo gracias al reinicio automático. Si vuelve en menos de 1 minuto
  (`index.unassigned.node_left.delayed_timeout` por defecto), Elasticsearch reactiva sus réplicas en vez de
  copiarlas a otro nodo, y la vuelta a verde es casi inmediata.

### Pruebas realizadas (30/11/2026)

SIGKILL al proceso principal de `g4-es-node-3`, simulando un crash u OOM, y monitorización de la salud del clúster
cada 5 s desde otro nodo:

| Hora | Estado | Nodos | Shards sin asignar | Qué pasa |
|---|---|---|---|---|
| 11:54:28 | green | 3 | 0 | situación normal |
| 11:54:33 | yellow | 2 | 34 | muere el nodo 3; el clúster sigue respondiendo |
| 11:55:33 | yellow | 3 | 22 | el nodo 3 vuelve solo (reinicio automático) |
| 11:55:38 | green | 3 | 0 | recuperación completa |

**Resultado: recuperación completa en 65 s sin ninguna intervención manual.**
Captura: [`docs/evidencias/2026-11-30-failover-nodo3.png`](../../docs/evidencias/2026-11-30-failover-nodo3.png).

Segunda prueba, con el script `test_failover.sh 2` (víctima `g4-es-node-2`, observador `g4-es-node-1`), con una búsqueda
contra el clúster cada 5 s durante la caída:

| Medida | Resultado |
|---|---|
| Caída detectada | 5 s |
| Nodo de vuelta (3 nodos) | 60 s |
| Clúster en verde | 71 s |
| Búsquedas fallidas durante la caída | **0 de 14** |

Log: `~/bmt-infra/evidencias/failover-nodo2-20261130-121221.log` en g4-lk.
Conclusión: con cualquiera de los nodos caído el clúster sigue dando servicio sin errores y se recupera solo en
unos 70 s.

Para repetirla (no borra datos):
```bash
cd ~/bmt-infra/elasticsearch && bash test_failover.sh 3
```
El script comprueba antes que el clúster esté en verde y que la víctima tenga el reinicio automático,
mide el tiempo hasta volver a verde, comprueba que las búsquedas siguen respondiendo durante la caída y guarda
el log en `~/bmt-infra/evidencias/`.

## Secretos (nunca en Git: el repositorio es público)

En g4-lk, `~/bmt-secrets/` (700/600): `es-certs/` (CA y certificado+clave de cada nodo) y `elastic.pass`.
Los usuarios personales y las API keys se gestionan con [`infra/security`](../security/README.md).
