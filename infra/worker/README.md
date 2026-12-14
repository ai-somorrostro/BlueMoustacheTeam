# infra/worker · worker de Prefect como servicio (g4-gpu)

El flow diario de Sendoa (`ejecucion-diaria/diario`, todos los días a las **03:00 Europe/Madrid**) necesita un
**worker** del pool `vigilante-pool` que lo recoja y lo ejecute. Aquí ese worker es un **servicio systemd** con
usuario propio, para que corra aunque no haya nadie conectado y sin depender del home de ninguna persona.

```
prefect-server (127.0.0.1:4200) ──cron 03:00──▶ vigilante-pool ──▶ bmt-worker.service
   INCIBE avisos y vulnerabilidades → NVD/KEV/EPSS → Polars → Kafka (--solo-modificados) → comprobador → alertas KEV
```

| Pieza | Dónde | Por qué |
|---|---|---|
| Usuario `bmt-worker` | sin shell ni contraseña, home `/var/lib/bmt-worker` | nadie entra con él; solo ejecuta el worker |
| Código | `/srv/bmt-worker/app` (`git archive` del commit del repo, de **root**) | el servicio no puede modificar lo que ejecuta; `COMMIT` dice qué versión corre |
| Datos | `/srv/bmt-worker/app/data` (solo `bmt-worker`) | lo único escribible: descargas, parquet y estado de la ingesta |
| Secretos | `/var/lib/bmt-worker/bmt-secrets` (600) | `es-ingest.env`, `postgres-ingesta.env`, `kafka-ingesta.env` y la CA; **no** en homes personales |
| venv | `/opt/bmt-worker/venv` (de root) | versiones fijadas del repo; `pip freeze` en las evidencias |
| Deployment | re-registrado desde `/srv/bmt-worker/app` | antes apuntaba a `/home/sendoa/...` |

El servicio solo puede escribir en `data/` y en su home (`ProtectSystem=strict`, `ReadWritePaths`), sin capacidades
de root (`CapabilityBoundingSet=`, `NoNewPrivileges`), con `MemoryMax=8G`. Necesita salida a internet para el scraping.

## Uso (en g4-gpu, como g4, desde un clon del repo en `develop`)

```bash
sudo bash infra/worker/install_worker.sh            # instala / actualiza y verifica
sudo bash infra/worker/install_worker.sh --verify   # solo comprobaciones
journalctl -u bmt-worker -f                         # ver el worker
```

Lanzar el flow diario ya, sin esperar a las 03:00:

```bash
sudo -u bmt-worker -H env HOME=/var/lib/bmt-worker PYTHONPATH=/srv/bmt-worker/app \
  PREFECT_API_URL=http://127.0.0.1:4200/api DO_NOT_TRACK=1 \
  /opt/bmt-worker/venv/bin/python -m orquestacion.worker --ejecutar-ahora
```

Actualizar el código del worker: `git pull` en el clon y relanzar `install_worker.sh` (conserva `data/`).

## Antes de la primera ejecución (lo que aprendimos el 10/12)

1. **`data/` no puede empezar vacío.** `--solo-modificados` compara el `hash_contenido` de cada CVE con
   `cves_publicados` (PostgreSQL). Si el worker procesa sin el histórico, los hashes cambian y se republica casi todo
   el catálogo en Kafka (como el 4/12). Se sembró copiando el `data/` con el que se calcularon los hashes:

   ```bash
   sudo rsync -a --chown=bmt-worker:bmt-worker --chmod=D750,F640 --exclude='tmp/' --exclude='logs/' \
     /home/sendoa/BlueMoustacheTeam/data/ /srv/bmt-worker/app/data/
   ```

   Comprobación antes de publicar: 416.625/416.625 hashes iguales con esos datos; tras la descarga del 10/12,
   8.277 nuevos + 4.156 modificados = **12.433 publicados** (0 DLQ, 0 errores), 412.461 omitidos.
2. **Prueba sin efectos:** `python -m orquestacion.flows --flow diario --dias 1 --sin-kafka --seco` (como `bmt-worker`,
   con los `.env` cargados y `PREFECT_API_URL` exportado; si no, Prefect levanta un servidor temporal).
3. **`KAFKA_CA`:** los `.env` del equipo la apuntan a `/home/g4/...`, que `bmt-worker` no puede leer. El instalador
   la reescribe a `/var/lib/bmt-worker/bmt-secrets/es-certs/ca.crt` y `--verify` comprueba que ningún `.env` apunte a `/home`.
4. **Pausa:** el deployment se puede pausar sin parar el worker:
   `curl -X PATCH http://127.0.0.1:4200/api/deployments/<id> -H 'Content-Type: application/json' -d '{"paused": true}'`
   (`false` para reanudar). Relanzar `install_worker.sh` vuelve a registrar el deployment: comprueba después si sigue pausado.
