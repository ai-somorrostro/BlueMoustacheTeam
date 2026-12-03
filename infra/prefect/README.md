# infra/prefect · Prefect server en g4-gpu

Prefect es el **"jefe de turno"** de la ingesta: lanza los flows de Sendoa (`orquestacion/flows.py`), los reintenta
si fallan y apunta qué ha pasado en su base de PostgreSQL (`prefect`). Versión **3.9.6**, la misma que
`orquestacion/requirements.txt`.

- Solo en `127.0.0.1:4200`. Para ver el panel desde el portátil: `ssh -N -L 4200:127.0.0.1:4200 g4-gpu` y abrir `http://127.0.0.1:4200`.
- **Sin telemetría**: Prefect manda estadísticas de uso por defecto; aquí `PREFECT_SERVER_ANALYTICS_ENABLED=false` y `DO_NOT_TRACK=1` (los flows también deben exportar `DO_NOT_TRACK=1`).
- Usuario de sistema `prefect` sin shell; venv en `/opt/prefect/venv` propiedad de root (el servicio no puede modificar su código); `pip freeze` en las evidencias.
- Configuración en `/etc/prefect/prefect.env` (`root:prefect 640`, lleva la contraseña de su base).
- `prefect-server.service`: necesita PostgreSQL (`Requires=`), `Restart=on-failure`, endurecido con systemd (solo escribe en `/var/lib/prefect`).

## Uso

Necesita antes `infra/postgres/install_postgres.sh`. En **g4-gpu**, como `g4` (sin sudo):

```bash
cd ~/bmt-infra/prefect && sed -i 's/\r$//' install_prefect.sh systemd/* && bash -n install_prefect.sh
bash install_prefect.sh             # instala / actualiza y comprueba
bash install_prefect.sh --verify    # solo las 10 comprobaciones
```

Para lanzar un flow contra el servidor:

```bash
export PREFECT_API_URL=http://127.0.0.1:4200/api DO_NOT_TRACK=1
python -m orquestacion.flows --flow incibe-avisos --max-paginas 1
```

Autor: Íñigo Guzmán.
