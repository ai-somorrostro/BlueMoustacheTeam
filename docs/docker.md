# Docker y docker-compose

## Qué hay
| Fichero | Qué hace |
|---|---|
| `Dockerfile` | Imagen de la API y el agente RAG sobre `python:3.12-slim`. Instala las dependencias de `api/`, `rag/` y `postgres/` desde sus `requirements.txt` (versiones fijadas, las mismas que el CI) y corre con un usuario sin privilegios (`bmt`, uid 10001). No lleva secretos. |
| `.dockerignore` | Deja fuera `.git`, los `.env`, la documentación, el laboratorio y la infraestructura. |
| `docker-compose.yml` | Dos servicios: `tests` y `api`. |
| `lab/docker-compose.yml` | El laboratorio aislado (DVWA, Juice Shop, Metasploitable) en una red `internal: true` sin salida a internet. |

## Cómo se usa
Desde la raíz del repo, con Docker instalado:

```bash
docker compose build
docker compose run --rm tests      # tests de la API, el agente y PostgreSQL, sin red
```

`tests` funciona en cualquier PC: no necesita el clúster ni la GPU (los tests usan dobles de Elasticsearch, PostgreSQL y el LLM) y corre con `network_mode: none`.

Para levantar la API en contenedor, en una máquina con acceso a los servicios (g4-gpu):

```bash
BMT_SECRETS=~/bmt-secrets docker compose up -d api
curl -s http://127.0.0.1:8081/salud
```

Escucha en `127.0.0.1:8081` para no chocar con el servicio systemd (8080).

## Seguridad del contenedor
Las mismas medidas que el servicio systemd (`infra/api/systemd/bmt-api.service`):
- Usuario sin privilegios, sistema de ficheros de solo lectura (`read_only`) y `/tmp` en memoria.
- `cap_drop: ALL` y `no-new-privileges`.
- Secretos fuera de la imagen: `~/bmt-secrets` se monta en solo lectura en tiempo de ejecución.
- Solo escucha en `127.0.0.1`: desde fuera se entra por Nginx, como siempre.
- Límites de memoria (2 GB), de procesos (128) y de peticiones simultáneas (20).

## Por qué en producción usamos systemd
La API, vLLM, PostgreSQL y el worker de Prefect ya corrían en el LXC de la GPU como servicios systemd endurecidos y verificados (`install_api.sh --verify`: 16 comprobaciones). Pasar vLLM a Docker obligaría a montar el runtime de NVIDIA dentro del LXC, con más riesgo que beneficio a días de la entrega. Por eso Docker se usa para lo que aporta más: un entorno reproducible para ejecutar los tests y una forma portable de levantar la API, con la misma imagen y las mismas versiones. Docker sí se usa en el laboratorio aislado (`lab/docker-compose.yml`).
