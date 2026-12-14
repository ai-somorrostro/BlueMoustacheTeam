# infra/vllm · LLM y embeddings en local

Dos modelos servidos con **vLLM 0.34.0** en la NVIDIA A800 (40 GB) de g4-gpu, instalados en nativo (venv + systemd) por un script idempotente. Nada sale a la nube: ni las preguntas, ni los avisos, ni el inventario.

| Servicio | Modelo | Nombre en la API | Escucha en | GPU | Contexto | Para qué |
|---|---|---|---|---|---|---|
| `vllm@llm` | Qwen/Qwen3-8B | `bmt-llm` | 127.0.0.1:8000 | 0,70 | 16.384 tokens | Agente RAG: razona, llama a herramientas y redacta la respuesta citando fuentes |
| `vllm@embed` | BAAI/bge-m3 | `bmt-embed` | 127.0.0.1:8001 | 0,15 | 8.192 tokens | Vectores de 1024 dimensiones para CVE y avisos (`dense_vector` en Elasticsearch) |

Las dos hablan la **API de OpenAI** (`/v1/chat/completions`, `/v1/embeddings`), así que el agente, Prefect y el script de embeddings usan el cliente estándar sin código propio para cada modelo.

## Por qué así

- **vLLM y no Ollama** (decisión del equipo del 26/11): sirve las dos instancias a la vez en la misma GPU con un reparto fijo de memoria, agrupa peticiones (*continuous batching*), lo que importa para vectorizar ~416.000 CVE, y trae *tool calling* compatible con OpenAI para el agente. Ollama está pensado para un solo usuario y carga y descarga modelos según la demanda.
- **Qwen3-8B**: buen *tool calling*, buen español, licencia Apache 2.0 y cabe holgado (pesos en bf16 ~16 GB). Con `--reasoning-parser qwen3` el razonamiento interno (`<think>`) va al campo `reasoning_content` y no se mezcla con la respuesta. Para respuestas rápidas sin razonar se manda `"chat_template_kwargs": {"enable_thinking": false}`.
- **bge-m3**: multilingüe. Los avisos de INCIBE están en español y los CVE del NVD en inglés; la misma frase en los dos idiomas da una similitud de **0,931** (prueba del script), así que una pregunta en español encuentra CVE escritos en inglés.
- **Reparto de memoria**: 0,70 + 0,15 de la GPU. Medido: 29.365 de 40.960 MiB. Quedan ~11 GB libres para la comparativa de modelos (sábado 5) sin tocar los servicios.
- **Nativo y no Docker**: Docker falla dentro de los LXC del clúster (runc/AppArmor). El Docker del reto se cubre en el laboratorio.

## Seguridad

| Medida | Qué evita |
|---|---|
| Escucha **solo en 127.0.0.1** (se comprueba que no hay ningún otro socket en el puerto) | Que se llegue a los modelos desde la red. A g4-gpu solo se entra por SSH (puerto 2204); desde fuera se usa un túnel SSH y, más adelante, el túnel inverso hasta el Nginx de g4-logstash-kibana. |
| **API key** (`bmt-` + 64 hex de `openssl rand`) en `/etc/vllm/secret.env`, `root:vllm 640` | Que cualquier proceso de la máquina use los modelos. Sin key, `/v1/*` devuelve 401; solo `/health` es público. |
| La key entra por la variable `VLLM_API_KEY`, no por `--api-key` | Que aparezca en `ps`, en `systemctl status` o en los argumentos que vLLM escribe al arrancar. |
| En la verificación, la cabecera `Authorization` va en un fichero temporal 600 (`curl -H @fichero`) | Que la key salga en `ps` o en el log. Comprobado: `grep -c 'bmt-[0-9a-f]\{64\}'` da 0 en los logs y en el journal. |
| Usuario de sistema **`vllm`** sin shell, dueño solo de `/srv/vllm` | Que una vulnerabilidad en vLLM dé acceso a nada más. |
| El **venv es de root** | Que el servicio (o quien lo comprometa) modifique su propio código. |
| Endurecimiento systemd (`10-endurecido.conf`): `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `ProtectKernel*`, `RestrictSUIDSGID`… | Escalada de privilegios y escritura fuera de `/srv/vllm`. No se usa `PrivateDevices` (necesita `/dev/nvidia*`) ni `MemoryDenyWriteExecute` (torch compila kernels en ejecución). Si el LXC no permitiera los namespaces (estado 226), el script lo retira y lo deja anotado; en g4-gpu está **ACTIVO**. |
| `HF_HUB_OFFLINE=1` y telemetría desactivada (`VLLM_NO_USAGE_STATS`, `DO_NOT_TRACK`…) en ejecución | Que el servicio descargue nada o envíe estadísticas. Los modelos se bajan antes, desde el script, y solo los formatos necesarios (safetensors y configuración; nada de ONNX ni GGUF). |
| **Versión fijada** (`vllm==0.34.0` en `vllm.conf`) y `pip freeze` guardado en `/srv/vllm/requirements.lock` y en las evidencias | Actualizaciones sorpresa; permite repetir la instalación con las mismas versiones. |
| `UMask=0027` y `LimitNOFILE` en la unit | Ficheros creados por el servicio legibles por otros usuarios. |

Riesgo que no cubre: quien tenga la contraseña del usuario compartido `g4` (con sudo) puede leer la key. Por eso la key no da acceso a nada más que a los modelos y se puede rotar en un minuto (`--rotate-key`).

## Ficheros

```
vllm.conf                  versión, rutas e instancias (sin secretos)
instancias/llm.env         modelo, puerto, memoria y argumentos de vllm@llm
instancias/embed.env       lo mismo para vllm@embed
systemd/vllm@.service      plantilla de servicio: una unit para las dos instancias (%i = llm | embed)
systemd/10-endurecido.conf drop-in de endurecimiento
install_vllm.sh            instala, actualiza, verifica y rota la key
```

En g4-gpu queda así: venv en `/opt/vllm/venv`, modelos y cachés en `/srv/vllm`, configuración en `/etc/vllm` (`comun.env`, `llm.env`, `embed.env`, `secret.env`), units en `/etc/systemd/system`.

## Uso

Subir la carpeta desde **PowerShell en el portátil** (raíz del repo):

```powershell
scp -r infra/vllm g4-gpu:~/bmt-infra/
```

En **g4-gpu**, como `g4`, desde `~/bmt-infra/vllm`:

```bash
sed -i 's/\r$//' install_vllm.sh vllm.conf instancias/*.env systemd/*
bash -n install_vllm.sh
sudo bash install_vllm.sh                 # instala / actualiza y verifica
sudo bash install_vllm.sh --verify        # solo las 20 comprobaciones
sudo bash install_vllm.sh --rotate-key    # nueva API key, reinicio y verificación
```

La primera vez tarda ~13 minutos (pip ~7, modelos ~4, arranque ~2: compila kernels y captura CUDA graphs). Mejor dentro de `tmux new -s vllm`.

### Idempotencia

El script compara cada fichero con el instalado (`cmp`) y solo reinicia la instancia cuyo fichero ha cambiado (o las dos, si cambia algo común: versión, unit, `comun.env` o la key). Relanzarlo sin cambios no reinicia nada. Está probado: en el log del 1/12 la segunda ejecución dice `vllm 0.34.0 ya instalado: sin cambios`, `API key existente: se mantiene` y `servicio intacto` en las dos instancias, con 20 OK.

### Qué comprueba (`--verify`, 20 comprobaciones)

Por instancia: servicio activo y habilitado, proceso como `vllm`, escucha solo en 127.0.0.1, `/health` 200 sin key, `/v1/models` 401 sin key y 200 con key, y una petición real (chat que responde "OK" / dos embeddings con su similitud). Además: permisos de `secret.env` y de la copia del usuario, venv de root y versión de vLLM. Imprime el uso de GPU y si el endurecimiento está activo.

## Cómo usarlo desde otros servicios

La key y las URLs están en g4-gpu en `~/bmt-secrets/vllm.env` (600) con `VLLM_API_KEY`, `VLLM_LLM_URL` y `VLLM_EMBED_URL`. Prueba rápida en **g4-gpu** sin que la key salga en pantalla:

```bash
curl -s http://127.0.0.1:8000/v1/models \
  -H @<(printf 'Authorization: Bearer %s\n' "$(sed -n 's/^VLLM_API_KEY=//p' ~/bmt-secrets/vllm.env)")
```

En Python (cliente `openai`, que solo habla con nuestra máquina):

```python
import os
from openai import OpenAI

llm = OpenAI(base_url=os.environ["VLLM_LLM_URL"], api_key=os.environ["VLLM_API_KEY"])
emb = OpenAI(base_url=os.environ["VLLM_EMBED_URL"], api_key=os.environ["VLLM_API_KEY"])

r = llm.chat.completions.create(
    model="bmt-llm", temperature=0,
    messages=[{"role": "user", "content": "¿Qué es CISA KEV?"}],
    extra_body={"chat_template_kwargs": {"enable_thinking": False}},
)
v = emb.embeddings.create(model="bmt-embed", input=["CVE-2021-44228 Log4Shell"]).data[0].embedding  # 1024 floats
```

Desde el portátil (para probar), túnel SSH en **PowerShell** y luego `http://127.0.0.1:8000` / `:8001`:

```powershell
ssh -N -L 8000:127.0.0.1:8000 -L 8001:127.0.0.1:8001 g4-gpu
```

## Operación

- **Reinicio automático**: `Restart=on-failure` a los 30 s, máximo 5 intentos en 10 minutos (para no entrar en bucle si falla algo de verdad). Las dos instancias están `enabled` y arrancan con la máquina.
- **Logs**: `sudo journalctl -u vllm@llm -f` (o `vllm@embed`).
- **Cambiar de modelo**: editar `VLLM_MODELO` en `instancias/<inst>.env` y relanzar el script; descarga el modelo nuevo y reinicia solo esa instancia.
- **Si no arranca por memoria**: bajar `VLLM_GPU_UTIL` o `VLLM_MAX_LEN`. La LLM arranca primero y la de embeddings no empieza hasta que la LLM ha reservado su memoria.

## Evidencias

- `docs/evidencias/2026-12-01-vllm-instalar.log`: primera instalación (20 OK) y segunda ejecución sin cambios (20 OK, nada reiniciado).
- `docs/evidencias/2026-12-01-vllm-requirements.lock`: versiones exactas instaladas (torch 2.14.0 + CUDA 13.0).
- `docs/evidencias/2026-12-01-vllm-verificacion.png`: salida de la verificación.
- `docs/evidencias/2026-12-02-vllm-verificar.log`: `--verify` del día siguiente (los servicios siguen arriba sin intervención).

## Pendiente

- Exponer la API del asistente a través del túnel inverso g4-gpu → g4-logstash-kibana y Nginx (viernes 4). vLLM sigue solo en localhost: lo consume la API, no las personas.
- Comparativa de 3 LLM y 3 modelos de embeddings (sábado 5).
- Opcional: métricas de vLLM (`/metrics`) en el Metricbeat de g4-gpu.

Autor: Íñigo Guzmán.
