# API del Vigilante de vulnerabilidades (FastAPI)

API REST que expone el [agente RAG](../rag/AGENTE.md) con autenticación por token, roles e historial.
Corre en g4-gpu **solo en `127.0.0.1:8080`**; desde fuera se entra por Nginx (HTTPS) en g4-lk y el túnel SSH:

```
navegador / curl ─HTTPS─▶ Nginx g4-lk /api/… ─▶ 127.0.0.1:8080 g4-lk ═túnel SSH═▶ 127.0.0.1:8080 g4-gpu (bmt-api)
```

Documentación interactiva (OpenAPI/Swagger): `https://192.168.136.231/api/docs`.

| Método y ruta | Qué hace | Token |
|---|---|---|
| `POST /preguntar` | Pregunta al agente con las herramientas que permite tu rol. Devuelve respuesta, fuentes, traza (herramienta, argumentos y ms de cada paso), `conversation_id` y `turn_id` | sí |
| `GET /historial` | Tus últimas preguntas (`limite` 1-50, `conversation_id`). `admin`: las de todos o las de un `usuario_id` | sí |
| `GET /conversaciones` | Tus conversaciones (título, primera y última fecha, nº de turnos), sin las que ocultaste. Solo las tuyas, también para `admin` | sí |
| `PATCH /conversaciones/{id}` | Renombrar una conversación tuya (`{"titulo": "…"}`, 1-80 caracteres). 204 | sí |
| `DELETE /conversaciones/{id}` | Quitarla de tu lista. **No borra el historial de auditoría**. 204 | sí |
| `GET /yo` | Tu ID seudónimo, rol y herramientas | sí |
| `GET /salud` | `ok`/`fallo` de Elasticsearch, PostgreSQL, vLLM LLM y vLLM embeddings (503 si algo falla) | no |

## Ejemplos (desde el portátil, por Nginx)

```bash
TOKEN='bmtu_...'   # el que te dio crear_token; nunca en el repo ni en chats
curl -s --cacert ca.crt https://192.168.136.231/api/salud
curl -s --cacert ca.crt -H "Authorization: Bearer $TOKEN" https://192.168.136.231/api/yo
curl -s --cacert ca.crt -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"pregunta":"¿Estoy afectado por CVE-2021-40438?"}' https://192.168.136.231/api/preguntar
curl -s --cacert ca.crt -H "Authorization: Bearer $TOKEN" 'https://192.168.136.231/api/historial?limite=5'
```

## Roles

| Rol | Herramientas del agente | Historial |
|---|---|---|
| `invitado` | `detalle_cve`, `buscar_documentacion` y `consultar_explotabilidad` (CVE, avisos públicos y resultados de la suite) | el suyo |
| `analista` | las 6 de consulta (también inventario, afectados y priorizar) | el suyo |
| `admin` | las 6 de consulta y `ejecutar_explotabilidad` | el de todos |

El rol no lo decide el modelo: la API solo le **ofrece** al LLM las herramientas del rol y, si aun así pide
otra, no se ejecuta (ver [AGENTE.md](../rag/AGENTE.md)). Pedir el historial de otro sin ser admin da 403.

## Seguridad

| Riesgo | Defensa |
|---|---|
| Acceso sin permiso | Token por persona (`Authorization: Bearer`), 401 sin él. En el servidor solo se guarda su **SHA-256** (`api-usuarios.json`, 600): leer el fichero no da acceso. Comparación en tiempo constante. Revocable (`--revocar`) |
| Datos personales (RGPD) | El historial guarda un ID seudónimo (`u-xxxxxxxx`) y el rol, nunca nombres; ILM lo borra a los 90 días |
| Manipular o borrar el historial | Se escribe con la key `bmt-api-historial`, que solo puede **añadir** (`create_doc` con `op_type=create`) en `vigilante-historial`. El agente usa otra key (`bmt-api-reader`) que no escribe en ningún sitio |
| Tocar conversaciones de otro (IDOR) | Renombrar u ocultar solo funciona si hay algún turno **tuyo** con ese `conversation_id`; si no, 404 (también para `admin`), sin revelar si existe. Se registra `conversacion_ajena_o_inexistente` |
| «Eliminar» para tapar algo | Renombrar y eliminar solo **añaden** eventos en `vigilante-conversaciones` con la misma key de solo `create_doc`. El historial no cambia: el admin sigue viendo esas preguntas en `/historial` y en Kibana |
| Peticiones malformadas o enormes | Pydantic: pregunta de 3 a 1.000 caracteres, campos extra prohibidos (no se puede mandar `"rol": "admin"`), `conversation_id` UUID, `usuario_id` con patrón, `limite` 1-50 |
| Saturar la GPU | Máx. 2 preguntas a la vez; la tercera recibe 503 con `Retry-After` (el límite por IP lo pone Nginx). Con una sola GPU y preguntas de 0,4-12 s, 2 deja contestar a dos usuarios sin que todas se alarguen; se cambia con `BMT_API_MAX_SIMULTANEAS` (1-8) sin tocar el código |
| Filtrar detalles internos | Errores al cliente genéricos (`500`/`503`); el detalle va al log. `/salud` solo dice ok/fallo. Sin cabecera `Server` |
| Proceso comprometido | Servicio `bmt-api`: usuario sin shell ni contraseña, código de root (no lo puede modificar), `ProtectSystem=strict`, `NoNewPrivileges`, sin capabilities, `MemoryMax=2G`, solo escucha en localhost |
| Suplantar la IP en los logs | `X-Forwarded-For` solo se acepta si la conexión viene de 127.0.0.1 (Nginx por el túnel) |

Si el historial no se puede guardar, la respuesta llega igual (`historial_guardado: false`) y el log
`historial_no_guardado` lleva `turn_id`, `conversation_id`, `usuario_id` y rol para saber qué pregunta falta.
Si el modelo genera argumentos que no son JSON, ese paso también queda en la traza con su error.

Cada petición deja una línea JSON en el journal (`journalctl -u bmt-api -o cat`): ruta, estado, ms, IP,
`usuario_id` y rol, además de `autenticacion_fallida`, `acceso_denegado` y fallos de componentes.

## Instalación (g4-gpu)

Requisitos: `~/bmt-secrets/{es-api-reader,es-api-historial,postgres-api,vllm}.env` y `es-certs/ca.crt`.
La key `bmt-api-historial` la crea `infra/security/setup_security.sh` en g4-lk.

```bash
sudo bash infra/api/install_api.sh          # usuario, código en /opt/bmt-api, venv, secretos, servicio
sudo -u bmt-api -H bash -c 'cd /opt/bmt-api && venv/bin/python -m api.crear_token --rol analista'
sudo bash infra/api/install_api.sh --verify # comprobaciones (permisos, 401, solo localhost, /salud, logs)
```

## Tests

```bash
python -m pytest api rag/tests/test_agente.py   # API con ES, PostgreSQL y vLLM falsos
```

Limitación conocida: cada pregunta es independiente (el agente no recibe los turnos anteriores de la
conversación); el `conversation_id` sirve para agruparlas en el historial y en Kibana.
