# infra/nginx · proxy inverso (única entrada al vigilante)

Nginx en g4-logstash-kibana es la **única puerta de entrada** para las personas: todo va por HTTPS a
`https://192.168.136.231`. Detrás quedan servicios que solo escuchan en localhost.

| Ruta | Va a | Estado |
|---|---|---|
| `/kibana/` | Kibana (`https://127.0.0.1:5601`) | Hecho |
| `/salud` | respuesta `ok` del propio Nginx (para comprobar) | Hecho |
| `/api/` | API del asistente: `127.0.0.1:8080` de g4-lk, que es el túnel SSH desde g4-gpu (`infra/tunel/`) | Hecho (3/12) |
| `/chat/` | chat web del vigilante: 3 ficheros estáticos en `/var/www/bmt/chat/` que llaman a `/api/` | Hecho (10/12) |
| cualquier otra | 404 | Hecho |

## Qué hace y por qué (en corto)

- **HTTPS con certificado de la CA del equipo** (la misma de Elasticsearch). El navegador o curl comprueban que hablan con g4-lk y no con alguien en medio. Clave EC P-256, válido solo como servidor (`CA:FALSE`, `serverAuth`) y para `192.168.136.231`, `g4-logstash-kibana` y `g4-lk`.
- **Solo TLS 1.2 y 1.3**, con cifrados ECDHE (si algún día roban la clave, el tráfico grabado antes no se puede descifrar) y sin *session tickets*.
- **El puerto 80 solo redirige** a `https://192.168.136.231/...` (URL fija, no la que diga el cliente). Lo que no sea para nuestra IP o nombres se corta sin respuesta (`return 444`).
- **No anuncia la versión** (`server_tokens off`).
- **Cabeceras de seguridad** (`nosniff`, `X-Frame-Options`, `Referrer-Policy`, HSTS) en un fichero aparte (`snippets/bmt-cabeceras.conf`) que solo usan las respuestas del propio Nginx. Kibana pone las suyas; así no se duplican.
- **Nginx → Kibana también cifrado y verificado** (`proxy_ssl_verify on` contra la CA). Kibana pasa a escuchar solo en `127.0.0.1`: ya no se entra por el 5601.
- **`X-Forwarded-For` con la IP real** que ve Nginx (se sustituye, no se añade a lo que mande el cliente).
- **Límite de tamaño**: 1 MB en general, 20 MB en `/kibana/` (importar dashboards).
- **`/api/`**: quita el prefijo (`/api/preguntar` llega a la API como `/preguntar`), espera hasta 180 s a la respuesta (el LLM tarda) y falla en 5 s con 502 si el túnel está caído. Ese tramo va en HTTP porque viaja dentro del túnel SSH, que ya está cifrado. `--verify` informa del estado de `/api/salud` y distingue túnel caído de API caída (revisión de Diego).
- **Rate limiting en `/api/`** (`conf/bmt-limites.conf`, riesgo R8): por IP **y por token**, 30 peticiones por minuto sostenidas (una cada 2 s) y ráfagas de hasta 20 sin espera; por encima, **429**. El límite por token impide saltárselo repartiendo un token entre muchas IPs.
- **Contra saturar el proxy**: como mucho 50 conexiones abiertas a la vez por IP (`limit_conn`, 429) y tiempos de espera cortos (10 s para recibir cabeceras y cuerpo, 30 s de keepalive), para que conexiones lentas a propósito (*slowloris*) no dejen a Nginx esperando. Se dimensiona con lo medido: una pregunta tarda ~1-4 s y la API atiende 2 a la vez, así que una persona usando el chat no llega al límite, pero un script que dispara 50 peticiones seguidas sí. El chat ya muestra el 429 como «Demasiadas peticiones seguidas». El 429 queda en `proxy-access-*` y entra en la alerta de Kibana «401/403/429 proxy» (más de 20 en 5 minutos). Limitación: alguien con muchas IPs lo esquiva; detrás siguen el token por persona y el límite de 2 peticiones simultáneas de la API. `--verify` lanza una ráfaga de 40 y comprueba que llega algún 429.
- **`/chat/`**: página propia (HTML, CSS y JS sin CDN ni nada externo) que habla con `/api/yo` y `/api/preguntar` en el mismo origen, así que no hace falta CORS. Medidas:
  - **CSP estricta** (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'`…): no se ejecuta JavaScript en línea ni de otro sitio, no se puede meter en un `iframe` y solo puede llamar a nuestro propio servidor.
  - **Lo que escribe el modelo se pinta como texto** (`textContent`, nunca `innerHTML`): una respuesta con `<script>` o `<img onerror>` se ve como texto y no se ejecuta (probado con una API falsa en un navegador real).
  - **El token** se pega en un campo de contraseña, vive solo en `sessionStorage` de esa pestaña (se borra al cerrarla o con «Salir»), no viaja en la URL y se manda solo en la cabecera `Authorization`. Si la API responde 401, se borra y se vuelve a pedir.
  - Estructura de asistente: barra lateral con el **historial** de tus conversaciones (`GET /api/historial`, solo las tuyas aunque seas admin), renombrar (lápiz o doble clic) y eliminar con confirmación (`PATCH`/`DELETE /api/conversaciones/{id}`: solo oculta, la auditoría no se borra), pantalla de inicio con sugerencias, respuestas en **Markdown seguro** (negritas, listas, código y enlaces construidos con `createElement`; solo enlaces `http(s)`, que se abren aparte con `noopener noreferrer`), fuentes como etiquetas, botón de copiar y herramientas usadas. Se adapta a móvil (menú lateral desplegable).
  - Tema oscuro (negro y verde lima) por defecto y claro con un botón; el cambio se anima en círculo desde el botón (View Transitions, sin animación si el sistema pide movimiento reducido). La preferencia de tema (no el token) se recuerda en `localStorage`.
  - `Cache-Control: no-store` y `Referrer-Policy: no-referrer`. La página no hace nada que la API no permita: los roles y permisos los sigue decidiendo la API.
- **Redirecciones a URL fija** (`https://192.168.136.231/...`), nunca con `$host`: la cabecera Host la pone el cliente y se podría usar para redirigir a otro sitio (*open redirect* / *Host header injection*).
- **Reinicio automático**: `Restart=on-failure` (drop-in de systemd) y arranca con la máquina.
- **Logs**: `/var/log/nginx/access.log` (`www-data:adm 640`); el usuario `logstash` entra en el grupo `adm` para poder leerlo y mandarlo a `proxy-access-*`. Se escribe con el formato `vigilante` (IP, usuario, fecha, petición, código, bytes y tiempo de respuesta), que es el que entiende el pipeline de Diego.

Separación de privilegios: el proceso *master* de Nginx es root solo para abrir 80/443 y leer la clave (`root 600`); las peticiones las atienden los *workers* como `www-data`.

## Ficheros

```
install_nginx.sh            instala, aplica y comprueba (idempotente)
conf/bmt-endurecimiento.conf  -> /etc/nginx/conf.d/      (server_tokens off)
conf/bmt-cabeceras.conf       -> /etc/nginx/snippets/    (cabeceras de seguridad)
conf/bmt-logformat.conf       -> /etc/nginx/conf.d/      (formato del access.log para Logstash)
conf/bmt-proxy.ext            extensiones del certificado
sites/bmt-default             -> sites-available + enlace (80 por defecto -> 444)
sites/bmt-proxy               -> sites-available + enlace (80 -> 301, 443 con /kibana, /api y /chat)
chat/index.html, chat.css, chat.js -> /var/www/bmt/chat/  (root 644)
systemd/10-reinicio.conf      -> /etc/systemd/system/nginx.service.d/
```

El certificado y su clave se generan en g4-lk en `~/bmt-secrets/nginx-certs/` (nunca en Git) y se copian a
`/etc/nginx/tls/`. La clave de la CA no sale de `~/bmt-secrets/es-certs/`.

## Uso

Desde **PowerShell en el portátil** (raíz del repo):

```powershell
scp -r infra/nginx infra/kibana g4-lk:~/bmt-infra/
```

En **g4-lk**, como `g4` (sin sudo):

```bash
cd ~/bmt-infra/nginx && sed -i 's/\r$//' install_nginx.sh conf/* sites/* systemd/* chat/* && bash -n install_nginx.sh
bash install_nginx.sh             # instala / actualiza y comprueba
bash install_nginx.sh --verify    # solo las comprobaciones (4 nuevas para /chat/)
```

Relanzarlo sin cambios no reinicia nada (`sin cambios: nginx intacto`). Si el certificado caduca en menos de
30 días, genera uno nuevo.

## Acceso

- Navegador (con la VPN): `https://192.168.136.231/kibana`, cada uno con su usuario (no `elastic`).
- Chat: `https://192.168.136.231/chat/` con el token personal de la API (`api/README.md`).
- Para que el navegador no avise, instalar la CA del equipo (`ca.crt`) en el equipo de cada uno.

## Pendiente

- Firewall de g4-lk (nftables): 443 y 80 a la VPN, junto con Kafka.

Autor: Íñigo Guzmán.
