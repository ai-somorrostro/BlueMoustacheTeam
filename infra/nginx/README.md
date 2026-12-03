# infra/nginx · proxy inverso (única entrada al vigilante)

Nginx en g4-logstash-kibana es la **única puerta de entrada** para las personas: todo va por HTTPS a
`https://192.168.136.231`. Detrás quedan servicios que solo escuchan en localhost.

| Ruta | Va a | Estado |
|---|---|---|
| `/kibana/` | Kibana (`https://127.0.0.1:5601`) | Hecho |
| `/salud` | respuesta `ok` del propio Nginx (para comprobar) | Hecho |
| `/api/` | API del asistente: `127.0.0.1:8080` de g4-lk, que es el túnel SSH desde g4-gpu (`infra/tunel/`) | Hecho (3/12) |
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
sites/bmt-proxy               -> sites-available + enlace (80 -> 301, 443 con /kibana y /api)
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
cd ~/bmt-infra/nginx && sed -i 's/\r$//' install_nginx.sh conf/* sites/* systemd/* && bash -n install_nginx.sh
bash install_nginx.sh             # instala / actualiza y comprueba
bash install_nginx.sh --verify    # solo las 14 comprobaciones
```

Relanzarlo sin cambios no reinicia nada (`sin cambios: nginx intacto`). Si el certificado caduca en menos de
30 días, genera uno nuevo.

## Acceso

- Navegador (con la VPN): `https://192.168.136.231/kibana`, cada uno con su usuario (no `elastic`).
- Para que el navegador no avise, instalar la CA del equipo (`ca.crt`) en el equipo de cada uno.

## Pendiente

- Autenticación y límite de peticiones (jueves 10).
- Firewall de g4-lk (nftables): 443 y 80 a la VPN, junto con Kafka.

Autor: Íñigo Guzmán.
