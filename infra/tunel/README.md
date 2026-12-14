# infra/tunel · Túnel SSH inverso g4-gpu -> g4-lk

**Problema:** a g4-gpu no se puede entrar desde la red salvo por SSH (2204), pero la API vive en la GPU y Nginx en g4-lk.
**Solución:** es la GPU la que abre la conexión hacia g4-lk (ella sí puede salir) y pide a g4-lk que abra su
`127.0.0.1:8080`. Todo lo que entra ahí viaja cifrado por SSH hasta `127.0.0.1:8080` de la GPU. Nginx (`/api`) será la
única puerta hacia ese puerto.

```
cliente --HTTPS--> Nginx g4-lk:443 /api --> 127.0.0.1:8080 (g4-lk) ==SSH (lo abre la GPU)==> 127.0.0.1:8080 (g4-gpu, API)
```

## Seguridad (lo que se puede preguntar)

- Usuario de sistema **`bmt-tunel`** en las dos máquinas: sin shell (`/usr/sbin/nologin`) y con la contraseña bloqueada.
  No se usa `g4`, que es compartido y tiene sudo.
- Clave ed25519 propia del túnel, sin passphrase (la arranca systemd), `600` y solo legible por `bmt-tunel`.
- En g4-lk la clave solo sirve para esto (`authorized_keys`):
  `restrict,port-forwarding,permitlisten="127.0.0.1:8080",from="192.168.136.212"`
  - `restrict`: sin terminal, sin agente, sin X11, sin reenvíos... y `port-forwarding` devuelve solo el reenvío.
  - `permitlisten`: solo puede abrir el 8080 y solo en localhost de g4-lk.
  - `from`: solo vale si se conecta desde la IP de salida de la GPU.
- `gatewayports no` en g4-lk: el 8080 no se publica en la red, solo en `127.0.0.1`.
- La GPU comprueba la identidad de g4-lk: solo guarda su clave de servidor si la huella es la esperada
  (`SHA256:MZt+OSa1...ADCc`) y usa `StrictHostKeyChecking=yes`.
- `bmt-tunel.service`: `Restart=always` (10 s), `ServerAliveInterval=30` (detecta en ~90 s una conexión muerta), endurecido
  (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, sin capabilities).

Pruebas a mano del 3/12: `-R 8081` rechazado ("remote port forwarding failed"), `ssh ... id` rechazado ("This account is
currently not available"), entrada registrada como `Accepted publickey for bmt-tunel from 192.168.136.212`, y tras matar
la sesión en g4-lk el servicio reconecta solo (`NRestarts=1`).

## Uso

Como `g4`, sin sudo. **Primero en la GPU, después en g4-lk.**

En **g4-gpu**:

```bash
cd ~/bmt-infra/tunel && sed -i 's/\r$//' install_tunel.sh systemd/* && bash -n install_tunel.sh
bash install_tunel.sh gpu             # usuario, clave, huella de g4-lk, servicio
bash install_tunel.sh gpu --verify    # solo comprueba
```

En **g4-lk**:

```bash
cd ~/bmt-infra/tunel && sed -i 's/\r$//' install_tunel.sh systemd/* && bash -n install_tunel.sh
bash install_tunel.sh lk              # usuario y authorized_keys con restricciones
bash install_tunel.sh lk --verify     # solo comprueba
```

Ver el túnel: `systemctl status bmt-tunel` (GPU) · `sudo ss -ltnp 'sport = :8080'` (g4-lk).

Autor: Íñigo Guzmán. Mejoras de la revisión de Diego (PR #21): corregir home, shell y contraseña si la cuenta ya
existía, y comprobar por separado el número de entradas, las opciones y el tipo de clave de `authorized_keys`.
