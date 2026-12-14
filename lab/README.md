# Laboratorio aislado e inventario con nmap

El inventario de la empresa (inventada) sale de escanear **máquinas nuestras** en una red Docker
sin salida a internet. Nunca se escanean sistemas de terceros (art. 197 bis del Código Penal).
El dato va en un único sentido: del laboratorio al sistema.

| IP | Contenedor | Activo ficticio (`datos/activos.csv`) | Criticidad |
|---|---|---|---|
| 172.30.0.10 | DVWA | `intranet-rrhh` (producción) | alta |
| 172.30.0.11 | OWASP Juice Shop | `tienda-online` (producción) | crítica |
| 172.30.0.12 | Metasploitable 2 | `srv-legacy-01` (preproducción) | media |

## Flujo

```
docker compose up -d            ->  red 172.30.0.0/24 con "internal: true" (sin internet)
docker compose --profile scan run --rm scanner   ->  nmap -sV -T3 --open  ->  datos/scan.xml (sustituye al anterior)
python -m lab.parse_nmap        ->  datos/inventario.jsonl (23 servicios)
python -m ingesta.inventario.cargar (Sendoa)     ->  tablas activos e inventario de PostgreSQL
```

```bash
cd lab
docker compose up -d
docker compose --profile scan run --rm scanner
cd ..
python -m lab.parse_nmap --xml lab/datos/scan.xml --salida lab/datos/inventario.jsonl
```

## Qué hace el parser (`parse_nmap.py`)

- Lee el XML con `defusedxml` (protege de XML malicioso) y rechaza ficheros de más de 20 MB sin llegar a cargarlos enteros en memoria (lee como mucho 20 MB + 1 byte; revisión de Diego).
- **Aborta sin escribir nada** si aparece una IP fuera de la red del laboratorio (`--red`, por defecto 172.30.0.0/24).
- Solo guarda puertos abiertos. `escaneo_id` es el SHA-256 del XML: si se carga dos veces el mismo escaneo, el cargador no duplica filas.
- Clasifica cada versión, porque **solo una versión `confirmada` permite decir "afectado / no afectado"**:

| estado_version | Cuándo | Ejemplo del escaneo |
|---|---|---|
| `confirmada` | producto y versión concretos del banner | vsftpd 2.3.4, OpenSSH 4.7p1, MySQL 5.0.51a |
| `rango` | nmap solo acota la versión | PostgreSQL "8.3.0 - 8.3.7", Samba "3.X - 4.X" |
| `sin_version` | sin producto, sin versión o versión de un protocolo | rpcbind "2", Tomcat/Coyote "1.1" |
| `no_reconocido` | nmap solo adivina por el número de puerto | 1524 ingreslock |

Resultado del escaneo del 24/11: 23 servicios = 6 confirmadas, 3 rango, 11 sin versión, 3 no reconocidos.

### Falsos "confirmada" corregidos (7/12)

La primera versión marcaba 8 servicios como `confirmada`; dos eran falsos:

- **rpcbind "2"**: es la versión del protocolo RPC y no hay producto. Ahora sin producto no hay `confirmada`.
- **Apache Tomcat/Coyote JSP engine "1.1"**: es el conector HTTP/1.1, no Tomcat 1.1. Lista `PRODUCTOS_VERSION_DE_PROTOCOLO`.

Además:

- En `rango` y `sin_version` el campo `version` va vacío y la versión del CPE pasa a `*`, para que ningún cruce por CPE exacto dé un falso "afectado".
- En el CPE se quita la revisión de la distribución (`mysql:5.0.51a-3ubuntu5` -> `mysql:5.0.51a`), que es como lo publica el NVD.

## Tests

```bash
python -m pytest -q lab/tests
```

6 tests sin red ni Docker. El último comprueba que `inventario.jsonl` y `activos.csv` pasan la validación
del cargador de Sendoa (se salta si no está instalado `polars`/`psycopg`).
