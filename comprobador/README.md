# Comprobador de versiones

Responde a "¿estoy afectado?" sin el LLM: cruza cada servicio del inventario con los rangos
afectados que publica el NVD y guarda el resultado en la tabla `coincidencias` de PostgreSQL.
El agente consulta después esa tabla; así la respuesta sale de una comparación de versiones
que se puede comprobar, no de lo que "crea" el modelo.

```
PostgreSQL inventario  ──┐
(último escaneo, solo     │
 versiones confirmadas)   ├─▶ comparar versión ─▶ PostgreSQL coincidencias ─▶ agente / API / alerta KEV
Elasticsearch             │
vigilante-cve-cpe  ───────┘   (+ en_kev de vigilante-cves)
(3,3 M rangos CPE)
```

## Uso (en g4-gpu)

```bash
python -m comprobador.comprobar --seco   # calcula y enseña el resultado, sin escribir
python -m comprobador.comprobar          # reescribe entera la tabla coincidencias (foto del último cálculo)
```

Secretos: `~/bmt-secrets/es-ingest.env` (lectura de `vigilante-*`) y `~/bmt-secrets/postgres-ingesta.env`.

## Reglas

| Regla | Por qué |
|---|---|
| Solo servicios con `estado_version = 'confirmada'` del último escaneo de cada IP | Con un rango ("8.3.0 - 8.3.7") o sin versión no se puede afirmar "afectado" |
| Del NVD solo rangos con `vulnerable = true` y `negado = false` | Los `vulnerable = false` son la plataforma (p. ej. el sistema operativo), no lo afectado |
| `cpe_exacto`: el CPE del NVD trae una versión concreta y es la nuestra | Prueba más fuerte. También versión + update: el NVD guarda `openssh:4.7:p1` y nmap da `4.7p1` |
| `rango_version`: el CPE trae `*` y límites (`inicio/fin`, `incluido/excluido`) que contienen la versión | Así publica el NVD la mayoría de CVE modernos ("hasta la 7.4 excluida") |
| Un `*` sin ningún límite no cuenta | No dice qué versiones están afectadas |
| Si el CVE solo afecta junto a una plataforma (configuración AND del NVD con un CPE `vulnerable = false`), no se afirma | nmap no nos dice esa plataforma. Ejemplo real: CVE-2026-123158 (KEV) es "OpenSSH < 10.6 **en Alpine Linux con musl**"; sin el filtro salía para el OpenSSH 4.7p1 de Debian de Metasploitable |
| Si un CVE sale por los dos métodos, se guarda una vez como `cpe_exacto`, también cuando sale por varios CPE del mismo servicio y en cualquier orden (revisión de Sendoa) | La tabla tiene `UNIQUE (ip, puerto, cve_id)` |
| `en_kev` sale de `vigilante-cves` (catálogo KEV de CISA) | Explotada activamente: va primero al priorizar |
| La tabla se vacía entera y se reinserta en una transacción (revisión de Diego y Sendoa) | Es la foto del último cálculo: desaparecen también las filas de un puerto que se cerró, de una IP que ya no está o de un servicio que perdió la versión confirmada. Si algo falla, rollback y no se pierde nada. `alertas_kev` no depende de esta tabla y guarda su propio histórico |

### Comparar versiones

Se trocea en números y letras (`4.7p1` → `4, 7, p, 1`) y se compara trozo a trozo: números como
números (`2.4.9 < 2.4.25`, que como texto saldría al revés), letras como texto y, si todo coincide,
la más larga es mayor (`5.0.51a > 5.0.51`). Limitación conocida: no entiende pre-releases
(`2.0-beta` sale mayor que `2.0`).

### Alias de fabricante

nmap y el NVD no siempre llaman igual al fabricante. Se miró en `vigilante-cve-cpe` (9/12) y se
dejó un mapa mínimo en `ALIAS_FABRICANTE`:

| nmap | NVD |
|---|---|
| `vsftpd:vsftpd` | `vsftpd_project`, `beasts` |
| `mysql:mysql` | `oracle` (9.050 rangos) además de `mysql` |
| `proftpd:proftpd` | `proftpd_project` además de `proftpd` |

No se añaden fabricantes que solo reempaquetan el producto (p. ej. `redhat:vsftpd`): sus CVE son
de su paquete, no del producto original.

### Limitación conocida: rangos con solo límite superior

El NVD publica muchos CVE como "hasta la versión X" sin "desde". Ejemplo: CVE-2021-40438 (KEV) es
"Apache HTTP Server 2.4.48 y anteriores", así que también sale para Apache 2.2.8 aunque el fallo
está en `mod_proxy` de la rama 2.4. El comprobador respeta lo que dice el NVD (la fuente oficial) y no
inventa un límite inferior; el agente debe decirlo como "según el NVD" y citar la fuente.

## Tests

```bash
python -m pytest -q comprobador/tests
```

14 tests sin red, Elasticsearch ni PostgreSQL: comparación de versiones, límites incluidos y
excluidos, `cpe_exacto` con update, descartes (no vulnerable, negado, `*` sin límites, `-`,
solo con plataforma),
alias y que la escritura borra e inserta en una sola transacción.
