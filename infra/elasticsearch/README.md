# SOC multi-cloud con IA: honeypots SSH en DigitalOcean, análisis en Azure

![Python](https://img.shields.io/badge/Python-3.12-blue) ![Docker](https://img.shields.io/badge/Docker-Cowrie-blue) ![WireGuard](https://img.shields.io/badge/WireGuard-VPN-red) ![Llama 3.1](https://img.shields.io/badge/IA-Llama_3.1_(Groq)-orange) ![Azure](https://img.shields.io/badge/Cloud-Azure-blue) ![DigitalOcean](https://img.shields.io/badge/Cloud-DigitalOcean-blue) ![Grafana](https://img.shields.io/badge/Grafana-SQLite-F46800)

<p align="center">
  <img src="assets/soc-terminal.svg" width="100%" alt="Terminal animado con las cifras reales del SOC: 35.600 eventos SSH en 14 días desde 80 países">
</p>

> Infraestructura de ciberinteligencia que captura ataques SSH reales con honeypots en dos nubes, los centraliza en un nodo de análisis aislado de internet y genera alertas e informes forenses con un LLM. Ha estado **14 días en operación real expuesta a internet**.

![Mapa de ataques](assets/mapa_ataques.png)

---

## 1. Resultados (14 días en operación)

| | |
| :--- | :--- |
| **Eventos SSH capturados** | más de 35.600 |
| **Países de origen** | 80 (69 solo en la primera semana) |
| **Origen principal (semana 1)** | Países Bajos, 21,2% del total, sobre todo VPS y hosting |
| **Contraseña más probada (semana 2)** | `345gs5662d34`, con 1.210 intentos |

**Hallazgo principal:** la contraseña `345gs5662d34` lideró dos semanas seguidas, por encima de `123456`. Cruzando ese patrón con los comandos inyectados, identifiqué una **campaña de botnet dirigida contra nodos de blockchain (Solana)**, y no simple fuerza bruta genérica.

<p align="center">
  <img src="assets/top_paises.png" width="49%" alt="Top 10 países de origen">
  <img src="assets/top_12_passwords.png" width="49%" alt="Top 12 contraseñas">
</p>

Dashboards en tiempo real en Grafana (sobre SQLite) e informes históricos en Power BI:

![Dashboard de comandos](assets/grafana-comandos.png)

---

## 2. Arquitectura

![Topología](assets/arquitectura.png)

El diseño parte de **assume breach**: los sensores están expuestos y se dan por comprometibles, así que el plano de análisis está separado y nunca acepta conexiones de ellos.

| Nodo | Dónde | Qué hace |
| :--- | :--- | :--- |
| **Sensores** | DigitalOcean: Nueva York (`10.0.0.2`) y Frankfurt (`10.0.0.5`) | Honeypot **Cowrie** en Docker con el puerto 22 expuesto, límite de logs (`max-size 10m`, 3 ficheros) y reinicio automático |
| **Cerebro SOC** | Microsoft Azure (`10.0.0.1`) | Cerrado a internet con NSG. Ejecuta `collector.py` como servicio systemd (`Restart=always`) |
| **Red privada** | WireGuard (ChaCha20-Poly1305) | Une los nodos. **Azure inicia siempre la conexión**: los sensores no pueden abrir nada hacia el cerebro |

---

## 3. Cómo funciona `collector.py`

1. **Un hilo por sensor** abre, por el túnel WireGuard, un `ssh ... tail -F cowrie.json` y lee los eventos JSON en streaming según Cowrie los escribe.
2. Cada evento se **geolocaliza** (GeoLite2) y se guarda en **SQLite con modo WAL**, para que Grafana pueda leer mientras el colector escribe sin bloqueos.
3. **Alertas a Telegram con etiqueta MITRE ATT&CK por tipo de evento:**
   - login fallido → `T1110 Brute Force`, con antispam de 60 s por IP;
   - login correcto → `T1021 Remote Services`.
4. **Los comandos que teclean los atacantes** van a una cola en memoria protegida con `threading.Lock()`. Cada 10 minutos, un hilo aparte los envía en lote a **Llama 3.1 8B (Groq, temperatura 0,1)**, que devuelve un informe forense: qué hace cada comando y cuál era el objetivo de la sesión. El informe llega por Telegram y se guarda en la base de datos.
5. Para no reventar el contexto ni la cuota del LLM con payloads enormes (scripts en Base64, claves), **cada comando se recorta a 80 caracteres** antes de enviarlo.
6. Si un stream SSH se cae, el hilo **se reconecta automáticamente** a los 10 s.

---

## 4. Problemas reales que resolví

- **Cuotas y throttling de la API de IA:** acabé migrando de proveedor a Groq.
- **Permisos entre host y contenedor:** el usuario de Cowrie (UID 1000) no podía escribir en los volúmenes del host.
- **Bloqueos de concurrencia en SQLite** con Grafana leyendo mientras el colector escribía: lo resolví activando el modo WAL.

---

## 5. Limitaciones y qué mejoraría

Lo que cambiaría para llevarlo a algo más serio:

- **Secretos fuera del código:** ahora el token de Telegram y la API key van como constantes (en el repo son placeholders). Los movería a variables de entorno o a Azure Key Vault.
- **SSH con `StrictHostKeyChecking=no` y usuario `root`:** cómodo para el laboratorio, pero en serio fijaría las host keys de los sensores y usaría un usuario sin privilegios con permiso solo de lectura sobre el log.
- **El mapeo MITRE es por reglas** (tipo de evento → técnica). El siguiente paso sería clasificar también los comandos (persistencia, descubrimiento, minería…) con técnicas concretas, validando la salida del LLM.
- **La llamada al LLM se hace con el lock cogido**, así que mientras responde la API los hilos de captura esperan para encolar comandos. Copiaría la cola y la vaciaría dentro del lock, y llamaría a la API fuera.
- **SQLite es un único fichero en un único nodo:** para más sensores o más tiempo pasaría a PostgreSQL o a una base de series temporales.
- **Solo el sensor de Nueva York manda alertas.** Frankfurt solo registra, para no saturar Telegram.

---

## 6. Estructura del repositorio

```text
├── src/
│   ├── collector.py         # Motor SOC: streaming multisensor, alertas e informes con IA
│   └── requirements.txt
├── infra/
│   ├── docker-compose.yml   # Cowrie en los sensores
│   └── wg0-azure.conf       # Plantilla de WireGuard del nodo cerebro (sin claves)
├── dashboards/
│   └── consultas.sql        # Consultas de los paneles de Grafana
├── docs/
│   ├── Memoria_TFG_SOC_MultiCloud.pdf
│   └── Presentacion_Ciberinteligencia.pdf
└── assets/                  # Gráficas y capturas
```

La memoria técnica completa está en [`docs/Memoria_TFG_SOC_MultiCloud.pdf`](docs/Memoria_TFG_SOC_MultiCloud.pdf).

---

**Íñigo Guzmán** · [GitHub](https://github.com/itsguzman48) · [LinkedIn](https://www.linkedin.com/in/iniguzman) · [inigoguzman.com](https://inigoguzman.com)
