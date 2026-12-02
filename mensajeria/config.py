"""Carga de configuración y credenciales de Kafka desde entorno y ficheros .env."""
from dataclasses import dataclass
import os
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
RUTA_SECRETO_DEFECTO = Path("~/bmt-secrets/kafka-ingesta.env")


def cargar_fichero_env(ruta, sobreescribir=False):
    """Lee un fichero KEY=VALUE en `os.environ` sin exponer secretos en código."""
    ruta_path = Path(ruta).expanduser()
    if not ruta_path.is_file():
        return False

    for linea in ruta_path.read_text(encoding="utf-8").splitlines():
        limpia = linea.strip()
        if not limpia or limpia.startswith("#") or "=" not in limpia:
            continue
        clave, valor = limpia.split("=", 1)
        clave = clave.strip()
        valor = valor.strip()
        if len(valor) >= 2 and valor[0] == valor[-1] and valor[0] in ("'", '"'):
            valor = valor[1:-1]
        if sobreescribir or clave not in os.environ:
            os.environ[clave] = valor
    return True


def cargar_entorno_kafka(ruta_env=None):
    """Carga el .env local (si existe) y el fichero de secretos de Kafka."""
    if ruta_env is not None:
        cargar_fichero_env(ruta_env, sobreescribir=False)
        return
    cargar_fichero_env(RAIZ / ".env", sobreescribir=False)
    ruta_secreto = os.environ.get("KAFKA_ENV_FILE", str(RUTA_SECRETO_DEFECTO))
    cargar_fichero_env(ruta_secreto, sobreescribir=False)


@dataclass(frozen=True)
class ConfigKafka:
    """Parámetros de conexión, seguridad y topics de Kafka."""

    bootstrap_servers: str
    security_protocol: str
    sasl_mechanism: str
    usuario: str
    password: str
    ca: str
    topic_cves: str
    topic_incibe_avisos: str
    topic_incibe_vulnerabilidades: str
    topic_scraping_log: str
    topic_dlq: str
    log_formato: str
    group_id: str

    @classmethod
    def desde_entorno(cls, ruta_env=None):
        """Construye la configuración leyendo variables de entorno y .env."""
        cargar_entorno_kafka(ruta_env=ruta_env)
        ca_cruda = os.environ.get("KAFKA_CA", "~/bmt-secrets/es-certs/ca.crt").strip()
        ca = str(Path(ca_cruda).expanduser()) if ca_cruda else ""
        log_formato = os.environ.get("KAFKA_LOG_FORMATO", "json").strip().lower()
        if log_formato not in ("json", "texto"):
            raise ValueError(
                f"KAFKA_LOG_FORMATO inválido ({log_formato!r}); usa 'json' o 'texto'."
            )
        return cls(
            bootstrap_servers=os.environ.get(
                "KAFKA_BOOTSTRAP_SERVERS", "192.168.136.231:9093"
            ).strip(),
            security_protocol=os.environ.get(
                "KAFKA_SECURITY_PROTOCOL", "SASL_SSL"
            ).strip().upper(),
            sasl_mechanism=os.environ.get(
                "KAFKA_SASL_MECHANISM", "SCRAM-SHA-512"
            ).strip().upper(),
            usuario=os.environ.get("KAFKA_USUARIO", "bmt-ingesta").strip(),
            password=os.environ.get("KAFKA_PASSWORD", ""),
            ca=ca,
            topic_cves=os.environ.get("KAFKA_TOPIC_CVES", "vigilante.cves").strip(),
            topic_incibe_avisos=os.environ.get(
                "KAFKA_TOPIC_INCIBE_AVISOS", "vigilante.incibe.avisos"
            ).strip(),
            topic_incibe_vulnerabilidades=os.environ.get(
                "KAFKA_TOPIC_INCIBE_VULNERABILIDADES",
                "vigilante.incibe.vulnerabilidades",
            ).strip(),
            topic_scraping_log=os.environ.get(
                "KAFKA_TOPIC_SCRAPING_LOG", "vigilante.scraping.log"
            ).strip(),
            topic_dlq=os.environ.get("KAFKA_TOPIC_DLQ", "vigilante.dlq").strip(),
            log_formato=log_formato,
            group_id=os.environ.get(
                "KAFKA_GROUP_ID", "bmt-ingesta-consumidor"
            ).strip(),
        )


def _conf_seguridad(cfg):
    """Genera las claves de seguridad de librdkafka según el protocolo."""
    conf = {"bootstrap.servers": cfg.bootstrap_servers}
    if cfg.security_protocol == "PLAINTEXT":
        return conf

    conf["security.protocol"] = cfg.security_protocol
    if "SASL" in cfg.security_protocol:
        if not cfg.usuario or not cfg.password:
            raise ValueError(
                "Faltan KAFKA_USUARIO o KAFKA_PASSWORD para autenticación SASL."
            )
        conf["sasl.mechanism"] = cfg.sasl_mechanism
        conf["sasl.username"] = cfg.usuario
        conf["sasl.password"] = cfg.password

    if "SSL" in cfg.security_protocol:
        if not cfg.ca:
            raise ValueError("Falta KAFKA_CA para validar TLS contra el broker.")
        if not Path(cfg.ca).is_file():
            raise FileNotFoundError(f"No existe el certificado CA: {cfg.ca}")
        conf["ssl.ca.location"] = cfg.ca
    return conf


def conf_librdkafka_productor(cfg):
    """Configuración de `confluent_kafka.Producer` con entregas fiables."""
    conf = _conf_seguridad(cfg)
    conf.update({
        "acks": "all",
        "enable.idempotence": True,
        "compression.type": "gzip",
        "linger.ms": 20,
        "batch.size": 65536,
    })
    return conf


def conf_librdkafka_consumidor(cfg, group_id=None):
    """Configuración de `confluent_kafka.Consumer` con commit manual."""
    conf = _conf_seguridad(cfg)
    conf.update({
        "group.id": group_id or cfg.group_id,
        "auto.offset.reset": "earliest",
        "enable.auto.commit": False,
    })
    return conf
