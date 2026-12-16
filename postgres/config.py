"""Carga de configuración y credenciales de PostgreSQL desde entorno y ficheros .env."""
from dataclasses import dataclass, field
import os
from pathlib import Path

from mensajeria.config import RAIZ, cargar_fichero_env

RUTA_SECRETO_POSTGRES_DEFECTO = Path("~/bmt-secrets/postgres-ingesta.env")


def _leer_entorno_aislado(ruta_env):
    """Lee un fichero KEY=VALUE en un diccionario, sin cambiar `os.environ`."""
    ruta = Path(ruta_env).expanduser()
    if not ruta.is_file():
        raise FileNotFoundError(f"No existe el fichero de configuración PostgreSQL: {ruta}")
    valores = {}
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        limpia = linea.strip()
        if not limpia or limpia.startswith("#") or "=" not in limpia:
            continue
        clave, valor = limpia.split("=", 1)
        valor = valor.strip()
        if len(valor) >= 2 and valor[0] == valor[-1] and valor[0] in ("'", '"'):
            valor = valor[1:-1]
        valores[clave.strip()] = valor
    return valores


def cargar_entorno_postgres(ruta_env=None):
    """Carga el .env local (si existe) y el fichero de secretos de PostgreSQL."""
    if ruta_env is not None:
        cargar_fichero_env(ruta_env, sobreescribir=False)
        return
    cargar_fichero_env(RAIZ / ".env", sobreescribir=False)
    ruta_secreto = os.environ.get(
        "POSTGRES_ENV_FILE", str(RUTA_SECRETO_POSTGRES_DEFECTO)
    )
    cargar_fichero_env(ruta_secreto, sobreescribir=False)


@dataclass(frozen=True)
class ConfigPostgres:
    """Parámetros de conexión a la base de datos PostgreSQL."""

    host: str
    port: int
    database: str
    user: str
    password: str = field(repr=False)

    @classmethod
    def desde_entorno(cls, ruta_env=None):
        """Construye la configuración leyendo variables PG* y ficheros .env."""
        cargar_entorno_postgres(ruta_env=ruta_env)
        puerto_raw = os.environ.get("PGPORT", "5432").strip() or "5432"
        return cls(
            host=os.environ.get("PGHOST", "127.0.0.1").strip(),
            port=int(puerto_raw),
            database=os.environ.get("PGDATABASE", "vigilante").strip(),
            user=os.environ.get("PGUSER", "bmt_ingesta").strip(),
            password=os.environ.get("PGPASSWORD", ""),
        )

    @classmethod
    def desde_fichero_aislado(cls, ruta_env):
        """Carga credenciales independientes sin sobrescribir las del proceso.

        Sirve para separar la conexión escritora de la conexión de solo lectura
        que el agente ya mantiene en `os.environ`.
        """
        valores = _leer_entorno_aislado(ruta_env)
        puerto_raw = valores.get("PGPORT", "5432").strip() or "5432"
        return cls(
            host=valores.get("PGHOST", "127.0.0.1").strip(),
            port=int(puerto_raw),
            database=valores.get("PGDATABASE", "vigilante").strip(),
            user=valores.get("PGUSER", "").strip(),
            password=valores.get("PGPASSWORD", ""),
        )

    def parametros_conexion(self):
        """Devuelve un diccionario válido para `psycopg.connect(**params)`."""
        if not self.user or not self.database or not self.password:
            raise ValueError(
                "Faltan PGUSER, PGDATABASE o PGPASSWORD para conectar con PostgreSQL."
            )
        return {
            "host": self.host,
            "port": self.port,
            "dbname": self.database,
            "user": self.user,
            "password": self.password,
        }
