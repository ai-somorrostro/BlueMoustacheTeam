"""Carga de configuración y credenciales de PostgreSQL desde entorno y ficheros .env."""
from dataclasses import dataclass, field
import os
from pathlib import Path

from mensajeria.config import RAIZ, cargar_fichero_env

RUTA_SECRETO_POSTGRES_DEFECTO = Path("~/bmt-secrets/postgres-ingesta.env")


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
