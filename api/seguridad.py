"""Usuarios, roles y tokens de la API.

Cada persona tiene un token propio (Authorization: Bearer <token>). En el servidor solo se guarda el SHA-256
del token, nunca el token: si alguien lee el fichero no puede hacerse pasar por nadie.
El historial guarda un ID seudónimo (u-xxxxxxxx) y el rol, nunca nombres (RGPD).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

FICHERO_USUARIOS = Path("~/bmt-secrets/api-usuarios.json").expanduser()

TODAS = frozenset({
    "ver_inventario", "consultar_afectados", "priorizar", "detalle_cve",
    "buscar_documentacion", "consultar_explotabilidad",
})
PUBLICAS = frozenset({"detalle_cve", "buscar_documentacion", "consultar_explotabilidad"})
SOLO_ADMIN = frozenset({"ejecutar_explotabilidad"})

# rol -> herramientas del agente que puede usar y si puede ver el historial de todos
ROLES = {
    "invitado": {"herramientas": PUBLICAS, "historial_de_todos": False},  # solo avisos y CVE públicos
    "analista": {"herramientas": TODAS, "historial_de_todos": False},     # + inventario de la empresa
    "admin": {"herramientas": TODAS | SOLO_ADMIN, "historial_de_todos": True},  # + ejecución e historial
}
PATRON_USUARIO = re.compile(r"^u-[0-9a-f]{8}$")
PATRON_HUELLA = re.compile(r"^[0-9a-f]{64}$")  # SHA-256 en hexadecimal


@dataclass(frozen=True)
class Usuario:
    usuario_id: str
    rol: str

    @property
    def herramientas(self) -> frozenset[str]:
        return ROLES[self.rol]["herramientas"]

    @property
    def ve_todo_el_historial(self) -> bool:
        return ROLES[self.rol]["historial_de_todos"]


def huella(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def cargar_usuarios(ruta: Path = FICHERO_USUARIOS) -> dict[str, Usuario]:
    """{sha256 del token: Usuario}. Se niega a arrancar si el fichero lo puede leer otro usuario."""
    if not ruta.is_file():
        raise SystemExit(f"Falta {ruta}: crea un usuario con python -m api.crear_token --rol admin")
    if os.name == "posix" and ruta.stat().st_mode & 0o077:
        raise SystemExit(f"{ruta} tiene permisos demasiado abiertos (debe ser 600)")
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    usuarios = {}
    for u in datos.get("usuarios", []):
        if u.get("revocado"):
            continue
        if (u.get("rol") not in ROLES or not PATRON_USUARIO.match(str(u.get("usuario_id", "")))
                or not PATRON_HUELLA.match(str(u.get("token_sha256", "")))):  # revisión de Diego (#31)
            raise SystemExit(f"Usuario mal definido en {ruta}: {u.get('usuario_id')}")
        usuarios[u["token_sha256"]] = Usuario(u["usuario_id"], u["rol"])
    return usuarios


def autenticar(token: str | None, usuarios: dict[str, Usuario]) -> Usuario | None:
    """Compara la huella con todas las guardadas en tiempo constante (sin cortar en la primera)."""
    if not token or len(token) > 200:
        return None
    h = huella(token)
    encontrado = None
    for guardada, usuario in usuarios.items():
        if hmac.compare_digest(guardada, h):
            encontrado = usuario
    return encontrado
