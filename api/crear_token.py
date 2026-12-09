"""Alta, listado y revocación de usuarios de la API (el token solo se enseña una vez, al crearlo).

    python -m api.crear_token --rol analista        crea un usuario y enseña su token
    python -m api.crear_token --listar              usuarios (ID seudónimo, rol, fecha); nunca tokens
    python -m api.crear_token --revocar u-1a2b3c4d  el token deja de valer al reiniciar la API

En el servidor se lanza como el usuario del servicio, para que el fichero quede suyo y con permisos 600:
    sudo -u bmt-api -H bash -c 'cd /opt/bmt-api && venv/bin/python -m api.crear_token --rol analista'
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

from api.seguridad import FICHERO_USUARIOS, ROLES, huella


def leer(ruta: Path) -> dict:
    return json.loads(ruta.read_text(encoding="utf-8")) if ruta.is_file() else {"usuarios": []}


def guardar(ruta: Path, datos: dict) -> None:
    """Escribe en un temporal con permisos 600 y lo renombra (nunca queda un fichero a medias ni abierto)."""
    ruta.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = ruta.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(datos, f, ensure_ascii=False, indent=2)
    os.replace(tmp, ruta)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    grupo = ap.add_mutually_exclusive_group(required=True)
    grupo.add_argument("--rol", choices=sorted(ROLES))
    grupo.add_argument("--listar", action="store_true")
    grupo.add_argument("--revocar", metavar="USUARIO_ID")
    ap.add_argument("--fichero", type=Path, default=FICHERO_USUARIOS)
    args = ap.parse_args(argv)
    datos = leer(args.fichero)

    if args.listar:
        for u in datos["usuarios"]:
            print(f"{u['usuario_id']}  {u['rol']:<9} creado {u['creado']}{'  REVOCADO' if u.get('revocado') else ''}")
        return 0
    if args.revocar:
        for u in datos["usuarios"]:
            if u["usuario_id"] == args.revocar:
                u["revocado"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                guardar(args.fichero, datos)
                print(f"{args.revocar} revocado. Reinicia la API: sudo systemctl restart bmt-api")
                return 0
        print(f"No existe {args.revocar}", file=sys.stderr)
        return 1

    existentes = {u["usuario_id"] for u in datos["usuarios"]}
    usuario_id = next(i for i in (f"u-{secrets.token_hex(4)}" for _ in range(100)) if i not in existentes)
    token = "bmtu_" + secrets.token_urlsafe(32)
    datos["usuarios"].append({"usuario_id": usuario_id, "rol": args.rol, "token_sha256": huella(token),
                              "creado": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    guardar(args.fichero, datos)
    print(f"Usuario {usuario_id} ({args.rol}) creado. Token (solo se enseña ahora, guárdalo en tu gestor):")
    print(token)
    print("Reinicia la API para que lo cargue: sudo systemctl restart bmt-api")
    return 0


if __name__ == "__main__":
    sys.exit(main())
