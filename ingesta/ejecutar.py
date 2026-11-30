"""Lanza las fuentes definidas en ingesta/config/fuentes.yml.

Ejemplos (desde la raíz del repo):
    python -m ingesta.ejecutar incibe_avisos --max-paginas 2
    python -m ingesta.ejecutar incibe_avisos --completa
    python -m ingesta.ejecutar --todas
"""
import argparse
import importlib
import pkgutil

import yaml

from ingesta import scrapers
from ingesta.scrapers.base import RAIZ, REGISTRO


def cargar_plugins():
    """Importa todos los módulos de scrapers/ para que se registren solos."""
    for m in pkgutil.iter_modules(scrapers.__path__):
        importlib.import_module(f"ingesta.scrapers.{m.name}")


def main():
    cargar_plugins()
    ap = argparse.ArgumentParser(description="Ingesta de fuentes")
    ap.add_argument("fuente", nargs="?", help=f"una de: {', '.join(sorted(REGISTRO))}")
    ap.add_argument("--todas", action="store_true", help="ejecuta todas las fuentes activas")
    ap.add_argument("--max-paginas", type=int, help="limita las páginas del listado (pruebas)")
    ap.add_argument("--completa", action="store_true", help="no parar al encontrar páginas ya conocidas")
    ap.add_argument("--refrescar", action="store_true", help="volver a descargar también lo ya guardado")
    ap.add_argument("--dias", type=int, metavar="N",
                    help="ventana de los últimos N días contando hoy: desde = hoy-(N-1), hasta = hoy")
    ap.add_argument("--desde", metavar="AAAA-MM-DD", help="inicio de la ventana de publicación")
    ap.add_argument("--hasta", metavar="AAAA-MM-DD", help="fin de la ventana de publicación")
    ap.add_argument("--forzar", action="store_true", help="ignora los límites de volumen de la ventana")
    args = ap.parse_args()

    config = yaml.safe_load((RAIZ / "ingesta" / "config" / "fuentes.yml").read_text(encoding="utf-8"))
    nombres = [n for n, c in config.items() if c.get("activa")] if args.todas else [args.fuente]
    if not nombres or nombres == [None]:
        ap.error("indica una fuente o usa --todas")
    if args.todas and (args.dias or args.desde or args.hasta):
        ap.error("--dias/--desde/--hasta se usan con una sola fuente")
    for nombre in nombres:
        if nombre not in REGISTRO or nombre not in config:
            ap.error(f"fuente desconocida: {nombre}")
        fuente = REGISTRO[nombre](config[nombre])
        if hasattr(fuente, "configurar_ventana"):
            try:
                fuente.configurar_ventana(args.desde, args.hasta, args.dias,
                                          forzar=args.forzar)
            except ValueError as e:
                ap.error(str(e))
        elif args.dias or args.desde or args.hasta:
            ap.error(f"{nombre} no admite ventana de fechas")
        fuente.ejecutar(max_paginas=args.max_paginas, completa=args.completa,
                        refrescar=args.refrescar)


if __name__ == "__main__":
    main()