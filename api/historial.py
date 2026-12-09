"""Historial de preguntas en Elasticsearch (alias vigilante-historial, ILM: borrado a los 90 días).

Escribe con su propia API key, bmt-api-historial, que solo puede AÑADIR documentos (create_doc) en
vigilante-historial: ni leer, ni reescribir, ni borrar. Así el historial sirve de auditoría aunque la API
se vea comprometida. Lee con la key de solo lectura de la API (bmt-api-reader).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

ENV_ES_HISTORIAL = Path("~/bmt-secrets/es-api-historial.env").expanduser()
ALIAS = "vigilante-historial"
PATRON_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def clave_de(ruta: Path) -> str:
    """Lee ES_API_KEY_ENCODED de un .env sin meterlo en os.environ (ahí ya está la key de lectura)."""
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        if linea.startswith("ES_API_KEY_ENCODED="):
            return linea.split("=", 1)[1].strip().strip("'\"")
    raise SystemExit(f"No hay ES_API_KEY_ENCODED en {ruta}")


def tipo_fuente(url: str) -> str:
    if "incibe.es" in url:
        return "incibe"
    if "nvd.nist.gov" in url:
        return "nvd"
    if "cisa.gov" in url:
        return "cisa"
    return "otra"


def documento(*, usuario, pregunta: str, resultado: dict, conversation_id: str, turn_id: str) -> dict:
    """Documento con el mapping estricto de la plantilla vigilante-historial (version_esquema 2)."""
    fuentes = []
    for url in resultado.get("fuentes", [])[:50]:
        cve = PATRON_CVE.search(url)
        fuentes.append({"fuente": tipo_fuente(url), "url": url, "cve_id": cve.group(0).upper() if cve else None})
    texto = f"{pregunta} {resultado.get('respuesta', '')}"
    return {
        "@timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "conversation_id": conversation_id,
        "turn_id": turn_id,
        "usuario_id": usuario.usuario_id,
        "rol": usuario.rol,
        "pregunta": pregunta,
        "respuesta": resultado.get("respuesta", ""),
        "cve_ids": sorted({c.upper() for c in PATRON_CVE.findall(texto)})[:50],
        "fuentes": fuentes,
        "herramientas": [p["herramienta"] for p in resultado.get("pasos", [])],
        "traza": resultado.get("pasos", []),
        "duracion_ms": resultado.get("ms", 0),
    }


class Historial:
    def __init__(self, es_escritura, es_lectura):
        self.w, self.r = es_escritura, es_lectura

    @classmethod
    def desde_entorno(cls):
        from rag.fragmentos import ES
        escritura = ES()
        escritura.s.headers["Authorization"] = f"ApiKey {clave_de(ENV_ES_HISTORIAL)}"
        return cls(escritura, ES())

    def guardar(self, doc: dict) -> None:
        # op_type=create sin id: basta el permiso create_doc y nunca puede pisar un documento existente
        self.w.pedir("POST", f"/{ALIAS}/_doc?op_type=create", json=doc)

    def leer(self, *, usuario_id: str | None, conversation_id: str | None, limite: int) -> list[dict]:
        filtros = []
        if usuario_id:
            filtros.append({"term": {"usuario_id": usuario_id}})
        if conversation_id:
            filtros.append({"term": {"conversation_id": conversation_id}})
        resp = self.r.pedir("POST", f"/{ALIAS}/_search", json={
            "size": limite, "sort": [{"@timestamp": "desc"}], "query": {"bool": {"filter": filtros}}})
        return [h["_source"] for h in resp["hits"]["hits"]]
