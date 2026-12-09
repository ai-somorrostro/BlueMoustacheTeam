"""Fragmentos para el RAG: lee CVE y avisos de Elasticsearch, los trocea, calcula
sus embeddings con bmt-embed (BAAI/bge-m3 en vLLM) y los guarda en vigilante-fragmentos.

Se lanza en g4-gpu (bmt-embed solo escucha en 127.0.0.1:8001):

    python -m rag.fragmentos --prueba                 # 3 documentos por fuente, sin escribir nada
    python -m rag.fragmentos --cves todos --limite 50 # prueba real con la muestra
    python -m rag.fragmentos                          # carga normal (CVE seleccionados + INCIBE)

Idempotente: cada fragmento tiene _id = fuente:id:n, así que relanzarlo sobrescribe.
Secretos: ~/bmt-secrets/es-ingest.env (API key bmt-ingest) y ~/bmt-secrets/vllm.env.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

ES_HOSTS = ["https://192.168.136.208:9200", "https://192.168.136.191:9200", "https://192.168.136.222:9200"]
CA = Path("~/bmt-secrets/es-certs/ca.crt").expanduser()
ENV_ES = Path("~/bmt-secrets/es-ingest.env").expanduser()
ENV_VLLM = Path("~/bmt-secrets/vllm.env").expanduser()
INDICE_DESTINO = "vigilante-fragmentos"
MODELO = "bmt-embed"
DIMENSIONES = 1024

# Troceado: los avisos de INCIBE miden de 24 a 4.420 caracteres (mediana 1.732, muestra del 3/12).
# Trozos de hasta 1.500 caracteres con 200 de solape: caben de sobra en bge-m3 y cada trozo
# habla de una sola cosa, que es lo que mejor recupera la búsqueda por similitud.
MAX_CARACTERES = 1500
SOLAPE = 200
LOTE_EMBEDDINGS = 64
LOTE_LECTURA = 500
ANIOS_RECIENTES = 2
# Pausa entre escrituras: los nodos de ES (2 vCPU, 4 GB) se saturaron el 4/12 escribiendo vectores sin parar
PAUSA_DEFECTO = 1.0

FUENTES = {
    "cves": "vigilante-cves",
    "avisos": "vigilante-incibe-avisos",
    "vulnerabilidades": "vigilante-incibe-vulnerabilidades",
}
ESPERAR_Y_REINTENTAR = {429, 502, 503, 504}   # ES saturado o reiniciándose: no es un error del documento
PATRON_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

log = logging.getLogger("fragmentos")


# --------------------------------------------------------------- configuración ---
def cargar_env(ruta: Path) -> None:
    """Lee un fichero KEY=VALUE en os.environ (sin imprimir nada)."""
    if not ruta.is_file():
        sys.exit(f"Falta {ruta}")
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if linea and not linea.startswith("#") and "=" in linea:
            clave, valor = linea.split("=", 1)
            os.environ.setdefault(clave.strip(), valor.strip().strip("'\""))


# ------------------------------------------------------------- texto y troceado ---
def limpiar(valor) -> str:
    """Convierte cualquier campo a texto de una línea por párrafo, sin espacios sobrantes."""
    if valor is None:
        return ""
    if isinstance(valor, list):
        valor = "\n".join(limpiar(v) for v in valor)
    texto = str(valor).replace("\r", "").replace("*** Pendiente de traducción ***", "")  # marca de INCIBE, es ruido
    texto = re.sub(r"[ \t]+", " ", texto)
    texto = re.sub(r"\n{3,}", "\n\n", texto)
    return texto.strip()


def trocear(texto: str, maximo: int = MAX_CARACTERES, solape: int = SOLAPE) -> list[str]:
    """Parte el texto en trozos de hasta `maximo` caracteres, cortando en fin de párrafo o
    de frase cuando se puede, y repitiendo `solape` caracteres para no perder contexto."""
    texto = texto.strip()
    if len(texto) <= maximo:
        return [texto] if texto else []
    trozos, inicio = [], 0
    while inicio < len(texto):
        fin = min(inicio + maximo, len(texto))
        if fin < len(texto):
            ventana = texto[inicio:fin]
            corte = max(ventana.rfind("\n\n"), ventana.rfind(". "), ventana.rfind("\n"))
            if corte > maximo // 2:          # solo si el corte no deja un trozo ridículo
                fin = inicio + corte + 1
        trozo = texto[inicio:fin].strip()
        if trozo:
            trozos.append(trozo)
        if fin >= len(texto):
            break
        # El solape empieza en un límite de palabra (si no, el trozo siguiente empezaría a mitad de palabra)
        nuevo = max(fin - solape, inicio + 1)
        limites = [x for x in (texto.find(" ", nuevo), texto.find("\n", nuevo)) if nuevo <= x < fin]
        inicio = min(limites) + 1 if limites else nuevo
    return trozos


def cves_en(*valores) -> list[str]:
    """Todos los identificadores CVE que aparecen en los valores, en mayúsculas y sin repetir."""
    vistos = []
    for v in valores:
        for c in PATRON_CVE.findall(json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v):
            c = c.upper()
            if c not in vistos:
                vistos.append(c)
    return vistos


def texto_cve(d: dict) -> tuple[str, str]:
    """Cabecera y cuerpo de un CVE. La cabecera se repite en cada trozo."""
    cabecera = d.get("cve_id", "")
    partes = []
    for version in ("v40", "v31", "v30", "v2"):
        if d.get(f"cvss_{version}_puntuacion") is not None:
            partes.append(f"Gravedad CVSS {version[1]}.{version[2:] or '0'}: "
                          f"{d.get(f'cvss_{version}_gravedad') or ''} ({d[f'cvss_{version}_puntuacion']}).")
            break
    if d.get("gravedad_incibe"):
        partes.append(f"Gravedad según INCIBE: {d['gravedad_incibe']}.")
    partes.append(limpiar(d.get("descripcion_es") or d.get("descripcion")))
    if d.get("cwe"):
        partes.append(f"Debilidad: {limpiar(d['cwe'])} {limpiar(d.get('cwe_nombres'))}".strip() + ".")
    if d.get("en_kev"):
        kev = f"Explotada activamente (CISA KEV): {limpiar(d.get('kev_nombre'))}."
        if d.get("kev_accion"):
            kev += f" Acción requerida: {limpiar(d['kev_accion'])}"
        if d.get("kev_fecha_limite"):
            kev += f" Fecha límite: {d['kev_fecha_limite']}."
        partes.append(kev)
    if d.get("epss") is not None:
        partes.append(f"EPSS (probabilidad de explotación en 30 días): {d['epss']:.4f}.")
    return cabecera, "\n".join(p for p in partes if p)


def texto_incibe(d: dict) -> tuple[str, str]:
    """Cabecera y cuerpo de un aviso o una vulnerabilidad de INCIBE-CERT."""
    cabecera = limpiar(d.get("titulo") or d.get("cve_id") or d.get("id"))
    partes = []
    if d.get("gravedad") or d.get("importancia_texto"):
        partes.append(f"Gravedad: {d.get('gravedad') or d.get('importancia_texto')}.")
    if d.get("recursos_afectados"):
        partes.append(f"Recursos afectados: {limpiar(d['recursos_afectados'])}")
    for campo in ("descripcion_es", "descripcion", "detalle"):
        if d.get(campo) and limpiar(d[campo]) not in "\n".join(partes):
            partes.append(limpiar(d[campo]))
    if d.get("solucion"):
        partes.append(f"Solución: {limpiar(d['solucion'])}")
    return cabecera, "\n\n".join(p for p in partes if p)


def fragmentos_de(fuente: str, doc_id: str, d: dict) -> list[dict]:
    """Convierte un documento de ES en sus fragmentos (sin embedding todavía)."""
    if fuente == "cves":
        cabecera, cuerpo = texto_cve(d)
        cve_ids = [d["cve_id"].upper()] if d.get("cve_id") else []
        fecha = d.get("publicado")
    else:
        cabecera, cuerpo = texto_incibe(d)
        # Los CVE también se buscan en el texto: muchos avisos solo los nombran en la descripción o el detalle
        cve_ids = cves_en(d.get("cve_id"), d.get("id"), d.get("cves"), d.get("titulo"), d.get("descripcion"),
                          d.get("descripcion_es"), d.get("detalle"), d.get("solucion"), d.get("recursos_afectados"))
        fecha = d.get("fecha") or d.get("publicado")
    url = d.get("url_incibe") or d.get("url")
    salida = []
    # Cada trozo lleva la cabecera (CVE o título del aviso) para que no pierda de qué habla.
    # La cabecera se acota a 300 caracteres para que siempre quede sitio para el cuerpo (revisión de Sendoa).
    cabecera = cabecera[:300]
    for n, trozo in enumerate(trocear(cuerpo, MAX_CARACTERES - len(cabecera) - 2)):
        salida.append({
            "fragmento_id": f"{fuente}:{doc_id}:{n}",
            "texto": f"{cabecera}\n{trozo}" if cabecera else trozo,
            "cve_ids": cve_ids,
            "fuente": fuente,
            "fecha": fecha,
            "url": url,
        })
    return salida


# ------------------------------------------------------------ Elasticsearch ---
class ES:
    """Cliente mínimo con API key, CA del equipo y cambio de nodo si uno no responde."""

    def __init__(self, limpiar: bool = False):
        self.limpiar = limpiar
        self.s = requests.Session()
        self.s.headers["Authorization"] = f"ApiKey {os.environ['ES_API_KEY_ENCODED']}"
        self.s.verify = str(CA)

    def pedir(self, metodo: str, ruta: str, **kw) -> dict:
        """Prueba los 3 nodos. Si ES está saturado (429/502/503/504) espera y reintenta, hasta 3 vueltas
        (revisión de Sendoa): así una carga larga no se corta por un momento de presión."""
        ultimo = None
        for vuelta in range(3):
            for host in ES_HOSTS:
                try:
                    r = self.s.request(metodo, host + ruta, timeout=120, **kw)
                except requests.RequestException as e:
                    ultimo = e
                    log.warning("nodo %s sin respuesta (%s), pruebo el siguiente", host, type(e).__name__)
                    continue
                if r.status_code in ESPERAR_Y_REINTENTAR:
                    ultimo = f"HTTP {r.status_code}"
                    log.warning("nodo %s saturado (HTTP %s), pruebo el siguiente", host, r.status_code)
                    continue
                if r.status_code >= 400:
                    raise RuntimeError(f"{metodo} {ruta}: HTTP {r.status_code} {r.text[:300]}")
                return r.json()
            if vuelta < 2:
                log.warning("ES no acepta la petición (%s): espero %d s y reintento", ultimo, 15 * (vuelta + 1))
                time.sleep(15 * (vuelta + 1))
        raise RuntimeError(f"ningún nodo de ES responde: {ultimo}")

    def leer(self, indice: str, consulta: dict, limite: int | None):
        """Recorre el índice por páginas (scroll). Devuelve (id, _source)."""
        tam = min(LOTE_LECTURA, limite) if limite else LOTE_LECTURA
        resp = self.pedir("POST", f"/{indice}/_search?scroll=5m", json={"size": tam, "query": consulta})
        leidos, scroll = 0, resp.get("_scroll_id")
        try:
            while resp["hits"]["hits"]:
                for h in resp["hits"]["hits"]:
                    yield h["_id"], h["_source"]
                    leidos += 1
                    if limite and leidos >= limite:
                        return
                resp = self.pedir("POST", "/_search/scroll", json={"scroll": "5m", "scroll_id": scroll})
                scroll = resp.get("_scroll_id")
        finally:
            if scroll:
                try:
                    self.pedir("DELETE", "/_search/scroll", json={"scroll_id": scroll})
                except RuntimeError:
                    pass

    def purgar_rechazados(self) -> int:
        """Borra de vigilante-fragmentos los trozos de CVE que hoy están Rejected (revisión de Diego en #25):
        el filtro NO_RECHAZADOS evita vectorizarlos de nuevo, pero no quita los que ya se cargaron antes
        (o los que el NVD rechace después). Solo toca fragmentos de fuente cves: los avisos de INCIBE que
        mencionen un CVE rechazado se quedan. Usa el privilegio delete que la key ya tiene en ese índice.
        Sin refresh=true: forzar el refresco pide el privilegio maintenance, que la key de ingesta no tiene
        a propósito (ES devuelve 403); el índice refresca solo cada 30 s."""
        ids = [doc_id for doc_id, _ in self.leer(FUENTES["cves"], NO_RECHAZADOS, None)]
        borrados = 0
        for i in range(0, len(ids), 5000):
            consulta = {"bool": {"filter": [{"term": {"fuente": "cves"}}, {"terms": {"cve_ids": ids[i:i + 5000]}}]}}
            resp = self.pedir("POST", f"/{INDICE_DESTINO}/_delete_by_query?conflicts=proceed&refresh=false",
                              json={"query": consulta})
            borrados += resp.get("deleted", 0)
        log.info("CVE rechazados: %d en %s, %d fragmentos suyos borrados de %s",
                 len(ids), FUENTES["cves"], borrados, INDICE_DESTINO)
        return borrados

    def guardar(self, fragmentos: list[dict]) -> int:
        """Escribe con _bulk (acción index: sobrescribe si ya existe). Devuelve los errores."""
        lineas = []
        ahora = datetime.now(timezone.utc).isoformat()
        for f in fragmentos:
            lineas.append(json.dumps({"index": {"_index": INDICE_DESTINO, "_id": f["fragmento_id"]}}))
            lineas.append(json.dumps({**f, "@timestamp": ahora}, ensure_ascii=False))
        resp = self.pedir("POST", "/_bulk", data=("\n".join(lineas) + "\n").encode("utf-8"),
                          headers={"Content-Type": "application/x-ndjson"})
        errores = [i["index"]["error"] for i in resp["items"] if "error" in i["index"]]
        for e in errores[:3]:
            log.error("ES rechazó un fragmento: %s", str(e)[:300])
        self.borrar_sobrantes(fragmentos)
        return len(errores)

    def borrar_sobrantes(self, fragmentos: list[dict]) -> None:
        """Si un documento ahora tiene menos trozos que antes, borra los que sobran (revisión de Diego).
        Ejemplo: un aviso pasa de 3 trozos a 2 -> se borra avisos:id:2. Solo mira documentos de varios
        trozos o de INCIBE (los CVE de un trozo no pueden dejar sobrantes salvo que antes tuvieran más,
        caso raro que se arregla con --limpiar). Necesita el privilegio delete solo en vigilante-fragmentos."""
        por_doc: dict[str, list[str]] = {}
        for f in fragmentos:
            doc = f["fragmento_id"].rsplit(":", 1)[0]
            por_doc.setdefault(doc, []).append(f["fragmento_id"])
        revisar = {d: ids for d, ids in por_doc.items() if len(ids) > 1 or not d.startswith("cves:") or self.limpiar}
        if not revisar:
            return
        consulta = {"bool": {
            "should": [{"prefix": {"fragmento_id": d + ":"}} for d in revisar],
            "minimum_should_match": 1,
            "must_not": [{"ids": {"values": [i for ids in revisar.values() for i in ids]}}]}}
        resp = self.pedir("POST", f"/{INDICE_DESTINO}/_delete_by_query?conflicts=proceed&refresh=false",
                          json={"query": consulta})
        if resp.get("deleted"):
            log.info("  borrados %d trozos sobrantes de versiones anteriores", resp["deleted"])


NO_RECHAZADOS = {"term": {"estado": "Rejected"}}


def consulta_cves(modo: str) -> dict:
    """Qué CVE se vectorizan. 'seleccion' = KEV + recientes + los que cita INCIBE
    (los del inventario se añaden con --cves-extra). 'todos' = sin filtro."""
    # Los CVE rechazados (estado Rejected) no son vulnerabilidades reales: nunca se vectorizan
    if modo == "todos":
        return {"bool": {"must_not": [NO_RECHAZADOS]}}
    desde = (datetime.now(timezone.utc) - timedelta(days=365 * ANIOS_RECIENTES)).date().isoformat()
    return {"bool": {"should": [
        {"term": {"en_kev": True}},
        {"range": {"publicado": {"gte": desde}}},
        {"exists": {"field": "url_incibe"}},
    ], "minimum_should_match": 1, "must_not": [NO_RECHAZADOS]}}


# ------------------------------------------------------------------ embeddings ---
class Embeddings:
    def __init__(self):
        self.url = os.environ["VLLM_EMBED_URL"].rstrip("/") + "/embeddings"
        self.s = requests.Session()
        self.s.headers["Authorization"] = f"Bearer {os.environ['VLLM_API_KEY']}"

    def calcular(self, textos: list[str]) -> list[list[float]]:
        for intento in range(3):
            try:
                r = self.s.post(self.url, json={"model": MODELO, "input": textos}, timeout=300)
                r.raise_for_status()
                datos = sorted(r.json()["data"], key=lambda x: x["index"])
                vectores = [d["embedding"] for d in datos]
                if len(vectores) != len(textos) or any(len(v) != DIMENSIONES for v in vectores):
                    raise RuntimeError("respuesta de bmt-embed con tamaño inesperado")
                return vectores
            except (requests.RequestException, RuntimeError) as e:
                if intento == 2:
                    raise
                log.warning("bmt-embed falló (%s), reintento en 10 s", e)
                time.sleep(10)
        return []


# ------------------------------------------------------------------- programa ---
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fuentes", default="cves,avisos,vulnerabilidades")
    ap.add_argument("--cves", choices=["seleccion", "todos"], default="seleccion")
    ap.add_argument("--cves-extra", type=Path, help="fichero con un CVE por línea (p. ej. los del inventario)")
    ap.add_argument("--limite", type=int, help="máximo de documentos por fuente (pruebas)")
    ap.add_argument("--pausa", type=float, default=PAUSA_DEFECTO, help="segundos de pausa tras cada lote escrito en ES (no saturar los nodos)")
    ap.add_argument("--limpiar", action="store_true", help="busca trozos sobrantes también en los CVE de un solo trozo (más lento)")
    ap.add_argument("--prueba", action="store_true", help="3 documentos por fuente, enseña los fragmentos y no escribe")
    ap.add_argument("--purgar-rechazados", action="store_true",
                    help="solo borra los fragmentos de CVE Rejected (sin vectorizar nada) y termina")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    cargar_env(ENV_ES)
    cargar_env(ENV_VLLM)
    es, emb = ES(limpiar=args.limpiar), Embeddings()
    limite = 3 if args.prueba else args.limite
    if args.purgar_rechazados:
        es.purgar_rechazados()
        return 0

    total_docs = total_frag = total_err = 0
    inicio = time.time()
    for fuente in [f.strip() for f in args.fuentes.split(",") if f.strip()]:
        if fuente not in FUENTES:
            sys.exit(f"fuente desconocida: {fuente} (válidas: {', '.join(FUENTES)})")
        if fuente == "cves" and not args.prueba:
            es.purgar_rechazados()  # cada carga de CVE deja el índice sin rechazados (también los nuevos del NVD)
        consulta = consulta_cves(args.cves) if fuente == "cves" else {"match_all": {}}
        if fuente == "cves" and args.cves_extra:
            extra = [l.strip().upper() for l in args.cves_extra.read_text().splitlines() if l.strip()]
            consulta = {"bool": {"should": [consulta, {"terms": {"cve_id": extra}}], "minimum_should_match": 1,
                                 "must_not": [NO_RECHAZADOS]}}
        pendientes, docs = [], 0

        def vaciar():
            nonlocal pendientes
            if not pendientes:
                return 0, 0
            vectores = emb.calcular([p["texto"] for p in pendientes])
            for p, v in zip(pendientes, vectores):
                p["embedding"] = v
            err = 0 if args.prueba else es.guardar(pendientes)
            if not args.prueba and args.pausa:
                time.sleep(args.pausa)
            n = len(pendientes)
            pendientes = []
            return n, err

        frag = err = 0
        # Primero se leen todos los documentos y se cierra la lectura: si se calculan embeddings y se escribe
        # mientras el scroll está abierto, ES lo da por caducado (404 search_context_missing, 4/12).
        leidos = list(es.leer(FUENTES[fuente], consulta, limite))
        log.info("%-16s %6d documentos leídos de %s", fuente, len(leidos), FUENTES[fuente])
        t0, aviso = time.time(), 0
        for doc_id, d in leidos:
            docs += 1
            if docs - aviso >= 2000:          # progreso cada 2.000 documentos
                aviso = docs
                log.info("  %s: %d/%d documentos, %d fragmentos, %.0f s", fuente, docs, len(leidos), frag, time.time() - t0)
            nuevos = fragmentos_de(fuente, doc_id, d)
            if args.prueba:
                for f in nuevos:
                    print(f"\n--- {f['fragmento_id']} · cve_ids={f['cve_ids']} · {len(f['texto'])} caracteres\n{f['texto'][:600]}")
            pendientes.extend(nuevos)
            if len(pendientes) >= LOTE_EMBEDDINGS:
                n, e = vaciar(); frag += n; err += e
        if pendientes:
            n, e = vaciar(); frag += n; err += e
        log.info("%-16s %6d documentos -> %6d fragmentos, %d errores", fuente, docs, frag, err)
        total_docs, total_frag, total_err = total_docs + docs, total_frag + frag, total_err + err

    seg = time.time() - inicio
    modo = "PRUEBA (no se ha escrito nada)" if args.prueba else f"escritos en {INDICE_DESTINO}"
    log.info("TOTAL %d documentos -> %d fragmentos en %.0f s (%.1f fragmentos/s), %d errores · %s",
             total_docs, total_frag, seg, total_frag / seg if seg else 0, total_err, modo)
    return 1 if total_err else 0


if __name__ == "__main__":
    sys.exit(main())
