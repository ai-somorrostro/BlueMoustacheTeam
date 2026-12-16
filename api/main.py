"""API REST del Vigilante de vulnerabilidades (FastAPI). Documentación OpenAPI en /api/docs.

Escucha SOLO en 127.0.0.1:8080 de g4-gpu; desde fuera se llega por Nginx (HTTPS) en g4-lk y el túnel SSH:
    https://192.168.136.231/api/preguntar  ->  Nginx  ->  túnel  ->  127.0.0.1:8080/preguntar

    POST /preguntar   pregunta al agente (con las herramientas que permite el rol)       token
    GET  /historial   preguntas anteriores (las tuyas; admin: las de cualquiera)          token
    GET  /conversaciones            tus conversaciones (título, fechas), sin las que ocultaste      token
    PATCH /conversaciones/{id}       renombrar una conversación tuya                                 token
    DELETE /conversaciones/{id}      ocultarla de tu lista (el historial de auditoría no se borra)   token
    GET  /yo          quién eres para la API (ID seudónimo, rol y herramientas)           token
    GET  /salud       estado de Elasticsearch, PostgreSQL y los dos modelos de vLLM       sin token

Arranque (lo hace el servicio systemd bmt-api):
    uvicorn --factory api.main:app_produccion --host 127.0.0.1 --port 8080 --root-path /api
    (--root-path /api: Nginx quita el prefijo /api, así /docs pide /api/openapi.json y no /openapi.json)
"""

import json
import logging
import os
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from typing import Annotated, Callable

import requests
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from api.historial import estado_de, evento_conversacion
from api.seguridad import Usuario, autenticar

VERSION = "1.0.0"
# Una sola GPU: más preguntas a la vez solo alargan todas (vLLM las intercala, pero cada pregunta del agente son
# varias llamadas al LLM). Configurable sin tocar el código (revisión de Diego en #31); entre 1 y 8.
MAX_SIMULTANEAS = min(max(int(os.environ.get("BMT_API_MAX_SIMULTANEAS", "2")), 1), 8)


# --------------------------------------------------------------- logs JSON ---
class FormatoJSON(logging.Formatter):
    def format(self, r: logging.LogRecord) -> str:
        datos = {"ts": datetime.fromtimestamp(r.created, timezone.utc).isoformat(timespec="milliseconds"),
                 "nivel": r.levelname, "logger": r.name, "mensaje": r.getMessage()}
        datos.update(getattr(r, "extra_json", {}))
        if r.exc_info:
            datos["error"] = self.formatException(r.exc_info)[-2000:]
        return json.dumps(datos, ensure_ascii=False)


def configurar_logs() -> None:
    h = logging.StreamHandler(sys.stdout)
    h.setFormatter(FormatoJSON())
    raiz = logging.getLogger()
    raiz.handlers[:] = [h]
    raiz.setLevel(logging.INFO)
    logging.getLogger("uvicorn.access").disabled = True  # ya lo registra nuestro middleware, en JSON


log = logging.getLogger("api")


def registrar(mensaje: str, nivel: int = logging.INFO, **campos) -> None:
    log.log(nivel, mensaje, extra={"extra_json": campos})


# ----------------------------------------------------------------- modelos ---
class Pregunta(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    pregunta: str = Field(min_length=3, max_length=1000, examples=["¿Estoy afectado por CVE-2021-40438?"])
    conversation_id: uuid.UUID | None = Field(None, description="para agrupar varias preguntas de una conversación")


class Paso(BaseModel):
    paso: int
    herramienta: str
    argumentos: dict
    ms: int
    error: str | None = None


class Respuesta(BaseModel):
    respuesta: str
    fuentes: list[str]
    pasos: list[Paso]
    ms: int
    rol: str
    conversation_id: uuid.UUID
    turn_id: uuid.UUID
    historial_guardado: bool


class Titulo(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    titulo: str = Field(min_length=1, max_length=80, examples=["Apache de la intranet"])


class Conversacion(BaseModel):
    conversation_id: uuid.UUID
    titulo: str
    primera: str
    ultima: str
    turnos: int


class Yo(BaseModel):
    usuario_id: str
    rol: str
    herramientas: list[str]
    ve_todo_el_historial: bool


class Salud(BaseModel):
    estado: str
    componentes: dict[str, str]
    version: str


# ------------------------------------------------------------- dependencias ---
class Servicios:
    """Todo lo externo que usa la API (en los tests se cambia por falsos)."""

    def __init__(self, usuarios: dict[str, Usuario], crear_herramientas: Callable, llm, historial,
                 comprobaciones: dict[str, Callable[[], None]]):
        self.usuarios = usuarios
        self.crear_herramientas = crear_herramientas
        self.llm = llm
        self.historial = historial
        self.comprobaciones = comprobaciones


def servicios_reales() -> Servicios:
    from api.historial import Historial
    from api.seguridad import cargar_usuarios
    from rag.agente import LLM, crear_herramientas
    from rag.fragmentos import ES

    herramientas_prueba = crear_herramientas()  # carga los .env de solo lectura y comprueba que conecta
    herramientas_prueba.pg.close()
    llm = LLM()
    es = ES()

    def comprobar_es():
        es.pedir("GET", "/vigilante-cves/_count")

    def comprobar_pg():
        h = crear_herramientas()
        try:
            h._sql("SELECT 1 AS ok")
        finally:
            h.pg.close()

    def comprobar_vllm(variable):
        def comprobar():
            r = llm.s.get(os.environ[variable].rstrip("/") + "/models", timeout=5)
            r.raise_for_status()
        return comprobar

    return Servicios(cargar_usuarios(), crear_herramientas, llm, Historial.desde_entorno(), {
        "elasticsearch": comprobar_es, "postgresql": comprobar_pg,
        "vllm_llm": comprobar_vllm("VLLM_LLM_URL"), "vllm_embed": comprobar_vllm("VLLM_EMBED_URL")})


def crear_app(servicios: Servicios | Callable[[], Servicios] = servicios_reales) -> FastAPI:
    from rag.agente import responder

    @asynccontextmanager
    async def ciclo(_app):
        srv()  # falla al arrancar (y systemd lo ve) si faltan secretos o usuarios
        registrar("api_arrancada", version=VERSION)
        yield

    app = FastAPI(title="Vigilante de vulnerabilidades · Blue Mustache Team", version=VERSION, lifespan=ciclo,
                  description="Asistente RAG agéntico con modelos locales. Autenticación: `Authorization: "
                              "Bearer <token>` (un token por persona, rol invitado | analista | admin).")
    estado = {"s": servicios if isinstance(servicios, Servicios) else None}
    ocupado = threading.BoundedSemaphore(MAX_SIMULTANEAS)
    bearer = HTTPBearer(auto_error=False)

    def srv() -> Servicios:
        if estado["s"] is None:
            estado["s"] = servicios()
        return estado["s"]

    def usuario_actual(request: Request,
                       cred: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> Usuario:
        u = autenticar(cred.credentials if cred else None, srv().usuarios)
        if u is None:
            registrar("autenticacion_fallida", logging.WARNING, ip=request.client.host if request.client else None,
                      ruta=request.url.path, con_token=cred is not None)
            raise HTTPException(401, "Token ausente o no válido", headers={"WWW-Authenticate": "Bearer"})
        request.state.usuario = u
        return u

    @app.middleware("http")
    async def log_peticiones(request: Request, call_next):
        """Una línea JSON por petición (Kibana: peticiones, 401/403/503 por IP y por ruta). Un error no
        controlado se registra con su traza en JSON y al cliente solo le llega un 500 genérico."""
        t0 = time.monotonic()
        try:
            respuesta = await call_next(request)
        except Exception:
            log.exception("error_interno", extra={"extra_json": {"ruta": request.url.path}})
            respuesta = JSONResponse({"detail": "Error interno (registrado en el log)"}, status_code=500)
        u = getattr(request.state, "usuario", None)
        registrar("peticion", metodo=request.method, ruta=request.url.path, estado=respuesta.status_code,
                  ms=int((time.monotonic() - t0) * 1000), ip=request.client.host if request.client else None,
                  usuario_id=u.usuario_id if u else None, rol=u.rol if u else None)
        respuesta.headers["Cache-Control"] = "no-store"
        return respuesta

    @app.post("/preguntar", response_model=Respuesta, tags=["asistente"],
              responses={401: {"description": "sin token"}, 503: {"description": "ocupado o componente caído"}})
    def preguntar(p: Pregunta, u: Annotated[Usuario, Depends(usuario_actual)]):
        """Pregunta al agente. Usa solo las herramientas que permite tu rol y devuelve la respuesta, las
        fuentes citables y la traza (herramienta, argumentos y tiempo de cada paso)."""
        if not ocupado.acquire(blocking=False):
            raise HTTPException(503, "El asistente está ocupado, prueba en unos segundos",
                                headers={"Retry-After": "10"})
        try:
            s = srv()
            try:
                herramientas = s.crear_herramientas()  # conexión nueva por pregunta: sin estado entre usuarios
            except Exception:
                registrar("postgresql_no_disponible", logging.ERROR)
                raise HTTPException(503, "Base de datos no disponible")
            try:
                r = responder(p.pregunta, s.llm, herramientas, permitidas=set(u.herramientas),
                              rol=u.rol, solicitante=u.usuario_id)
            except requests.RequestException:
                registrar("vllm_no_disponible", logging.ERROR)
                raise HTTPException(503, "El modelo no responde")
            finally:
                herramientas.pg.close()
        finally:
            ocupado.release()

        conv, turno = p.conversation_id or uuid.uuid4(), uuid.uuid4()
        from api.historial import documento
        guardado = True
        try:
            s.historial.guardar(documento(usuario=u, pregunta=p.pregunta, resultado=r,
                                          conversation_id=str(conv), turn_id=str(turno)))
        except Exception as e:  # la respuesta no se pierde, pero queda registrado que no se guardó
            guardado = False
            # con turn_id y usuario se puede saber exactamente qué pregunta falta en el historial (revisión de Diego)
            registrar("historial_no_guardado", logging.ERROR, tipo=type(e).__name__, detalle=str(e)[:300],
                      turn_id=str(turno), conversation_id=str(conv), usuario_id=u.usuario_id, rol=u.rol)
        registrar("pregunta", usuario_id=u.usuario_id, rol=u.rol, ms=r["ms"], turn_id=str(turno),
                  herramientas=[x["herramienta"] for x in r["pasos"]],
                  errores=[x["error"] for x in r["pasos"] if x.get("error")])
        return Respuesta(respuesta=r["respuesta"], fuentes=r["fuentes"][:20], pasos=r["pasos"], ms=r["ms"],
                         rol=u.rol, conversation_id=conv, turn_id=turno, historial_guardado=guardado)

    @app.get("/historial", tags=["asistente"])
    def historial(u: Annotated[Usuario, Depends(usuario_actual)],
                  limite: Annotated[int, Query(ge=1, le=50)] = 10,
                  usuario_id: Annotated[str | None, Query(pattern=r"^u-[0-9a-f]{8}$")] = None,
                  conversation_id: uuid.UUID | None = None):
        """Tus últimas preguntas (aparecen ~30 s después: refresco del índice). Solo admin puede pedir las
        de otro usuario con `usuario_id`, o las de todos sin él."""
        if u.ve_todo_el_historial:
            filtro = usuario_id  # None = todos
        elif usuario_id and usuario_id != u.usuario_id:
            registrar("acceso_denegado", logging.WARNING, usuario_id=u.usuario_id, pidio=usuario_id)
            raise HTTPException(403, "Tu rol solo puede ver tu propio historial")
        else:
            filtro = u.usuario_id
        try:
            turnos = srv().historial.leer(usuario_id=filtro,
                                          conversation_id=str(conversation_id) if conversation_id else None,
                                          limite=limite)
        except Exception:
            registrar("historial_no_disponible", logging.ERROR)
            raise HTTPException(503, "Historial no disponible")
        return {"total": len(turnos), "turnos": turnos}

    def turnos_propios(u: Usuario, limite: int, conversation_id: uuid.UUID | None = None) -> list[dict]:
        try:
            return srv().historial.leer(usuario_id=u.usuario_id,
                                        conversation_id=str(conversation_id) if conversation_id else None,
                                        limite=limite)
        except Exception:
            registrar("historial_no_disponible", logging.ERROR)
            raise HTTPException(503, "Historial no disponible")

    def estado_propio(u: Usuario) -> dict[str, dict]:
        try:
            return estado_de(srv().historial.eventos(usuario_id=u.usuario_id))
        except Exception:
            registrar("conversaciones_no_disponibles", logging.ERROR)
            raise HTTPException(503, "Historial no disponible")

    def comprobar_propia(u: Usuario, conversation_id: uuid.UUID) -> None:
        # Solo puedes tocar conversaciones TUYAS (aunque seas admin): si no hay ningún turno tuyo con ese id,
        # 404 igual que si no existiera, para no revelar si es de otra persona (IDOR).
        if not turnos_propios(u, 1, conversation_id):
            registrar("conversacion_ajena_o_inexistente", logging.WARNING, usuario_id=u.usuario_id,
                      conversation_id=str(conversation_id))
            raise HTTPException(404, "Conversación no encontrada")

    def guardar_evento(u: Usuario, conversation_id: uuid.UUID, accion: str, titulo: str | None = None) -> None:
        try:
            srv().historial.registrar_evento(evento_conversacion(
                usuario=u, conversation_id=str(conversation_id), accion=accion, titulo=titulo))
        except Exception:
            registrar("evento_conversacion_no_guardado", logging.ERROR, accion=accion)
            raise HTTPException(503, "No se pudo guardar el cambio")
        registrar("conversacion_" + accion, usuario_id=u.usuario_id, conversation_id=str(conversation_id))

    @app.get("/conversaciones", response_model=list[Conversacion], tags=["asistente"])
    def conversaciones(u: Annotated[Usuario, Depends(usuario_actual)],
                       limite: Annotated[int, Query(ge=1, le=200)] = 200):
        """Tus conversaciones, de la más reciente a la más antigua, con el título que les hayas puesto
        (por defecto, la primera pregunta). No salen las que ocultaste. Solo las tuyas, también para admin."""
        estado = estado_propio(u)
        grupos: dict[str, dict] = {}
        for t in turnos_propios(u, limite):
            c = grupos.setdefault(t["conversation_id"], {"turnos": 0, "primera": t["@timestamp"],
                                                         "ultima": t["@timestamp"], "pregunta": t["pregunta"]})
            c["turnos"] += 1
            if t["@timestamp"] < c["primera"]:
                c["primera"], c["pregunta"] = t["@timestamp"], t["pregunta"]
            c["ultima"] = max(c["ultima"], t["@timestamp"])
        salida = []
        for cid, c in grupos.items():
            e = estado.get(cid, {})
            if e.get("oculta"):
                continue
            salida.append(Conversacion(conversation_id=cid, titulo=e.get("titulo") or c["pregunta"][:80],
                                       primera=c["primera"], ultima=c["ultima"], turnos=c["turnos"]))
        return sorted(salida, key=lambda x: x.ultima, reverse=True)

    @app.patch("/conversaciones/{conversation_id}", status_code=204, tags=["asistente"],
               responses={404: {"description": "no es tuya o no existe"}})
    def renombrar(conversation_id: uuid.UUID, t: Titulo, u: Annotated[Usuario, Depends(usuario_actual)]):
        """Cambia el título de una conversación tuya (solo lo que ves en la lista; el historial no cambia)."""
        comprobar_propia(u, conversation_id)
        guardar_evento(u, conversation_id, "renombrar", t.titulo)

    @app.delete("/conversaciones/{conversation_id}", status_code=204, tags=["asistente"],
                responses={404: {"description": "no es tuya o no existe"}})
    def ocultar(conversation_id: uuid.UUID, u: Annotated[Usuario, Depends(usuario_actual)]):
        """La quita de tu lista. El historial de auditoría NO se borra: la API solo puede añadir documentos,
        y el admin sigue viendo esas preguntas en /historial."""
        comprobar_propia(u, conversation_id)
        guardar_evento(u, conversation_id, "ocultar")

    @app.get("/yo", response_model=Yo, tags=["usuario"])
    def yo(u: Annotated[Usuario, Depends(usuario_actual)]):
        return Yo(usuario_id=u.usuario_id, rol=u.rol, herramientas=sorted(u.herramientas),
                  ve_todo_el_historial=u.ve_todo_el_historial)

    @app.get("/salud", response_model=Salud, tags=["operación"],
             responses={503: {"model": Salud, "description": "algún componente falla"}})
    def salud():
        """Sin token (para Nginx y la monitorización). Solo dice ok/fallo, nunca detalles internos."""
        componentes = {}
        for nombre, comprobar in srv().comprobaciones.items():
            try:
                comprobar()
                componentes[nombre] = "ok"
            except Exception as e:
                componentes[nombre] = "fallo"
                registrar("salud_fallo", logging.WARNING, componente=nombre, tipo=type(e).__name__)
        bien = all(v == "ok" for v in componentes.values())
        cuerpo = Salud(estado="ok" if bien else "degradado", componentes=componentes, version=VERSION)
        return JSONResponse(cuerpo.model_dump(), status_code=200 if bien else 503)

    return app


def app_produccion() -> FastAPI:
    """Factoría para uvicorn --factory (así importar el módulo en los tests no toca secretos ni logs)."""
    configurar_logs()
    return crear_app()
