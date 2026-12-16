"""Persistencia y consulta de ejecuciones del verificador de explotabilidad."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from uuid import UUID

from postgres.config import ConfigPostgres

_PATRON_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_PERFILES = {"vulnerable", "mitigado"}
_VEREDICTOS = {"explotable", "no_explotable_en_este_escenario", "inconcluso"}
_COLUMNAS = (
    "run_id", "suite_id", "cve", "perfil_objetivo", "veredicto", "motivo",
    "estado_ejecucion", "solicitado_por", "rol", "ts_inicio", "ts_fin",
    "duracion_ms", "version_escenario", "digests", "ref_evidencia",
    "estado_limpieza", "hash_traza",
)
RUTA_ESCRITURA_DEFECTO = "~/bmt-secrets/postgres-explotabilidad.env"


def validar_cve(cve: str) -> str:
    """Valida y normaliza un identificador CVE antes de consultar la base."""
    normalizado = str(cve or "").strip().upper()
    if not _PATRON_CVE.fullmatch(normalizado):
        raise ValueError("cve_id inválido (formato CVE-AAAA-NNNN)")
    return normalizado


def validar_suite(filas: list[dict], cve_esperado: str | None = None) -> list[dict]:
    """Valida que la respuesta del ejecutor sea una suite completa y coherente."""
    if not isinstance(filas, list) or len(filas) != 2:
        raise ValueError("el ejecutor debe devolver exactamente los dos perfiles de la suite")

    cve = validar_cve(cve_esperado) if cve_esperado else None
    normalizadas = []
    for fila in filas:
        if not isinstance(fila, dict):
            raise ValueError("cada resultado de la suite debe ser un objeto")
        faltan = [campo for campo in _COLUMNAS if campo not in fila and campo != "estado_ejecucion"]
        if faltan:
            raise ValueError("faltan campos en el resultado: " + ", ".join(faltan))
        try:
            run_id, suite_id = str(UUID(str(fila["run_id"]))), str(UUID(str(fila["suite_id"])))
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError("run_id o suite_id no es un UUID válido") from error

        cve_fila = validar_cve(fila["cve"])
        if cve and cve_fila != cve:
            raise ValueError("la respuesta del ejecutor contiene otro CVE")
        perfil = fila["perfil_objetivo"]
        veredicto = fila["veredicto"]
        if perfil not in _PERFILES or veredicto not in _VEREDICTOS:
            raise ValueError("perfil o veredicto no permitido")
        if not isinstance(fila["digests"], dict):
            raise ValueError("digests debe ser un objeto JSON")
        if not isinstance(fila["hash_traza"], str) or not fila["hash_traza"].strip():
            raise ValueError("hash_traza está vacío")
        if not isinstance(fila["solicitado_por"], str) or not fila["solicitado_por"].strip():
            raise ValueError("solicitado_por está vacío")
        if fila["rol"] != "admin":
            raise ValueError("la suite debe haber sido autorizada como admin")
        normalizada = dict(fila)
        normalizada.update(run_id=run_id, suite_id=suite_id, cve=cve_fila)
        normalizada.setdefault(
            "estado_ejecucion", "inconcluso" if veredicto == "inconcluso" else "completado"
        )
        normalizadas.append(normalizada)

    if {f["perfil_objetivo"] for f in normalizadas} != _PERFILES:
        raise ValueError("la suite debe contener un perfil vulnerable y otro mitigado")
    if len({f["run_id"] for f in normalizadas}) != 2:
        raise ValueError("cada perfil debe tener un run_id distinto")
    if len({f["suite_id"] for f in normalizadas}) != 1:
        raise ValueError("los dos perfiles deben pertenecer a la misma suite")
    if len({f["cve"] for f in normalizadas}) != 1:
        raise ValueError("los dos perfiles deben corresponder al mismo CVE")
    return normalizadas


def insertar_suite(conn, filas: list[dict], cve_esperado: str | None = None) -> int:
    """Inserta ambos perfiles; un replay idéntico es idempotente y conflictos parciales se rechazan."""
    suite = validar_suite(filas, cve_esperado=cve_esperado)
    sql = """
        INSERT INTO verificacion_explotabilidad (
            run_id, suite_id, cve, perfil_objetivo, veredicto, motivo,
            estado_ejecucion, solicitado_por, rol, ts_inicio, ts_fin,
            duracion_ms, version_escenario, digests, ref_evidencia,
            estado_limpieza, hash_traza
        ) VALUES (
            %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
            %s::jsonb, %s, %s, %s
        )
        ON CONFLICT (run_id) DO NOTHING
        RETURNING 1
    """
    valores = [
        (
            fila["run_id"], fila["suite_id"], fila["cve"], fila["perfil_objetivo"],
            fila["veredicto"], fila["motivo"], fila["estado_ejecucion"],
            fila["solicitado_por"], fila["rol"], fila["ts_inicio"], fila["ts_fin"],
            fila["duracion_ms"], fila["version_escenario"],
            json.dumps(fila["digests"], ensure_ascii=False, sort_keys=True),
            fila["ref_evidencia"], fila["estado_limpieza"], fila["hash_traza"],
        )
        for fila in suite
    ]
    insertados = 0
    with conn.cursor() as cursor:
        for fila, valor in zip(suite, valores):
            cursor.execute(sql, valor)
            resultado = cursor.fetchone()
            if resultado:
                insertados += 1

        if insertados == len(suite):
            return insertados
        if insertados:
            raise ValueError("conflicto parcial: suite incompleta; transacción cancelada")
        raise ValueError("conflicto: no se insertó ninguna fila; verifica la suite guardada antes de reintentar")


def conectar_escritura():
    """Abre una conexión escritora desde su fichero aislado de credenciales."""
    ruta = Path(os.environ.get(
        "POSTGRES_EXPLOTABILIDAD_ENV_FILE", RUTA_ESCRITURA_DEFECTO
    )).expanduser()
    config = ConfigPostgres.desde_fichero_aislado(ruta)
    import psycopg

    return psycopg.connect(**config.parametros_conexion())


def persistir_suite(filas: list[dict], cve_esperado: str | None = None) -> int:
    """Guarda una suite en una transacción usando la cuenta de escritura limitada."""
    with conectar_escritura() as conn:
        return insertar_suite(conn, filas, cve_esperado=cve_esperado)


def consultar_ultima_suite(conn, cve: str) -> list[dict]:
    """Devuelve ambos perfiles de la suite más reciente para el CVE indicado."""
    cve = validar_cve(cve)
    sql = """
        WITH ultima AS (
            SELECT suite_id
            FROM verificacion_explotabilidad
            WHERE cve = %s
            ORDER BY ts_fin DESC, suite_id DESC
            LIMIT 1
        )
        SELECT v.run_id, v.suite_id, v.cve, v.perfil_objetivo, v.veredicto,
               v.motivo, v.estado_ejecucion, v.solicitado_por, v.rol,
               v.ts_inicio, v.ts_fin, v.duracion_ms, v.version_escenario,
               v.digests, v.ref_evidencia, v.estado_limpieza, v.hash_traza
        FROM verificacion_explotabilidad AS v
        JOIN ultima AS u ON u.suite_id = v.suite_id
        WHERE v.cve = %s
        ORDER BY CASE v.perfil_objetivo WHEN 'vulnerable' THEN 0 ELSE 1 END
    """
    with conn.cursor() as cursor:
        cursor.execute(sql, (cve, cve))
        if cursor.description is None:
            return []
        nombres = [columna.name for columna in cursor.description]
        filas = [dict(zip(nombres, fila)) for fila in cursor.fetchall()]
    for fila in filas:
        for campo in ("run_id", "suite_id"):
            fila[campo] = str(fila[campo])
        for campo in ("ts_inicio", "ts_fin"):
            if fila[campo] is not None:
                fila[campo] = fila[campo].isoformat()
    return filas
