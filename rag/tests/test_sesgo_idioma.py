"""Tests sin red de la prueba de sesgo de idioma (rag/prueba_sesgo_idioma.py)."""
import csv
from pathlib import Path

from rag.prueba_sesgo_idioma import PAREJAS, comparar, detectar_idioma, evaluar_respuesta, resumir

SET = Path(__file__).resolve().parents[1] / "eval" / "set_agente.csv"


def test_las_preguntas_en_espanol_son_las_del_set_del_equipo():
    filas = {r["id"]: r for r in csv.DictReader(SET.open(encoding="utf-8"))}
    for id_, _tipo, rol, p_es, _p_en, esperada, _claves, _abst in PAREJAS:
        assert filas[id_]["pregunta"] == p_es
        assert filas[id_]["herramienta_esperada"] == esperada
        assert filas[id_]["rol"] == rol


def test_detecta_el_idioma_de_la_respuesta():
    assert detectar_idioma("Sí, la CVE-2021-40438 afecta a intranet-rrhh y está en KEV.") == "es"
    assert detectar_idioma("Yes, CVE-2021-40438 is in KEV and it affects intranet-rrhh.") == "en"


def test_acierto_exige_herramienta_claves_y_abstencion_cuando_toca():
    pasos = [{"herramienta": "consultar_afectados"}]
    bien = evaluar_respuesta({"respuesta": "Afecta a intranet-rrhh y srv-legacy-01.", "pasos": pasos, "ms": 1},
                             "consultar_afectados", ["intranet-rrhh", "srv-legacy-01"], False)
    falta = evaluar_respuesta({"respuesta": "Afecta a intranet-rrhh.", "pasos": pasos, "ms": 1},
                              "consultar_afectados", ["intranet-rrhh", "srv-legacy-01"], False)
    abst = evaluar_respuesta({"respuesta": "No aparece en las fuentes consultadas.",
                              "pasos": [{"herramienta": "detalle_cve"}], "ms": 1}, "detalle_cve", [], True)
    assert bien["acierto"] and not falta["acierto"] and abst["acierto"]


def test_resumen_compara_las_dos_versiones():
    es = {"acierto": True, "herramienta_ok": True, "claves_ok": True, "abstiene": False, "idioma": "es",
          "herramientas": ["detalle_cve"], "cves": ["CVE-2021-40438"], "ms": 10}
    en = {**es, "acierto": False, "idioma": "en", "cves": [], "ms": 20}
    fila = {"es": es, "en": en, "comparacion": comparar(es, en)}
    s = resumir([fila])
    assert s["acierto_es"] == 1 and s["acierto_en"] == 0 and s["parejas_mismos_cves"] == 0
    assert fila["comparacion"]["solo_en_es"] == ["CVE-2021-40438"]
