import json
import math

import rag.benchmark_llm as b


def test_kappa_cohen():
    assert b.kappa_cohen([1, 0, 1, 0], [1, 0, 1, 0]) == 1.0
    assert b.kappa_cohen([1, 1, 0, 0], [1, 0, 1, 0]) == 0.0
    assert math.isnan(b.kappa_cohen([1, 1], [1, 1]))


def test_limpiar_respuesta_quita_razonamiento():
    assert b.limpiar_respuesta("<think>pienso</think>\n Respuesta [1]") == "Respuesta [1]"
    assert b.limpiar_respuesta("sin etiqueta de inicio</think>Hola") == "Hola"
    assert b.limpiar_respuesta(" normal ") == "normal"


def test_generar_juzgar_resumen_sin_red(monkeypatch, tmp_path):
    corpus = [{"fragmento_id": "cves:CVE-1:0", "fuente": "cves", "texto": "router D-Link", "cve_ids": []},
              {"fragmento_id": "avisos:a1:0", "fuente": "avisos", "texto": "PHP Broadcom", "cve_ids": []}]
    preguntas = [{"id": "q01", "pregunta": "¿router?", "documentos": ["cves:CVE-1"], "tipo": "cves", "revisar_manual": False},
                 {"id": "q02", "pregunta": "descartada", "documentos": ["avisos:a1"], "tipo": "avisos", "revisar_manual": True}]
    (tmp_path / "c.jsonl").write_text("\n".join(json.dumps(x) for x in corpus))
    (tmp_path / "p.jsonl").write_text("\n".join(json.dumps(x) for x in preguntas))
    monkeypatch.setattr(b, "CORPUS", tmp_path / "c.jsonl")
    monkeypatch.setattr(b, "PREGUNTAS", tmp_path / "p.jsonl")
    monkeypatch.setattr(b, "DIR_LLM", tmp_path / "llm")
    monkeypatch.setattr(b, "RESULTADOS", tmp_path / "r.csv")
    monkeypatch.setattr(b, "recuperar", lambda p, c, k: {"q01": [0, 1]})
    monkeypatch.setattr(b, "cargar_env", lambda ruta: None)

    def chat_falso(url, modelo, mensajes, max_tokens, formato=None, sin_thinking=True):
        texto = json.dumps({"razonamiento": "ok", "veredicto": "si"}) if formato else "<think>x</think>Afectado [1]"
        return {"choices": [{"message": {"content": texto}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 10}}
    monkeypatch.setattr(b, "chat", chat_falso)

    b.main(["generar", "--version", "L9", "--etiqueta", "prueba", "--modelo", "m", "--url", "u", "--vram-gb", "15"])
    resp = [json.loads(x) for x in (tmp_path / "llm" / "L9.jsonl").read_text().splitlines()]
    assert len(resp) == 1 and resp[0]["respuesta"] == "Afectado [1]" and resp[0]["razonamiento_modelo"]

    b.main(["juzgar", "--version", "L9", "--url", "u"])
    b.main(["resumen"])
    fila = (tmp_path / "r.csv").read_text().splitlines()[1]
    assert fila.startswith("L9,prueba,1,1.0,1.0,1.0,0,")


def test_resumen_salta_versiones_sin_respuestas_o_sin_juicios(monkeypatch, tmp_path):
    """Revisión de Sendoa: un .jsonl vacío o que falta no rompe el resumen; se salta esa versión."""
    d = tmp_path / "llm"
    d.mkdir()
    (d / "L1-juez.jsonl").write_text("")                       # juicios vacíos
    (d / "L2-juez.jsonl").write_text('{"fidelidad": 1}\n')    # juicios sin respuestas (no existe L2.jsonl)
    monkeypatch.setattr(b, "DIR_LLM", d)
    monkeypatch.setattr(b, "RESULTADOS", tmp_path / "r.csv")
    b.main(["resumen"])
    assert (tmp_path / "r.csv").read_text().splitlines()[1:] == []
