import json

import numpy as np

from rag.evaluacion import evaluar_recuperacion, mrr_at_k, recall_at_k, rrf


def test_metricas_como_el_profe():
    assert recall_at_k(["a", "b", "c"], {"c"}, 2) == 0.0
    assert recall_at_k(["a", "b", "c"], {"c"}, 3) == 1.0
    assert mrr_at_k(["a", "b", "c"], {"b"}, 10) == 0.5
    r = evaluar_recuperacion([{"recuperados": ["x", "y"], "correctos": ["y"], "tipo": "cves"},
                              {"recuperados": ["z"], "correctos": ["w"], "tipo": "avisos"}])
    assert r["recall@5"] == 0.5 and r["MRR@10"] == 0.25 and r["recall@5_cves"] == 1.0


def test_rrf_premia_lo_que_sale_arriba_en_los_dos():
    assert rrf([["a", "b", "c"], ["b", "a", "d"]])[:2] == ["a", "b"] or rrf([["a", "b", "c"], ["b", "a", "d"]])[:2] == ["b", "a"]
    assert rrf([["a", "b"], ["b", "c"]])[0] == "b"


def test_evaluar_de_punta_a_punta_sin_red(monkeypatch, tmp_path):
    import rag.benchmark as b
    corpus = [{"fragmento_id": "cves:CVE-1:0", "fuente": "cves", "texto": "router D-Link desbordamiento", "cve_ids": []},
              {"fragmento_id": "avisos:a1:0", "fuente": "avisos", "texto": "sesiones PHP Broadcom", "cve_ids": []},
              {"fragmento_id": "avisos:a1:1", "fuente": "avisos", "texto": "solución actualizar PHP", "cve_ids": []}]
    preguntas = [{"id": "q01", "pregunta": "fallo en router D-Link", "documentos": ["cves:CVE-1"], "tipo": "cves"},
                 {"id": "q02", "pregunta": "problema de sesiones PHP", "documentos": ["avisos:a1"], "tipo": "avisos"}]
    (tmp_path / "c.jsonl").write_text("\n".join(json.dumps(x) for x in corpus))
    (tmp_path / "p.jsonl").write_text("\n".join(json.dumps(x) for x in preguntas))
    monkeypatch.setattr(b, "CORPUS", tmp_path / "c.jsonl")
    monkeypatch.setattr(b, "PREGUNTAS", tmp_path / "p.jsonl")
    monkeypatch.setattr(b, "RESULTADOS", tmp_path / "r.csv")
    monkeypatch.setattr(b, "DIR_DATOS", tmp_path)
    monkeypatch.setenv("VLLM_EMBED_URL", "http://x/v1")
    vocab = ["router", "d-link", "php", "sesiones"]

    def falso(textos, url, modelo, lote=64, truncar=None):     # embedding de juguete: bolsa de palabras
        m = np.array([[1.0 + t.lower().count(w) for w in vocab] for t in textos], dtype=np.float32)
        return m / np.linalg.norm(m, axis=1, keepdims=True)
    monkeypatch.setattr(b, "embeddings", falso)
    for tecnica in ("denso", "bm25", "hibrido"):
        b.evaluar(b.argparse.Namespace(version="T", tecnica=tecnica, modelo="bge-m3", url=None, candidatos=50, recalcular=False, solo_revisadas=False))
    filas = (tmp_path / "r.csv").read_text().splitlines()
    assert filas[0].startswith("version,tecnica") and len(filas) == 4
    assert all(",1.0,1.0,1.0," in f for f in filas[1:])   # las 3 técnicas aciertan las 2 preguntas
