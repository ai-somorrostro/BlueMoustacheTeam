from rag.fragmentos import cves_en, fragmentos_de, trocear, MAX_CARACTERES


def test_texto_corto_un_solo_trozo():
    assert trocear("hola") == ["hola"]
    assert trocear("   ") == []


def test_texto_largo_respeta_maximo_y_solapa():
    texto = " ".join(f"Frase número {i} sobre una vulnerabilidad." for i in range(200))
    trozos = trocear(texto, 500, 100)
    assert len(trozos) > 1
    assert all(len(t) <= 500 for t in trozos)
    assert trozos[0][-50:] in texto and trozos[1][:30] in trozos[0]   # hay solape


def test_trozos_no_empiezan_a_mitad_de_palabra():
    texto = "palabra " * 400
    for t in trocear(texto, 500, 100)[1:]:
        assert t.startswith("palabra")


def test_quita_marca_pendiente_de_traduccion():
    from rag.fragmentos import limpiar
    assert limpiar("*** Pendiente de traducción *** GPAC contains") == "GPAC contains"


def test_trocear_siempre_avanza():
    assert len(trocear("x" * 5000, 1000, 200)) <= 7


def test_cves_en_normaliza_y_no_repite():
    assert cves_en("afecta a cve-2021-44228 y CVE-2021-44228", [{"id": "CVE-2023-1234"}]) == \
        ["CVE-2021-44228", "CVE-2023-1234"]


def test_fragmento_cve_con_kev():
    d = {"cve_id": "CVE-2021-44228", "descripcion": "Apache Log4j2 JNDI RCE", "cvss_v31_puntuacion": 10.0,
         "cvss_v31_gravedad": "CRITICAL", "en_kev": True, "kev_nombre": "Log4j", "epss": 0.97, "publicado": "2021-12-10"}
    [f] = fragmentos_de("cves", "CVE-2021-44228", d)
    assert f["fragmento_id"] == "cves:CVE-2021-44228:0"
    assert f["cve_ids"] == ["CVE-2021-44228"]
    assert f["texto"].startswith("CVE-2021-44228\n")
    assert "CVSS 3.1: CRITICAL (10.0)" in f["texto"] and "CISA KEV" in f["texto"]


def test_aviso_largo_lleva_cabecera_en_cada_trozo():
    d = {"titulo": "Múltiples vulnerabilidades en Producto X", "descripcion": "Detalle. " * 600,
         "solucion": "Actualizar.", "cves": [{"id": "cve-2024-0001"}], "url": "https://www.incibe.es/x"}
    frags = fragmentos_de("avisos", "abc", d)
    assert len(frags) > 1
    assert all(f["texto"].startswith("Múltiples vulnerabilidades en Producto X\n") for f in frags)
    assert all(len(f["texto"]) <= MAX_CARACTERES for f in frags)
    assert frags[0]["cve_ids"] == ["CVE-2024-0001"]
    assert [f["fragmento_id"] for f in frags[:2]] == ["avisos:abc:0", "avisos:abc:1"]


def test_main_flujo_completo_sin_red(monkeypatch, tmp_path):
    """Recorre main() con ES y bmt-embed simulados: lotes, embedding y escritura."""
    import rag.fragmentos as m
    env = tmp_path / "x.env"
    env.write_text("ES_API_KEY_ENCODED=abc\nVLLM_API_KEY=k\nVLLM_EMBED_URL=http://127.0.0.1:8001/v1\n")
    monkeypatch.setattr(m, "ENV_ES", env)
    monkeypatch.setattr(m, "ENV_VLLM", env)
    docs = {"vigilante-cves": [(f"CVE-2024-{i:04d}", {"cve_id": f"CVE-2024-{i:04d}", "descripcion": "x"}) for i in range(100)]}
    monkeypatch.setattr(m.ES, "leer", lambda self, indice, consulta, limite: iter(docs.get(indice, [])[:limite or None]))
    guardados = []
    monkeypatch.setattr(m.ES, "guardar", lambda self, frags: guardados.extend(frags) or 0)
    monkeypatch.setattr(m.Embeddings, "calcular", lambda self, textos: [[0.1] * m.DIMENSIONES for _ in textos])
    assert m.main(["--fuentes", "cves,avisos", "--cves", "todos", "--pausa", "0"]) == 0
    assert len(guardados) == 100 and all(len(f["embedding"]) == 1024 for f in guardados)
    assert len({f["fragmento_id"] for f in guardados}) == 100


def test_cabecera_muy_larga_no_pierde_el_cuerpo():
    d = {"titulo": "T" * 2000, "descripcion": "cuerpo importante. " * 50}
    frags = fragmentos_de("avisos", "x", d)
    assert frags and all(len(f["texto"]) <= MAX_CARACTERES for f in frags)
    assert any("cuerpo importante" in f["texto"] for f in frags)


def test_gravedad_nula_no_escribe_none():
    d = {"cve_id": "CVE-2024-1", "descripcion": "x", "cvss_v31_puntuacion": 7.5, "cvss_v31_gravedad": None}
    [f] = fragmentos_de("cves", "CVE-2024-1", d)
    assert "None" not in f["texto"]


def test_borrar_sobrantes_solo_mira_lo_necesario(monkeypatch):
    import rag.fragmentos as m
    monkeypatch.setenv("ES_API_KEY_ENCODED", "x")
    es = m.ES()
    llamadas = []
    monkeypatch.setattr(es, "pedir", lambda metodo, ruta, json=None, **kw: llamadas.append(json) or {"deleted": 1})
    es.borrar_sobrantes([{"fragmento_id": "cves:CVE-1:0"}])            # CVE de un trozo: no consulta
    assert llamadas == []
    es.borrar_sobrantes([{"fragmento_id": "avisos:a:0"}, {"fragmento_id": "avisos:a:1"}])
    q = llamadas[0]["query"]["bool"]
    assert q["should"] == [{"prefix": {"fragmento_id": "avisos:a:"}}]
    assert q["must_not"][0]["ids"]["values"] == ["avisos:a:0", "avisos:a:1"]


def test_reintenta_si_es_esta_saturado(monkeypatch):
    import rag.fragmentos as m
    monkeypatch.setenv("ES_API_KEY_ENCODED", "x")
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    es = m.ES()
    respuestas = iter([429, 503, 200])

    class R:
        def __init__(self, c): self.status_code, self.text = c, ""
        def json(self): return {"ok": True}
    monkeypatch.setattr(es.s, "request", lambda *a, **k: R(next(respuestas)))
    assert es.pedir("GET", "/") == {"ok": True}


def test_aviso_saca_los_cve_del_texto():
    d = {"titulo": "Múltiples vulnerabilidades en productos Fortinet",
         "descripcion": "Se han corregido CVE-2024-21762 y cve-2024-23113.", "solucion": "Ver CVE-2024-21762."}
    [f] = fragmentos_de("avisos", "x", d)
    assert f["cve_ids"] == ["CVE-2024-21762", "CVE-2024-23113"]


def test_nunca_vectoriza_cve_rechazados():
    from rag.fragmentos import consulta_cves, NO_RECHAZADOS
    for modo in ("seleccion", "todos"):
        assert NO_RECHAZADOS in consulta_cves(modo)["bool"]["must_not"]
