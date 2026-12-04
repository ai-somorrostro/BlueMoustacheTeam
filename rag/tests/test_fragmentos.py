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
