"""Pruebas unitarias de mensajería (configuración, productor, consumidor y DLQ)."""
import json
import math
from datetime import date

import polars as pl
import pytest

from mensajeria.config import (
    ConfigKafka,
    conf_librdkafka_consumidor,
    conf_librdkafka_productor,
)
from mensajeria.consumidor import crear_manejador_postgres, consumir_mensajes, reprocesar_dlq
from mensajeria.productor import (
    publicar_cves,
    publicar_jsonl,
    publicar_logs,
    serializar_json,
)


class ProductorFalso:
    """Simula confluent_kafka.Producer en memoria para tests sin red."""

    def __init__(self):
        self.mensajes = []
        self.flushes = 0

    def produce(self, topic, value, key=None, on_delivery=None):
        item = {"topic": topic, "value": value, "key": key}
        self.mensajes.append(item)
        if on_delivery is not None:
            on_delivery(None, item)

    def poll(self, _timeout=0):
        return 0

    def flush(self, _timeout=None):
        self.flushes += 1
        return 0


class MensajeFalso:
    def __init__(self, topic, value, key=None, partition=0, offset=0, error=None):
        self._topic = topic
        self._value = value
        self._key = key
        self._partition = partition
        self._offset = offset
        self._error = error

    def topic(self):
        return self._topic

    def value(self):
        return self._value

    def key(self):
        return self._key

    def partition(self):
        return self._partition

    def offset(self):
        return self._offset

    def error(self):
        return self._error


class ConsumidorFalso:
    def __init__(self, mensajes):
        self._cola = list(mensajes)
        self.suscrito = []
        self.commits = 0
        self.cerrado = False

    def subscribe(self, topics):
        self.suscrito = list(topics)

    def poll(self, _timeout=1.0):
        if self._cola:
            return self._cola.pop(0)
        return None

    def commit(self, asynchronous=False):
        self.commits += 1

    def close(self):
        self.cerrado = True


def _cfg_prueba(monkeypatch, tmp_path, protocol="PLAINTEXT"):
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "127.0.0.1:9092")
    monkeypatch.setenv("KAFKA_SECURITY_PROTOCOL", protocol)
    monkeypatch.setenv("KAFKA_USUARIO", "bmt-ingesta")
    monkeypatch.setenv("KAFKA_PASSWORD", "clave-test")
    ca = tmp_path / "ca.crt"
    ca.write_text("DUMMY CA", encoding="utf-8")
    monkeypatch.setenv("KAFKA_CA", str(ca))
    return ConfigKafka.desde_entorno(ruta_env=tmp_path / "inexistente.env")


def test_config_sasl_ssl_y_secreto_desde_fichero(monkeypatch, tmp_path):
    for var in (
        "KAFKA_BOOTSTRAP_SERVERS",
        "KAFKA_SECURITY_PROTOCOL",
        "KAFKA_SASL_MECHANISM",
        "KAFKA_USUARIO",
        "KAFKA_PASSWORD",
        "KAFKA_CA",
    ):
        monkeypatch.delenv(var, raising=False)

    ca = tmp_path / "ca.crt"
    ca.write_text("CERT", encoding="utf-8")
    env_file = tmp_path / "kafka-ingesta.env"
    env_file.write_text(
        "\n".join([
            "KAFKA_BOOTSTRAP_SERVERS=192.168.136.231:9093",
            "KAFKA_SECURITY_PROTOCOL=SASL_SSL",
            "KAFKA_SASL_MECHANISM=SCRAM-SHA-512",
            "KAFKA_USUARIO=bmt-ingesta",
            "KAFKA_PASSWORD=secreto-local",
            f"KAFKA_CA={ca}",
        ]),
        encoding="utf-8",
    )

    cfg = ConfigKafka.desde_entorno(ruta_env=env_file)
    conf_p = conf_librdkafka_productor(cfg)
    conf_c = conf_librdkafka_consumidor(cfg)

    assert conf_p["bootstrap.servers"] == "192.168.136.231:9093"
    assert conf_p["security.protocol"] == "SASL_SSL"
    assert conf_p["sasl.mechanism"] == "SCRAM-SHA-512"
    assert conf_p["sasl.username"] == "bmt-ingesta"
    assert conf_p["sasl.password"] == "secreto-local"
    assert conf_p["ssl.ca.location"] == str(ca)
    assert conf_p["enable.idempotence"] is True
    assert conf_c["enable.auto.commit"] is False
    assert conf_c["group.id"] == "bmt-ingesta-consumidor"
    assert "secreto-local" not in repr(cfg)
    assert "password=" not in repr(cfg)


def test_config_falla_si_falta_password_en_sasl(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path, protocol="SASL_SSL")
    monkeypatch.setenv("KAFKA_PASSWORD", "")
    cfg_sin_pass = ConfigKafka.desde_entorno(ruta_env=tmp_path / "no.env")
    with pytest.raises(ValueError, match="KAFKA_PASSWORD"):
        conf_librdkafka_productor(cfg_sin_pass)
    assert cfg.security_protocol == "SASL_SSL"


def test_serializar_json_elimina_nan_e_inf():
    bruto = {"cve_id": "CVE-2026-0001", "epss": float("nan"), "lista": [1.0, math.inf]}
    texto = serializar_json(bruto).decode("utf-8")
    assert "NaN" not in texto
    assert json.loads(texto) == {"cve_id": "CVE-2026-0001", "epss": None, "lista": [1.0, None]}


def test_publicar_cves_y_jsonl_con_keys_y_dlq(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)
    prod = ProductorFalso()

    ruta_parquet = tmp_path / "cves.parquet"
    pl.DataFrame({
        "cve_id": ["CVE-2026-0001", None],
        "modificado": ["2026-12-01T00:00:00", "2026-12-01T00:00:00"],
        "cvss_v31_puntuacion": [9.8, 5.0],
        "epss": [float("nan"), 0.1],
    }).write_parquet(ruta_parquet)

    res_cve = publicar_cves(prod, cfg, ruta_parquet=ruta_parquet, tamano_lote=1)
    assert res_cve == {
        "enviados": 1,
        "confirmados": 2,
        "dlq": 1,
        "errores": 0,
        "pendientes": 0,
    }
    msg_cve = [m for m in prod.mensajes if m["topic"] == "vigilante.cves"]
    assert len(msg_cve) == 1
    assert msg_cve[0]["key"] == b"CVE-2026-0001"
    assert json.loads(msg_cve[0]["value"])["epss"] is None

    ruta_avisos = tmp_path / "incibe_avisos.jsonl"
    ruta_avisos.write_text(
        json.dumps({"url": "https://incibe.es/a1", "id": "INCIBE-2026-1", "fecha": "2026-12-01"}) + "\n"
        + "{json_roto\n",
        encoding="utf-8",
    )
    res_av = publicar_jsonl(prod, cfg, ruta_avisos, cfg.topic_incibe_avisos, "url")
    assert res_av["enviados"] == 1
    assert res_av["dlq"] == 1
    msg_av = [m for m in prod.mensajes if m["topic"] == "vigilante.incibe.avisos"]
    assert msg_av[0]["key"] == b"https://incibe.es/a1"
    msgs_dlq = [m for m in prod.mensajes if m["topic"] == "vigilante.dlq"]
    assert len(msgs_dlq) == 2


def test_publicar_logs_incremental_json(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)
    log_path = tmp_path / "scraping.log"
    log_path.write_text("2026-12-01T10:00:00+00:00 INFO evento=inicio\n", encoding="utf-8")
    estado = tmp_path / "offsets.json"

    prod = ProductorFalso()
    r1 = publicar_logs(prod, cfg, rutas_log=[log_path], ruta_estado=estado)
    assert r1["enviados"] == 1
    assert json.loads(prod.mensajes[0]["value"].decode("utf-8")) == {
        "log_origen": "scraping.log",
        "mensaje": "2026-12-01T10:00:00+00:00 INFO evento=inicio",
    }

    # Segunda ejecución sin cambios -> 0 nuevos
    prod2 = ProductorFalso()
    r2 = publicar_logs(prod2, cfg, rutas_log=[log_path], ruta_estado=estado)
    assert r2["enviados"] == 0

    # Nueva línea añadida -> solo publica esa línea nueva en JSON
    with open(log_path, "a", encoding="utf-8") as f:
        f.write("2026-12-01T10:00:05+00:00 INFO evento=fin\n")
    prod3 = ProductorFalso()
    r3 = publicar_logs(prod3, cfg, rutas_log=[log_path], ruta_estado=estado)
    assert r3["enviados"] == 1
    assert json.loads(prod3.mensajes[0]["value"].decode("utf-8")) == {
        "log_origen": "scraping.log",
        "mensaje": "2026-12-01T10:00:05+00:00 INFO evento=fin",
    }


def test_consumidor_aisla_rotos_en_dlq_sin_caerse(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)
    mensajes = [
        MensajeFalso(
            "vigilante.cves",
            b'{"cve_id": "CVE-2026-0001", "estado": "Analyzed", "publicado": "2026-12-01", "modificado": "2026-12-01", "cvss_v31_puntuacion": 7.5}',
            key=b"CVE-2026-0001",
            offset=0,
        ),
        MensajeFalso("vigilante.cves", b"\xff\xfe", key=b"bad-utf8", offset=1),
        MensajeFalso("vigilante.cves", b"{no-es-json", key=b"bad-json", offset=2),
        MensajeFalso(
            "vigilante.cves",
            b'{"cve_id": "CVE-2026-0002", "estado": "Rejected", "publicado": "2026-12-01", "modificado": "2026-12-01", "cvss_v31_puntuacion": 5.0}',
            key=b"CVE-2026-0002",
            offset=3,
        ),
        # Mezcla de tipo incompatible en la columna numérica dentro del mismo lote
        MensajeFalso(
            "vigilante.cves",
            b'{"cve_id": "CVE-2026-0003", "estado": "Analyzed", "publicado": "2026-12-01", "modificado": "2026-12-01", "cvss_v31_puntuacion": "texto-roto"}',
            key=b"CVE-2026-0003",
            offset=4,
        ),
        MensajeFalso(
            "vigilante.incibe.avisos",
            b'{"id": "INCIBE-2026-1", "url": "https://incibe.es/a1", "fecha": "2026-12-01", "importancia_num": 3}',
            key=b"https://incibe.es/a1",
            offset=5,
        ),
    ]

    recibidos = []

    def manejador(topic, df):
        recibidos.append((topic, df))

    cons = ConsumidorFalso(mensajes)
    prod_dlq = ProductorFalso()
    ruta_rech = tmp_path / "rechazados.jsonl"

    res = consumir_mensajes(
        cons,
        prod_dlq,
        cfg,
        manejador=manejador,
        tamano_lote=10,
        max_vueltas_vacias=1,
        ruta_rechazados=ruta_rech,
    )

    assert cons.cerrado is True
    assert cons.commits >= 1
    assert res["leidos"] == 6
    assert res["validos"] == 2
    assert res["dlq"] == 4
    assert len(prod_dlq.mensajes) == 4
    motivos = {json.loads(m["value"])["motivo"] for m in prod_dlq.mensajes}
    assert {"utf8_invalido", "json_invalido", "estado_rejected", "tipo_invalido"}.issubset(motivos)
    assert ruta_rech.is_file() and len(ruta_rech.read_text(encoding="utf-8").splitlines()) == 4
    topics_recibidos = {t for t, _ in recibidos}
    assert topics_recibidos == {"vigilante.cves", "vigilante.incibe.avisos"}


def test_consumidor_envia_epss_invalido_a_dlq_y_persiste_el_valido(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)
    filas_persistidas = []

    def persistir_falso(_conn, topic, df):
        filas_persistidas.extend((topic, cve_id) for cve_id in df["cve_id"].to_list())
        return df.height

    monkeypatch.setattr("postgres.db.persistir_cves_validados", persistir_falso)
    manejador = crear_manejador_postgres(object(), cfg)
    mensajes = [
        MensajeFalso(
            "vigilante.cves",
            json.dumps({
                "cve_id": "CVE-2026-1010",
                "estado": "Analyzed",
                "publicado": "2026-12-01",
                "modificado": "2026-12-01",
                "cvss_v31_puntuacion": 7.5,
                "epss": 1.5,
            }).encode("utf-8"),
            key=b"CVE-2026-1010",
            offset=0,
        ),
        MensajeFalso(
            "vigilante.cves",
            json.dumps({
                "cve_id": "CVE-2026-1011",
                "estado": "Analyzed",
                "publicado": "2026-12-01",
                "modificado": "2026-12-01",
                "cvss_v31_puntuacion": 7.5,
                "epss": 0.3,
            }).encode("utf-8"),
            key=b"CVE-2026-1011",
            offset=1,
        ),
    ]
    consumidor = ConsumidorFalso(mensajes)
    productor_dlq = ProductorFalso()

    resultado = consumir_mensajes(
        consumidor,
        productor_dlq,
        cfg,
        topics=[cfg.topic_cves],
        manejador=manejador,
        max_mensajes=2,
        tamano_lote=2,
        max_vueltas_vacias=1,
        ruta_rechazados=tmp_path / "rechazados.jsonl",
        hoy=date(2026, 12, 1),
    )

    assert resultado == {"leidos": 2, "validos": 1, "dlq": 1, "errores_broker": 0}
    assert filas_persistidas == [(cfg.topic_cves, "CVE-2026-1011")]
    assert len(productor_dlq.mensajes) == 1
    sobre_dlq = json.loads(productor_dlq.mensajes[0]["value"])
    assert sobre_dlq["key"] == "CVE-2026-1010"
    assert sobre_dlq["motivo"] == "epss_fuera_de_rango"


def test_reprocesar_dlq_reenvia_valido(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)
    sobre_valido = {
        "topic_origen": "vigilante.cves",
        "key": "CVE-2026-0010",
        "payload_crudo": json.dumps({
            "cve_id": "CVE-2026-0010",
            "estado": "Analyzed",
            "publicado": "2026-12-01",
            "modificado": "2026-12-01",
            "cvss_v31_puntuacion": 8.0,
        }),
    }
    sobre_roto = {
        "topic_origen": "vigilante.cves",
        "key": "bad",
        "payload_crudo": "{roto",
    }
    cons = ConsumidorFalso([
        MensajeFalso("vigilante.dlq", json.dumps(sobre_valido).encode("utf-8"), offset=0),
        MensajeFalso("vigilante.dlq", json.dumps(sobre_roto).encode("utf-8"), offset=1),
    ])
    prod = ProductorFalso()
    res = reprocesar_dlq(cons, prod, cfg, max_vueltas_vacias=1)
    assert res == {"leidos": 2, "reencolados": 1, "descartados": 1}
    assert prod.mensajes[0]["topic"] == "vigilante.cves"
    assert prod.mensajes[0]["key"] == b"CVE-2026-0010"


def test_publicar_logs_guarda_offsets_solo_hasta_ultimo_confirmado(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)
    log_path = tmp_path / "scraping.log"
    lineas = [
        "2026-12-01T10:00:01+00:00 INFO evento=uno\n",
        "2026-12-01T10:00:02+00:00 INFO evento=dos\n",
        "2026-12-01T10:00:03+00:00 INFO evento=tres\n",
    ]
    log_path.write_text("".join(lineas), encoding="utf-8")
    estado = tmp_path / "offsets.json"

    class ProductorFallaEnTercero:
        def __init__(self):
            self.intentos = 0

        def produce(self, topic, value, key=None, on_delivery=None):
            self.intentos += 1
            if on_delivery is not None:
                err = "broker error" if self.intentos == 3 else None
                on_delivery(err, {"topic": topic, "value": value, "key": key})

        def poll(self, _timeout=0):
            return 0

        def flush(self, _timeout=None):
            return 0

    res = publicar_logs(
        ProductorFallaEnTercero(),
        cfg,
        rutas_log=[log_path],
        ruta_estado=estado,
        tamano_lote=2,
    )
    assert res["enviados"] == 3
    assert res["confirmados"] == 2
    assert res["errores"] == 1
    offsets = json.loads(estado.read_text(encoding="utf-8"))
    # Las 2 primeras líneas (primer bloque confirmado) quedan persistidas; la 3ª fallida no.
    assert offsets["scraping.log"] == len((lineas[0] + lineas[1]).encode("utf-8"))


def test_consumidor_no_hace_commit_si_falla_entrega_dlq(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)

    class ProductorDLQFalla:
        def produce(self, topic, value, key=None, on_delivery=None):
            if on_delivery is not None:
                on_delivery("dlq delivery failed", None)

        def poll(self, _timeout=0):
            return 0

        def flush(self, _timeout=None):
            return 0

    cons = ConsumidorFalso([
        MensajeFalso("vigilante.cves", b"{json_roto", key=b"k1", offset=0),
    ])
    with pytest.raises(RuntimeError, match="DLQ"):
        consumir_mensajes(
            cons,
            ProductorDLQFalla(),
            cfg,
            tamano_lote=5,
            max_vueltas_vacias=1,
            ruta_rechazados=tmp_path / "rechazados.jsonl",
        )
    assert cons.commits == 0
    assert cons.cerrado is True


def test_consumidor_no_confirma_offset_si_falla_persistencia(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)
    mensaje = MensajeFalso(
        "vigilante.cves",
        b'{"cve_id":"CVE-2026-1234","estado":"Analyzed",'
        b'"publicado":"2026-12-01","modificado":"2026-12-02",'
        b'"cvss_v31_puntuacion":7.5}',
        key=b"CVE-2026-1234",
    )
    cons = ConsumidorFalso([mensaje])
    productor_dlq = ProductorFalso()

    def persistencia_fallida(_topic, _df):
        raise RuntimeError("fallo PostgreSQL simulado")

    with pytest.raises(RuntimeError, match="fallo PostgreSQL simulado"):
        consumir_mensajes(
            cons,
            productor_dlq,
            cfg,
            manejador=persistencia_fallida,
            max_mensajes=1,
            ruta_rechazados=tmp_path / "rechazados.jsonl",
        )

    assert cons.commits == 0
    assert cons.cerrado is True


def test_manejador_postgres_persiste_solo_el_topic_cve(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)
    llamadas = []

    def persistir(conn, topic, df):
        llamadas.append((conn, topic, df))
        return df.height

    monkeypatch.setattr("postgres.db.persistir_cves_validados", persistir)
    conexion = object()
    manejar = crear_manejador_postgres(conexion, cfg)
    cves = pl.DataFrame({"cve_id": ["CVE-2026-1234"]})
    avisos = pl.DataFrame({"id": ["INCIBE-2026-1"]})

    assert manejar(cfg.topic_cves, cves) == 1
    assert manejar(cfg.topic_incibe_avisos, avisos) == 0
    assert llamadas == [(conexion, cfg.topic_cves, cves)]


def test_publicar_cves_solo_modificados_filtra_y_registra(monkeypatch, tmp_path):
    cfg = _cfg_prueba(monkeypatch, tmp_path)
    prod = ProductorFalso()

    ruta_parquet = tmp_path / "cves.parquet"
    pl.DataFrame({
        "cve_id": ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"],
        "hash_contenido": ["hash-igual", "hash-nuevo", "hash-recien-creado"],
    }).write_parquet(ruta_parquet)

    class _CurPgFalso:
        def __init__(self):
            self.registrados = []

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def execute(self, _sql, _params=None):
            pass

        def executemany(self, _sql, seq):
            self.registrados.extend(list(seq))

        def fetchall(self):
            return [
                ("CVE-2026-0001", "hash-igual"),
                ("CVE-2026-0002", "hash-viejo"),
            ]

    class _ConnPgFalsa:
        def __init__(self):
            self.cur = _CurPgFalso()
            self.commits = 0

        def cursor(self):
            return self.cur

        def commit(self):
            self.commits += 1

    conn_pg = _ConnPgFalsa()
    res = publicar_cves(
        prod,
        cfg,
        ruta_parquet=ruta_parquet,
        tamano_lote=2,
        solo_modificados=True,
        conn_pg=conn_pg,
    )

    assert res == {
        "enviados": 2,
        "confirmados": 2,
        "dlq": 0,
        "errores": 0,
        "pendientes": 0,
        "omitidos": 1,
        "registrados": 2,
    }
    claves = [m["key"] for m in prod.mensajes]
    assert claves == [b"CVE-2026-0002", b"CVE-2026-0003"]
    assert conn_pg.commits >= 1
    assert conn_pg.cur.registrados == [
        ("CVE-2026-0002", "hash-nuevo"),
        ("CVE-2026-0003", "hash-recien-creado"),
    ]
