-- Tabla de resultados del verificador Log4Shell. Ejecutar como bmt_ingesta.
CREATE TABLE IF NOT EXISTS verificacion_explotabilidad (
    run_id            UUID PRIMARY KEY,
    suite_id          UUID        NOT NULL,
    cve               TEXT        NOT NULL,
    perfil_objetivo   TEXT        NOT NULL CHECK (perfil_objetivo IN ('vulnerable', 'mitigado')),
    veredicto         TEXT        NOT NULL CHECK (
        veredicto IN ('explotable', 'no_explotable_en_este_escenario', 'inconcluso')
    ),
    motivo            TEXT,
    estado_ejecucion  TEXT        NOT NULL DEFAULT 'completado',
    solicitado_por    TEXT        NOT NULL,
    rol               TEXT        NOT NULL,
    ts_inicio         TIMESTAMPTZ NOT NULL,
    ts_fin            TIMESTAMPTZ NOT NULL,
    duracion_ms       BIGINT,
    version_escenario TEXT        NOT NULL,
    digests           JSONB,
    ref_evidencia     TEXT,
    estado_limpieza   TEXT,
    hash_traza        TEXT        NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_verif_cve_fecha
    ON verificacion_explotabilidad (cve, ts_fin DESC);
CREATE INDEX IF NOT EXISTS idx_verif_suite
    ON verificacion_explotabilidad (suite_id);

-- La cuenta de consulta del agente solo obtiene lectura. El permiso de INSERT
-- para bmt_explotabilidad se concede cuando esa cuenta quede provisionada.
GRANT SELECT ON verificacion_explotabilidad TO bmt_api;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bmt_explotabilidad') THEN
        EXECUTE 'GRANT INSERT ON verificacion_explotabilidad TO bmt_explotabilidad';
    ELSE
        RAISE NOTICE 'Provisiona bmt_explotabilidad y vuelve a aplicar el GRANT INSERT de esta migración';
    END IF;
END
$$;
