-- CVE validados por el consumidor Kafka; se aplica desde postgres.db.
CREATE TABLE IF NOT EXISTS cves_validados (
    cve_id TEXT PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    topic TEXT NOT NULL,
    contenido JSONB NOT NULL,
    hash_contenido TEXT NOT NULL CHECK (hash_contenido ~ '^[0-9a-f]{64}$'),
    gravedad_num NUMERIC(4,1) CHECK (gravedad_num BETWEEN 0 AND 5),
    epss NUMERIC(6,5) CHECK (epss BETWEEN 0 AND 1),
    modificado TIMESTAMPTZ,
    validado_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_cves_validados_epss
    ON cves_validados (epss DESC);
CREATE INDEX IF NOT EXISTS idx_cves_validados_modificado
    ON cves_validados (modificado);
