-- Blue Mustache Team · bases y usuarios de PostgreSQL (se puede lanzar varias veces)
-- Usuarios aislados por función: ingesta, API de solo lectura, veredictos y Prefect.
SELECT format('CREATE ROLE %I LOGIN', r) FROM unnest(ARRAY['bmt_ingesta','bmt_api','bmt_explotabilidad','bmt_prefect']) AS r
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec
SELECT 'CREATE DATABASE vigilante OWNER bmt_ingesta' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'vigilante') \gexec
SELECT 'CREATE DATABASE prefect OWNER bmt_prefect'   WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'prefect') \gexec
-- Lo que no está permitido, está prohibido: nadie entra en una base salvo quien tiene permiso expreso
REVOKE CONNECT, TEMPORARY ON DATABASE vigilante FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE prefect FROM PUBLIC;
GRANT CONNECT ON DATABASE vigilante TO bmt_api;
GRANT CONNECT ON DATABASE vigilante TO bmt_explotabilidad;
\c vigilante
-- Toda tabla que cree bmt_ingesta será legible (solo legible) por la API
ALTER DEFAULT PRIVILEGES FOR ROLE bmt_ingesta IN SCHEMA public GRANT SELECT ON TABLES TO bmt_api;

SET ROLE bmt_ingesta;

-- Activos del laboratorio (contexto de negocio unido al inventario por IP)
CREATE TABLE IF NOT EXISTS activos (
    ip INET PRIMARY KEY,
    nombre TEXT NOT NULL,
    criticidad TEXT NOT NULL CHECK (criticidad IN ('baja', 'media', 'alta', 'critica')),
    entorno TEXT NOT NULL,
    notas TEXT,
    creado_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actualizado_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Inventario de servicios detectados por escaneo (sin FK a activos para admitir IPs nuevas)
CREATE TABLE IF NOT EXISTS inventario (
    id BIGSERIAL PRIMARY KEY,
    escaneo_id TEXT NOT NULL,
    fecha_escaneo TIMESTAMPTZ NOT NULL,
    ip INET NOT NULL,
    hostname TEXT,
    puerto INTEGER NOT NULL CHECK (puerto BETWEEN 1 AND 65535),
    protocolo TEXT NOT NULL CHECK (protocolo IN ('tcp', 'udp')),
    servicio TEXT,
    producto TEXT,
    version_raw TEXT,
    version TEXT,
    estado_version TEXT NOT NULL,
    confianza SMALLINT CHECK (confianza BETWEEN 0 AND 10),
    cpe23 TEXT[] NOT NULL DEFAULT '{}',
    cargado_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_inventario_escaneo_servicio UNIQUE (escaneo_id, ip, puerto, protocolo)
);

CREATE INDEX IF NOT EXISTS idx_inventario_ip ON inventario (ip);
CREATE INDEX IF NOT EXISTS idx_inventario_escaneo ON inventario (escaneo_id);
CREATE INDEX IF NOT EXISTS idx_inventario_cpe23_gin ON inventario USING GIN (cpe23);

-- Control persistente de CVEs publicados a Kafka para carga diaria incremental
CREATE TABLE IF NOT EXISTS cves_publicados (
    cve_id TEXT PRIMARY KEY,
    hash_contenido TEXT NOT NULL,
    publicado_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- CVEs que el consumidor Kafka validó con Polars (persistencia opcional)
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

-- Coincidencias vulnerables entre servicios del inventario y CVEs/CPEs
CREATE TABLE IF NOT EXISTS coincidencias (
    id BIGSERIAL PRIMARY KEY,
    ip INET NOT NULL,
    puerto INTEGER NOT NULL CHECK (puerto BETWEEN 1 AND 65535),
    producto TEXT,
    version TEXT,
    cve_id TEXT NOT NULL,
    metodo TEXT NOT NULL CHECK (metodo IN ('cpe_exacto', 'rango_version')),
    en_kev BOOLEAN NOT NULL DEFAULT false,
    calculado_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_coincidencias_activo_cve UNIQUE (ip, puerto, cve_id),
    CONSTRAINT chk_coincidencias_cve_id CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$')
);

CREATE INDEX IF NOT EXISTS idx_coincidencias_ip ON coincidencias (ip);
CREATE INDEX IF NOT EXISTS idx_coincidencias_cve_id ON coincidencias (cve_id);
CREATE INDEX IF NOT EXISTS idx_coincidencias_en_kev ON coincidencias (en_kev) WHERE en_kev;

-- Alertas por CVEs en KEV que afectan al inventario del laboratorio
CREATE TABLE IF NOT EXISTS alertas_kev (
    cve_id TEXT NOT NULL,
    ip INET NOT NULL,
    detectada_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (cve_id, ip),
    CONSTRAINT chk_alertas_kev_cve_id CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$')
);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_coincidencias_cve_id' AND conrelid = 'coincidencias'::regclass
    ) THEN
        ALTER TABLE coincidencias
            ADD CONSTRAINT chk_coincidencias_cve_id CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_alertas_kev_cve_id' AND conrelid = 'alertas_kev'::regclass
    ) THEN
        ALTER TABLE alertas_kev
            ADD CONSTRAINT chk_alertas_kev_cve_id CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$');
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_alertas_kev_detectada ON alertas_kev (detectada_at DESC);

RESET ROLE;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO bmt_api;
