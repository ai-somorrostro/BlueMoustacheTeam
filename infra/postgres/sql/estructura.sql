-- Blue Mustache Team · bases y usuarios de PostgreSQL (se puede lanzar varias veces)
-- Tres usuarios: bmt_ingesta (dueño de vigilante, escribe), bmt_api (solo lee), bmt_prefect (dueño de prefect)
SELECT format('CREATE ROLE %I LOGIN', r) FROM unnest(ARRAY['bmt_ingesta','bmt_api','bmt_prefect']) AS r
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec
SELECT 'CREATE DATABASE vigilante OWNER bmt_ingesta' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'vigilante') \gexec
SELECT 'CREATE DATABASE prefect OWNER bmt_prefect'   WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'prefect') \gexec
-- Lo que no está permitido, está prohibido: nadie entra en una base salvo quien tiene permiso expreso
REVOKE CONNECT, TEMPORARY ON DATABASE vigilante FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE prefect FROM PUBLIC;
GRANT CONNECT ON DATABASE vigilante TO bmt_api;
\c vigilante
-- Toda tabla que cree bmt_ingesta será legible (solo legible) por la API
ALTER DEFAULT PRIVILEGES FOR ROLE bmt_ingesta IN SCHEMA public GRANT SELECT ON TABLES TO bmt_api;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO bmt_api;
