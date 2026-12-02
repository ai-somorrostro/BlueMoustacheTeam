"""Carga masiva de datos CVE (NVD, CISA KEV y EPSS) a Parquet.

- `descargar`: baja los ficheros originales a data/raw/.
- `normalizar`: los convierte a data/clean/cve/*.parquet.
Ver README.md y contrato-salida-cve.md.
"""
