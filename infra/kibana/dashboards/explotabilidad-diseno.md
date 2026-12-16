# Dashboard Kibana: Verificación de explotabilidad

Índice: `vigilante-explotabilidad-traza` · Tiempo: `@timestamp`

## Paneles

1. **Veredictos** — barras por `veredicto`, filtrando `veredicto` existe
   (solo el evento final de cada perfil lo lleva), desglosado por
   `perfil_objetivo`.
2. **Suites por día** — histograma de fecha con cardinalidad de `suite_id`.
3. **Por perfil** — tarta `perfil_objetivo` (vulnerable / mitigado),
   filtrando `veredicto` existe para contar ejecuciones, no eventos
   de traza.
4. **Línea temporal por ejecución** — tabla filtrada por `run_id`:
   `secuencia`, `@timestamp`, `paso`, `resultado`, `ref_evidencia`,
   ordenada por `secuencia` ascendente.
5. **Errores** — contador con `paso: error` o `resultado: timeout`.
6. **Limpieza** — contador por `estado_limpieza` en el evento final.
7. **Duración** — `duracion_ms` del evento final de cada perfil, directo,
   sin cálculo: media y máximo por `perfil_objetivo`.

## Notas

- Guardar el dashboard tras cada cambio.
- Al desplegar en g4-lk, exportar el dashboard real a
  `bmt-dashboards.ndjson` para que la entrega sea reproducible.
- No enseñar direcciones internas en capturas para la entrega.
