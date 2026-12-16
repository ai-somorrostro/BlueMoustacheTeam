# Dashboard Kibana: Verificación de explotabilidad

Índice: `vigilante-explotabilidad-traza` · Tiempo: `@timestamp`

## Paneles

1. **Veredictos** — barras por `resultado` filtrando `paso: desmontar_laboratorio`
   (el evento final lleva el veredicto en `resultado`).
2. **Ejecuciones por día** — histograma de fecha con cardinalidad de `run_id`.
3. **Por perfil** — tarta `perfil_objetivo` (vulnerable / mitigado).
4. **Línea temporal por ejecución** — tabla filtrada por `run_id`:
   `secuencia`, `@timestamp`, `paso`, `resultado`, `ref_evidencia`,
   ordenada por `secuencia` ascendente.
5. **Errores** — contador con `paso: error` o `resultado: timeout`.
6. **Limpieza** — contador por `estado_limpieza` en el evento final.

## Notas

- Duración por ejecución: diferencia entre el primer y el último evento del
  `run_id`; si el equipo añade `duracion_ms` al evento final, panel directo.
- Guardar el dashboard tras cada cambio.
- No enseñar direcciones internas en capturas para la entrega.
