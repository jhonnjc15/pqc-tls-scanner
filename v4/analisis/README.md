# Análisis PQC-TLS

Las tablas analíticas se generan a partir de los archivos de campaña en `v4/results/` y se guardan en `v4/analisis/tables/`.

```bash
uv run python v4/analisis/src/build_analysis.py \
  --campaign campaign-20261205T000645Z-13ea0b
```

Las tablas principales son `domain_round.xlsx` (dominio-ronda), `profile_summary.xlsx` (dominio-perfil) y `domain_summary.xlsx` (una fila por dominio).

Los resultados agregados actuales están en `v4/analisis/tables/aggregated/`:

- `data_quality.xlsx`: validación de cardinalidad y claves.
- `profile_consistency.xlsx`: consistencia observada por perfil.
- `p1_characterization.xlsx`: clasificación de P1 por dominio a través de cinco rondas.
- `group_support_comparison.xlsx`: soporte por grupo criptográfico y consistencia 5/5.
- `regional.xlsx`: indicadores resumidos por país.

Los notebooks correspondientes están en `v4/analisis/notebooks/`: `01_data_overview.ipynb`, `03_profile_summary.ipynb`, `04_domain_summary.ipynb` y `regional.ipynb`.
