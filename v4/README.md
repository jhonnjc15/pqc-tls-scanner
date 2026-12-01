# PQC TLS Scanner v4

Escanea dominios con los perfiles TLS/PQC `P0` a `P6` y guarda un Excel.

La hoja `measurements` incluye `response_time_ms` para cada perfil. El valor
representa el tiempo transcurrido desde el inicio del probe hasta completar la
conexión TCP y el handshake TLS, incluyendo los casos con error.

```bash
uv run python v4/main.py \
  --input v4/data/job_9itCu1iqM-UyYjesQStVyKlTY9nw.csv \
  --rounds 1 \
  --profile-delay 0.5 \
  --limit 3
```

Parámetros:

| Parámetro | Uso | Por defecto |
|---|---|---|
| `--input` | CSV de dominios | CSV de `v4/data/` |
| `--output` | Excel de salida | `v4/results/` |
| `--rounds` | Número de rondas | `5` |
| `--profile-delay` | Pausa entre perfiles | `0.5` segundos |
| `--timeout` | Tiempo máximo de red | `5` segundos |
| `--limit` | Primeros N dominios | Todos |
| `--catalog-dir` | Carpeta de catálogos | `v4/data/catalogs/` |

No hay pausa entre rondas. Si se omite `--limit`, se procesa todo el CSV.

Los snapshots oficiales se pueden actualizar con:

```bash
uv run python v4/update_catalogs.py
```

Azure y Akamai no tienen catálogo incluido todavía.

Actualizar catálogos:

```bash
uv run python v4/update_catalogs.py
```
