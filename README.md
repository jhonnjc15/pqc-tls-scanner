# pqc-tls-scanner

Escáner TLS para detectar soporte de grupos post-cuánticos (ML-KEM) en servidores.

## Requisitos

- **Python 3.15+** (necesario para `ssl.SSLContext.set_groups()` y `SSLSocket.group()`)
- **uv** (gestor de Python y dependencias)

## Instalación rápida

```bash
# 1. Instalar uv
curl -LsSf https://astral.sh/uv/install.sh | sh
source $HOME/.local/bin/env

# 2. Instalar Python 3.15 estable (requerido para APIs de grupos TLS 1.3)
uv python install 3.15

# 3. Clonar y usar
git clone git@github.com:jhonnjc15/pqc-tls-scanner.git
cd pqc-tls-scanner
uv run --python 3.15 v1/main.py cloudflare.com "X25519MLKEM768:X25519"
```

Si `uv` indica `No download found` al instalar Python 3.15, actualiza el gestor con `uv self update` y repite `uv python install 3.15`.

Para comprobar el intérprete y la versión de OpenSSL utilizados por el proyecto:

```bash
uv run --python 3.15 python -c 'import sys, ssl; print(sys.version); print(ssl.OPENSSL_VERSION)'
```

## Por qué Python 3.15

Las APIs `set_groups()` / `get_groups()` / `SSLSocket.group()` para inspeccionar y configurar grupos de intercambio de claves TLS 1.3 (incluyendo híbridos PQC como `X25519MLKEM768`) **solo existen en Python 3.15+**. Python 3.14 no las tiene.

## Análisis v4

El análisis reproducible se encuentra en `v4/analisis/`. Utiliza la campaña
consolidada de cinco rondas y genera las tablas canónicas y los KPI para el
paper.

### Generar tablas base

```bash
uv run python v4/analisis/src/build_analysis.py \
  --campaign campaign-20261205T000645Z-13ea0b
```

El comando lee la campaña desde `v4/results/` y genera:

- `v4/analisis/tables/consolidated_measurements.xlsx`;
- `v4/analisis/tables/domain_round.xlsx`;
- `v4/analisis/tables/profile_summary.xlsx`;
- `v4/analisis/tables/domain_summary.xlsx`.

### Ejecutar notebooks y KPI

```bash
cd v4/analisis/notebooks

for notebook in *.ipynb; do
  uv run jupyter execute --inplace --timeout=300 "$notebook"
done
```

Los KPI se guardan en `v4/analisis/tables/aggregated/`. Los Excel son salidas
generadas localmente y están excluidos de Git.
