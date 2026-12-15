# PQC-TLS Analysis v6

This analysis keeps the experimental evidence at three levels:

1. `domain_round`: one row per domain and round (`25,000` rows).
2. `profile_summary`: one row per domain and profile (`35,000` rows).
3. `domain_summary`: one row per domain (`5,000` rows).

All generated files are kept under `v4/analisis/`.

## Build

```bash
uv run python v4/analisis/src/build_analysis.py \
  --campaign campaign-20261205T000645Z-13ea0b
```

The campaign may also be passed as a directory. By default the source is
looked up under `v4/results/` and outputs are written to `v4/analisis/tables`.

## Rules

- `domain_round` is the canonical unit for associating profiles, endpoints and infrastructure.
- PQC support evidence comes from the individual probes `P3-P6`; `P1` is reserved for deployment negotiation.
- A PQC group is counted once per domain-round, even when it is observed in more than one eligible profile.
- P1 results distinguish pure PQC (`MLKEM1024`), hybrid PQC (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), classical negotiation, failures and non-execution.
- Confirmed deployment requires PQC negotiation in all five P1 rounds. One to four PQC rounds are variable negotiation, not confirmed deployment.
- Deployment type is pure, hybrid or mixed according to the negotiated P1 groups.
- `P2` X25519 support requires a successful TLS 1.3 measurement with group `x25519`.
- Validation anomalies are separate from ordinary measurement failures.
- Infrastructure is attributed only when `attribution_status == CONFIRMED`.
- Unknown or unattributed infrastructure is never interpreted as domain-owned infrastructure.
- Infrastructure associated with PQC is calculated from the same domain-round as the PQC evidence.

## KPI outputs

The notebooks export reproducible KPI tables to `tables/aggregated/`:

- `data_quality.xlsx`: cardinalities and key validation.
- `domain_round_p1_outcomes.xlsx`: P1 outcome counts at domain-round level.
- `profile_consistency.xlsx`: consistency by profile.
- `p1_characterization.xlsx`: the complete 5,000-domain P1 classification.
- `group_support_comparison.xlsx`: P2-P6 domain-profile detail and global group totals.
- `rq1_support_deployment.xlsx`: Support, observed negotiation and confirmed deployment.
- `rq2_support_deployment_gap.xlsx`: gap categories and support/status cross-tabulation.
- `rq3_infrastructure_provider.xlsx`: provider rates and same-round PQC attribution.
- `rq4_regional.xlsx`: all regional counts and percentages with denominators.

Excel is the only generated output format. Multi-sheet KPI workbooks retain
all related tables in one file.

## Notebook order

Run notebooks in numeric order. They inspect generated tables and do not
reimplement the classification rules:

1. `01_data_overview.ipynb`
2. `02_domain_round.ipynb`
3. `03_profile_summary.ipynb`
4. `04_domain_summary.ipynb`
5. `05_rq1_support_deployment.ipynb`
6. `06_rq2_support_deployment_gap.ipynb`
7. `07_rq3_infrastructure.ipynb`
8. `08_rq4_regional.ipynb`
