from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


PROFILES = ["P0", "P1", "P2", "P3", "P4", "P5", "P6"]
PQC_PROFILES = ["P3", "P4", "P5", "P6"]
PQC_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"}
HYBRID_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
PURE_PQC_GROUPS = {"MLKEM1024"}
CLASSICAL_GROUPS = {"x25519", "secp256r1", "secp384r1", "secp521r1"}
REQUIRED_SHEETS = {"domains", "discovery", "endpoints", "measurements", "infrastructure", "metadata"}


def _round_files(campaign_dir: Path) -> list[Path]:
    files = sorted(campaign_dir.glob("*_round-*.xlsx"))
    if not files:
        raise ValueError(f"No round workbooks found in {campaign_dir}")
    return files


def load_raw(campaign_dir: Path) -> dict[str, pd.DataFrame]:
    frames: dict[str, list[pd.DataFrame]] = {name: [] for name in REQUIRED_SHEETS}
    round_ids: list[int] = []
    campaign_ids: set[str] = set()

    for file in _round_files(campaign_dir):
        sheets = pd.read_excel(file, sheet_name=None)
        missing = REQUIRED_SHEETS - set(sheets)
        if missing:
            raise ValueError(f"{file.name} is missing {sorted(missing)}")
        metadata = dict(zip(sheets["metadata"]["campo"], sheets["metadata"]["valor"]))
        campaign_id = str(metadata.get("campaign_id", ""))
        if campaign_id:
            campaign_ids.add(campaign_id)

        source_rounds = set()
        for name in ("domains", "discovery", "endpoints", "measurements", "infrastructure"):
            if "round_id" in sheets[name]:
                source_rounds.update(pd.to_numeric(sheets[name]["round_id"], errors="coerce").dropna().astype(int))
        if len(source_rounds) != 1:
            raise ValueError(f"{file.name} has inconsistent round ids: {sorted(source_rounds)}")
        round_id = source_rounds.pop()
        round_ids.append(round_id)

        for name in REQUIRED_SHEETS - {"metadata"}:
            frame = sheets[name].copy()
            frame["source_file"] = file.name
            frame["campaign_id"] = frame.get("campaign_id", campaign_id)
            frame["round_id"] = frame.get("round_id", round_id)
            frames[name].append(frame)
        metadata_frame = sheets["metadata"].copy()
        metadata_frame["round_id"] = round_id
        metadata_frame["source_file"] = file.name
        frames["metadata"].append(metadata_frame)

    if len(campaign_ids) > 1:
        raise ValueError(f"Multiple campaign ids found: {sorted(campaign_ids)}")
    if len(round_ids) != len(set(round_ids)):
        raise ValueError(f"Duplicate round ids found: {round_ids}")
    if sorted(round_ids) != list(range(1, len(round_ids) + 1)):
        raise ValueError(f"Round ids are not consecutive: {sorted(round_ids)}")
    return {name: pd.concat(values, ignore_index=True) for name, values in frames.items()}


def validate_raw(raw: dict[str, pd.DataFrame]) -> None:
    if raw["domains"].duplicated(["domain", "round_id"]).any():
        raise ValueError("Duplicate domain-round rows")
    if raw["measurements"].duplicated(["domain", "round_id", "profile_id"]).any():
        raise ValueError("Duplicate measurement keys")
    actual = raw["measurements"].groupby(["domain", "round_id"]).profile_id.agg(set)
    invalid = actual[actual.map(lambda values: values != set(PROFILES))]
    if not invalid.empty:
        raise ValueError(f"Domain-rounds without exactly P0-P6: {invalid.index.tolist()[:5]}")


def _join_values(values: pd.Series) -> str:
    return ";".join(sorted({str(value) for value in values.dropna() if str(value) and str(value) != "nan"}))


def _measurement_flags(measurements: pd.DataFrame) -> pd.DataFrame:
    values = measurements.copy()
    values["success"] = values.measurement_status.eq("SUCCESS")
    values["not_executed"] = values.measurement_status.eq("NOT_EXECUTED")
    values["validation_anomaly"] = values.measurement_status.astype(str).isin({"VALIDATION_ERROR", "INVALID"})
    values["failure"] = ~values.success & ~values.not_executed & ~values.validation_anomaly
    values["pqc"] = values.success & values.negotiated_group.isin(PQC_GROUPS)
    values["pqc_pure"] = values.success & values.negotiated_group.isin(PURE_PQC_GROUPS)
    values["pqc_hybrid"] = values.success & values.negotiated_group.isin(HYBRID_GROUPS)
    values["classical"] = values.success & values.negotiated_group.isin(CLASSICAL_GROUPS)
    values["tls12"] = values.success & values.tls_version.eq("TLSv1.2")
    values["tls13"] = values.success & values.tls_version.eq("TLSv1.3")
    values["x25519_tls13"] = values.success & values.tls_version.eq("TLSv1.3") & values.negotiated_group.eq("x25519")
    return values


def build_domain_round(raw: dict[str, pd.DataFrame]) -> pd.DataFrame:
    domains = raw["domains"].copy()
    endpoints = raw["endpoints"].copy()
    infrastructure = raw["infrastructure"].copy()
    measurements = _measurement_flags(raw["measurements"])

    domain_columns = [
        "domain", "normalized_domain", "pais", "prefijo", "top_pais", "rank_global",
        "input_status", "round_id", "discovery_status", "http_status", "http_error", "source_file",
    ]
    domain_columns = [column for column in domain_columns if column in domains.columns]
    result = domains[domain_columns].copy()

    endpoint_columns = ["domain", "round_id", "endpoint_id", "final_host", "connected_ip", "sni", "port", "cname_chain"]
    endpoint = endpoints[[column for column in endpoint_columns if column in endpoints.columns]].drop_duplicates(["domain", "round_id"])
    result = result.merge(endpoint, on=["domain", "round_id"], how="left", validate="one_to_one")

    infra_columns = [
        "endpoint_id", "round_id", "connected_ip", "asn", "bgp_prefix", "asn_operator",
        "infrastructure_provider", "infrastructure_type", "infrastructure_service", "matched_prefix",
        "attribution_status", "attribution_source", "attribution_timestamp",
    ]
    infra = infrastructure[[column for column in infra_columns if column in infrastructure.columns]].drop_duplicates(["endpoint_id", "round_id"])
    if "connected_ip" in infra:
        infra = infra.rename(columns={"connected_ip": "infrastructure_connected_ip"})
    result = result.merge(infra, on=["endpoint_id", "round_id"], how="left", validate="many_to_one")

    wide = measurements.set_index(["domain", "round_id"])
    for profile in PROFILES:
        selected = wide[wide.profile_id.eq(profile)]
        prefix = profile.lower()
        for source, suffix in [
            ("measurement_status", "status"), ("tls_version", "tls_version"), ("negotiated_group", "group"),
            ("error_type", "error_type"), ("response_time_ms", "response_time_ms"), ("success", "success"),
            ("failure", "failure"), ("not_executed", "not_executed"), ("validation_anomaly", "validation_anomaly"),
            ("pqc", "pqc"), ("pqc_pure", "pqc_pure"), ("pqc_hybrid", "pqc_hybrid"),
            ("classical", "classical"), ("tls12", "tls12"), ("tls13", "tls13"),
            ("x25519_tls13", "x25519_tls13"),
        ]:
            result = result.merge(selected[[source]].rename(columns={source: f"{prefix}_{suffix}"}), left_on=["domain", "round_id"], right_index=True, how="left", validate="one_to_one")

    boolean_suffixes = ("_success", "_failure", "_not_executed", "_validation_anomaly", "_pqc", "_pqc_pure", "_pqc_hybrid", "_classical", "_tls12", "_tls13", "_x25519_tls13")
    boolean_columns = [column for column in result.columns if column.endswith(boolean_suffixes)]
    result[boolean_columns] = result[boolean_columns].fillna(False)
    result["pqc_support"] = result[[f"{p.lower()}_pqc" for p in PQC_PROFILES]].any(axis=1)
    result["pqc_deployment"] = result["p1_pqc"]
    result["p2_x25519_support"] = result["p2_x25519_tls13"]
    result["tls12_observed"] = result[[f"{p.lower()}_tls12" for p in PROFILES]].any(axis=1)
    result["tls13_observed"] = result[[f"{p.lower()}_tls13" for p in PROFILES]].any(axis=1)
    result["endpoint_observed"] = result["endpoint_id"].notna()
    result["infrastructure_attributed"] = result.get("attribution_status", pd.Series(index=result.index)).eq("CONFIRMED")
    result["cdn_observed"] = result.get("infrastructure_type", pd.Series(index=result.index)).eq("CDN_EDGE") & result["infrastructure_attributed"]
    result["pqc_infrastructure_attributed"] = result["pqc_support"] & result["infrastructure_attributed"]
    result["pqc_provider"] = result["infrastructure_provider"].where(result["pqc_infrastructure_attributed"])
    result["p1_outcome"] = "OTHER_ERROR"
    result.loc[result.p1_not_executed, "p1_outcome"] = "NOT_EXECUTED"
    result.loc[result.p1_validation_anomaly, "p1_outcome"] = "VALIDATION_ANOMALY"
    result.loc[result.p1_failure, "p1_outcome"] = result.loc[result.p1_failure, "p1_status"].fillna("OTHER_ERROR")
    result.loc[result.p1_classical, "p1_outcome"] = "CLASSICAL"
    result.loc[result.p1_pqc, "p1_outcome"] = "PQC"
    result["p1_pqc_type"] = "NONE"
    result.loc[result.p1_pqc_pure, "p1_pqc_type"] = "PQC_PURE"
    result.loc[result.p1_pqc_hybrid, "p1_pqc_type"] = "PQC_HYBRID"
    result.loc[result.p1_classical, "p1_pqc_type"] = "CLASSICAL"
    result.loc[result.p1_failure, "p1_pqc_type"] = "FAILED"
    result.loc[result.p1_not_executed, "p1_pqc_type"] = "NOT_EXECUTED"
    result.loc[result.p1_validation_anomaly, "p1_pqc_type"] = "VALIDATION_ANOMALY"
    result["tls_version_category"] = "NO_SUCCESSFUL_TLS_MEASUREMENT"
    result.loc[result.discovery_status.eq("NO_SERVICE"), "tls_version_category"] = "NO_SERVICE"
    result.loc[result.discovery_status.eq("HTTP_ONLY"), "tls_version_category"] = "HTTP_ONLY"
    result.loc[result.tls12_observed & ~result.tls13_observed, "tls_version_category"] = "TLS12_ONLY"
    result.loc[result.tls13_observed & ~result.tls12_observed, "tls_version_category"] = "TLS13_ONLY"
    result.loc[result.tls12_observed & result.tls13_observed, "tls_version_category"] = "TLS12_AND_TLS13"
    result.loc[result.discovery_status.eq("TLS_OBSERVED") & ~result.tls12_observed & ~result.tls13_observed, "tls_version_category"] = "TLS_OBSERVED_MEASUREMENT_INCONCLUSIVE"
    return result


def build_profile_summary(domain_round: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for profile in PROFILES:
        prefix = profile.lower()
        grouped = domain_round.groupby("domain", dropna=False)
        frame = grouped.agg(
            expected_rounds=("round_id", "nunique"),
            success_rounds=(f"{prefix}_success", "sum"),
            failed_rounds=(f"{prefix}_failure", "sum"),
            not_executed_rounds=(f"{prefix}_not_executed", "sum"),
            validation_anomaly_rounds=(f"{prefix}_validation_anomaly", "sum"),
        ).reset_index()
        frame["profile_id"] = profile
        groups = domain_round.loc[domain_round[f"{prefix}_success"]].groupby("domain")[f"{prefix}_group"].apply(_join_values)
        versions = domain_round.loc[domain_round[f"{prefix}_success"]].groupby("domain")[f"{prefix}_tls_version"].apply(_join_values)
        frame["groups_observed"] = frame.domain.map(groups).fillna("")
        frame["tls_versions_observed"] = frame.domain.map(versions).fillna("")
        frame["observed_rounds"] = frame.expected_rounds - frame.not_executed_rounds - frame.validation_anomaly_rounds
        frame["consistency"] = "Not observed"
        frame.loc[frame.success_rounds.gt(0) & frame.success_rounds.lt(frame.expected_rounds), "consistency"] = "Intermittent"
        frame.loc[frame.success_rounds.eq(frame.expected_rounds), "consistency"] = "Consistent"
        rows.append(frame)
    return pd.concat(rows, ignore_index=True)[[
        "domain", "profile_id", "expected_rounds", "observed_rounds", "success_rounds", "failed_rounds",
        "not_executed_rounds", "validation_anomaly_rounds", "consistency", "tls_versions_observed", "groups_observed",
    ]]


def build_domain_summary(domain_round: pd.DataFrame) -> pd.DataFrame:
    grouped = domain_round.groupby("domain", dropna=False)
    summary = grouped.agg(
        pais=("pais", "first"), prefijo=("prefijo", "first"), top_pais=("top_pais", "first"), rank_global=("rank_global", "first"),
        rounds_total=("round_id", "nunique"), tls_discovery_rounds=("discovery_status", lambda x: x.eq("TLS_OBSERVED").sum()),
        http_only_rounds=("discovery_status", lambda x: x.eq("HTTP_ONLY").sum()), no_service_rounds=("discovery_status", lambda x: x.eq("NO_SERVICE").sum()),
        endpoint_observed_rounds=("endpoint_observed", "sum"), pqc_support_rounds=("pqc_support", "sum"),
        p1_pure_rounds=("p1_pqc_pure", "sum"),
        p1_hybrid_rounds=("p1_pqc_hybrid", "sum"), p1_classical_rounds=("p1_classical", "sum"),
        p1_failed_rounds=("p1_failure", "sum"), p1_not_executed_rounds=("p1_not_executed", "sum"),
        p1_validation_anomaly_rounds=("p1_validation_anomaly", "sum"),
        p0_tls12_rounds=("p0_tls12", "sum"), p0_tls13_rounds=("p0_tls13", "sum"),
        p2_x25519_rounds=("p2_x25519_support", "sum"), infrastructure_attributed_rounds=("infrastructure_attributed", "sum"),
        cdn_rounds=("cdn_observed", "sum"), pqc_infrastructure_rounds=("pqc_infrastructure_attributed", "sum"),
    ).reset_index()
    summary["p1_pqc_rounds"] = summary.p1_pure_rounds + summary.p1_hybrid_rounds
    for profile in ["P2", "P3", "P4", "P5", "P6"]:
        summary[f"{profile.lower()}_success_rounds"] = grouped[f"{profile.lower()}_success"].sum().reindex(summary.domain).to_numpy()

    def successful_groups(profile: str, predicate: pd.Series) -> pd.Series:
        return domain_round.loc[predicate].groupby("domain")[f"{profile.lower()}_group"].apply(_join_values)

    summary["p0_groups_observed"] = summary.domain.map(successful_groups("P0", domain_round.p0_success)).fillna("")
    summary["p1_groups_observed"] = summary.domain.map(successful_groups("P1", domain_round.p1_success)).fillna("")
    summary["p0_tls_category"] = "NO_SUCCESSFUL_TLS"
    summary.loc[summary.p0_tls12_rounds.gt(0) & summary.p0_tls13_rounds.eq(0), "p0_tls_category"] = "TLS12_ONLY_OBSERVED"
    summary.loc[summary.p0_tls13_rounds.gt(0) & summary.p0_tls12_rounds.eq(0), "p0_tls_category"] = "TLS13_ONLY_OBSERVED"
    summary.loc[summary.p0_tls12_rounds.gt(0) & summary.p0_tls13_rounds.gt(0), "p0_tls_category"] = "VARIABLE_TLS_VERSION"
    summary["p1_negotiation_category"] = "NO_P1_SUCCESS"
    summary.loc[summary.p1_pqc_rounds.gt(0) & summary.p1_classical_rounds.eq(0), "p1_negotiation_category"] = "PQC_ONLY_OBSERVED"
    summary.loc[summary.p1_pqc_rounds.eq(0) & summary.p1_classical_rounds.gt(0), "p1_negotiation_category"] = "CLASSICAL_ONLY_OBSERVED"
    summary.loc[summary.p1_pqc_rounds.gt(0) & summary.p1_classical_rounds.gt(0), "p1_negotiation_category"] = "VARIABLE_NEGOTIATION"

    evidence = domain_round.loc[domain_round.pqc_support]
    group_rounds = evidence.melt(id_vars=["domain", "round_id"], value_vars=[f"{p.lower()}_group" for p in PQC_PROFILES], value_name="pqc_group").dropna(subset=["pqc_group"])
    group_rounds = group_rounds[group_rounds.pqc_group.isin(PQC_GROUPS)].drop_duplicates(["domain", "round_id", "pqc_group"])
    group_values = group_rounds.groupby("domain").pqc_group.apply(_join_values)
    group_counts = group_rounds.groupby("domain").size()
    per_group_counts = group_rounds.groupby(["domain", "pqc_group"])["round_id"].nunique()
    per_group_values = per_group_counts.groupby(level=0).apply(
        lambda values: ";".join(f"{group}={int(count)}" for (_, group), count in values.items())
    )
    summary["pqc_groups_confirmed"] = summary.domain.map(group_values).fillna("")
    summary["pqc_group_count"] = summary.domain.map(group_rounds.groupby("domain").pqc_group.nunique()).fillna(0).astype(int)
    summary["pqc_group_rounds"] = summary.domain.map(per_group_values).fillna("")
    summary["pqc_group_evidence_rows"] = summary.domain.map(group_counts).fillna(0).astype(int)
    summary["pqc_support"] = summary.pqc_support_rounds.gt(0).map({True: "Confirmed", False: "Not observed"})
    summary["pqc_deployment_frequency"] = summary.p1_pqc_rounds / summary.rounds_total
    summary["deployment_status"] = "INCONCLUSIVE"
    summary.loc[summary.p1_pqc_rounds.eq(summary.rounds_total), "deployment_status"] = "CONFIRMED_5_OF_5"
    summary.loc[summary.p1_pqc_rounds.gt(0) & summary.p1_pqc_rounds.lt(summary.rounds_total), "deployment_status"] = "VARIABLE_1_TO_4_OF_5"
    summary.loc[summary.p1_pqc_rounds.eq(0) & summary.p1_classical_rounds.eq(summary.rounds_total), "deployment_status"] = "CLASSICAL_ONLY"
    summary["deployment_type"] = "UNKNOWN"
    summary.loc[summary.p1_pqc_rounds.eq(0) & summary.deployment_status.eq("CLASSICAL_ONLY"), "deployment_type"] = "NONE"
    summary.loc[summary.p1_pqc_rounds.gt(0) & summary.p1_hybrid_rounds.eq(0), "deployment_type"] = "PURE_PQC"
    summary.loc[summary.p1_pqc_rounds.gt(0) & summary.p1_pure_rounds.eq(0), "deployment_type"] = "HYBRID_PQC"
    summary.loc[summary.p1_pure_rounds.gt(0) & summary.p1_hybrid_rounds.gt(0), "deployment_type"] = "MIXED_PURE_HYBRID"
    summary["deployment_confirmed"] = summary.deployment_status.eq("CONFIRMED_5_OF_5")
    summary["support_deployment_gap"] = "NO_PQC_SUPPORT_OBSERVED"
    summary.loc[summary.pqc_support_rounds.gt(0) & summary.deployment_status.eq("CONFIRMED_5_OF_5"), "support_deployment_gap"] = "SUPPORT_AND_CONFIRMED_DEPLOYMENT"
    summary.loc[summary.pqc_support_rounds.gt(0) & summary.deployment_status.eq("VARIABLE_1_TO_4_OF_5"), "support_deployment_gap"] = "SUPPORT_WITH_VARIABLE_NEGOTIATION"
    summary.loc[summary.pqc_support_rounds.gt(0) & ~summary.deployment_status.isin(["CONFIRMED_5_OF_5", "VARIABLE_1_TO_4_OF_5"]), "support_deployment_gap"] = "SUPPORT_WITHOUT_CONFIRMED_DEPLOYMENT"

    providers = domain_round.loc[domain_round.infrastructure_attributed].groupby("domain").infrastructure_provider.apply(_join_values)
    pqc_providers = domain_round.loc[domain_round.pqc_infrastructure_attributed].groupby("domain").pqc_provider.apply(_join_values)
    summary["infrastructure_providers"] = summary.domain.map(providers).fillna("")
    summary["pqc_providers"] = summary.domain.map(pqc_providers).fillna("")
    summary["provider_changed"] = summary.infrastructure_providers.str.split(";").map(lambda values: len([v for v in values if v]) > 1)
    summary["infrastructure_types"] = domain_round.loc[domain_round.infrastructure_attributed].groupby("domain").infrastructure_type.apply(_join_values).reindex(summary.domain).fillna("").to_numpy()
    summary["cdn_observed"] = summary.cdn_rounds.gt(0)
    return summary


def build_tables(campaign_dir: Path) -> dict[str, pd.DataFrame]:
    raw = load_raw(campaign_dir)
    validate_raw(raw)
    domain_round = build_domain_round(raw)
    profile_summary = build_profile_summary(domain_round)
    domain_summary = build_domain_summary(domain_round)
    if len(domain_round) != 25000 or len(profile_summary) != 35000 or len(domain_summary) != 5000:
        raise ValueError(f"Unexpected cardinalities: domain_round={len(domain_round)}, profile_summary={len(profile_summary)}, domain_summary={len(domain_summary)}")
    if domain_round.duplicated(["domain", "round_id"]).any() or profile_summary.duplicated(["domain", "profile_id"]).any() or domain_summary.domain.duplicated().any():
        raise ValueError("Canonical table keys are not unique")
    return {**raw, "domain_round": domain_round, "profile_summary": profile_summary, "domain_summary": domain_summary}


def write_outputs(tables: dict[str, pd.DataFrame], output_dir: Path, campaign_id: str, root: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    aggregated = output_dir / "aggregated"
    aggregated.mkdir(parents=True, exist_ok=True)
    raw_path = output_dir / "consolidated_measurements.xlsx"
    with pd.ExcelWriter(raw_path, engine="openpyxl") as writer:
        for name in ["domains", "discovery", "endpoints", "infrastructure", "measurements", "metadata"]:
            tables[name].to_excel(writer, sheet_name=name[:31], index=False)
    for name in ["domain_round", "profile_summary", "domain_summary"]:
        tables[name].to_excel(output_dir / f"{name}.xlsx", index=False)
    print(f"campaign={campaign_id}")
    print(f"measurements={len(tables['measurements'])} domain_round={len(tables['domain_round'])} profile_summary={len(tables['profile_summary'])} domain_summary={len(tables['domain_summary'])}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build PQC-TLS v6 analytical tables")
    parser.add_argument("--campaign", required=True, help="Campaign id or campaign directory")
    parser.add_argument("--output-dir", default="v4/analisis/tables")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    campaign_dir = Path(args.campaign)
    if not campaign_dir.exists():
        campaign_dir = root / "v4" / "results" / args.campaign
    tables = build_tables(campaign_dir)
    metadata = dict(zip(tables["metadata"]["campo"], tables["metadata"]["valor"]))
    campaign_id = str(metadata.get("campaign_id", campaign_dir.name))
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = root / output_dir
    write_outputs(tables, output_dir, campaign_id, root)


if __name__ == "__main__":
    main()
