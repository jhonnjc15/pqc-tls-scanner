"""Round-based PQC TLS measurement campaign.

The discovery probes and the experimental measurements are intentionally kept
separate. Certificate verification is disabled because this scanner measures
TLS negotiation, not certificate trust.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

import dns.exception
import dns.resolver
from openpyxl import Workbook


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_INPUT = BASE_DIR / "data" / "job_9itCu1iqM-UyYjesQStVyKlTY9nw.csv"
DEFAULT_RESULTS = BASE_DIR / "results"
PORT = 443
DEFAULT_TIMEOUT = 5.0
DEFAULT_ROUNDS = 5
DEFAULT_PROFILE_DELAY = 0.5
REQUIRED_COLUMNS = ("pais", "prefijo", "top_pais", "rank_global", "domain")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
CLASSICAL_GROUPS = "X25519:secp256r1:secp384r1:secp521r1"
PROFILES = (
    ("P0", "auto", CLASSICAL_GROUPS),
    ("P1", "TLSv1.3", "MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519"),
    ("P2", "TLSv1.3", "X25519"),
    ("P3", "TLSv1.3", "X25519MLKEM768"),
    ("P4", "TLSv1.3", "SecP256r1MLKEM768"),
    ("P5", "TLSv1.3", "SecP384r1MLKEM1024"),
    ("P6", "TLSv1.3", "MLKEM1024"),
)
MEASUREMENT_FIELDS = (
    "campaign_id", "endpoint_id", "pais", "prefijo", "top_pais", "rank_global", "domain", "final_host", "round_id",
    "profile_id", "timestamp_utc", "response_time_ms", "connected_ip", "sni", "port",
    "tls_version_requested", "tls_version", "negotiated_group", "measurement_status",
    "error_type", "error_message",
)
INFRASTRUCTURE_FIELDS = (
    "campaign_id", "endpoint_id", "round_id", "connected_ip", "asn", "bgp_prefix",
    "asn_operator", "infrastructure_provider", "infrastructure_type",
    "infrastructure_service", "matched_prefix", "attribution_status",
    "attribution_source", "attribution_timestamp",
)


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def normalize_domain(value):
    return value.strip().lower().rstrip(".")


def valid_domain(value):
    return bool(DOMAIN_RE.fullmatch(value)) and ".." not in value


def read_domains(path, limit=None):
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames is None or tuple(reader.fieldnames) != REQUIRED_COLUMNS:
            raise ValueError(f"Encabezados esperados: {', '.join(REQUIRED_COLUMNS)}")
        rows = []
        seen = set()
        for row_number, row in enumerate(reader, 2):
            original = row.get("domain", "")
            normalized = normalize_domain(original)
            duplicate = normalized in seen
            seen.add(normalized)
            row.update(
                input_row=row_number,
                original_domain=original,
                normalized_domain=normalized,
                input_status=("DUPLICATE" if duplicate else "VALID" if valid_domain(normalized) else "INVALID"),
            )
            rows.append(row)
            if limit is not None and len(rows) >= limit:
                break
    return rows


def host_candidates(host):
    candidates = [host]
    if host.startswith("www."):
        candidates.append(host[4:])
    else:
        candidates.append(f"www.{host}")
    return list(dict.fromkeys(candidates))


def resolver_for(timeout):
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver


def cname_chain(resolver, host):
    chain = []
    current = host
    for _ in range(8):
        try:
            answer = resolver.resolve(current, "CNAME")
            target = str(answer[0]).rstrip(".")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers,
                dns.exception.Timeout, dns.exception.DNSException):
            break
        chain.append(target)
        if target == current:
            break
        current = target
    return chain


def resolve_domain(host, timeout):
    resolver = resolver_for(timeout)
    addresses = []
    errors = []
    retries = 0
    resolved_at = utc_now()
    for record_type in ("A", "AAAA"):
        for attempt in range(2):
            try:
                answer = resolver.resolve(host, record_type)
                for record in answer:
                    address = str(record)
                    if address not in {item["address"] for item in addresses}:
                        addresses.append({"address": address, "record_type": record_type, "dns_order": len(addresses) + 1})
                break
            except (dns.exception.Timeout, dns.resolver.NoNameservers) as exc:
                if attempt == 0:
                    retries += 1
                    time.sleep(0.5)
                    continue
                errors.append(f"{record_type}: {exc}")
                break
            except dns.resolver.NXDOMAIN as exc:
                errors.append(f"{record_type}: NXDOMAIN")
                break
            except (dns.resolver.NoAnswer, dns.exception.DNSException) as exc:
                errors.append(f"{record_type}: {exc}")
                break
    return {
        "addresses": addresses,
        "cname_chain": cname_chain(resolver, host),
        "resolved_at": resolved_at,
        "dns_retries": retries,
        "error": "; ".join(errors),
    }


def discovery_row(candidate, resolution, ip="", record_type="", dns_order="",
                  tcp_status="", tls_profile="", tls_status="", error=""):
    return {
        "candidate": candidate,
        "ip": ip,
        "record_type": record_type,
        "dns_order": dns_order,
        "cname_chain": " | ".join(resolution["cname_chain"]),
        "resolved_at": resolution["resolved_at"],
        "dns_retries": resolution["dns_retries"],
        "tcp_status": tcp_status,
        "tls_profile": tls_profile,
        "tls_status": tls_status,
        "error": error,
    }


def connect_ip(ip, timeout):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((ip, PORT, 0, 0) if family == socket.AF_INET6 else (ip, PORT))
    return sock


def tcp_probe(ip, timeout):
    for attempt in range(2):
        try:
            with connect_ip(ip, timeout):
                return "SUCCESS", ""
        except (TimeoutError, socket.timeout) as exc:
            if attempt == 0:
                time.sleep(0.5)
                continue
            return "TIMEOUT", str(exc)
        except ConnectionResetError as exc:
            return "CONNECTION_RESET", str(exc)
        except OSError as exc:
            return "TCP_FAILED", str(exc)
    return "TCP_FAILED", "TCP failed"


TLS_VERSIONS = {"TLSv1.3": ssl.TLSVersion.TLSv1_3}


def classify_tls_error(exc):
    text = str(exc)
    lower = text.lower()
    if isinstance(exc, (TimeoutError, socket.timeout)) or "timed out" in lower:
        return "TIMEOUT"
    if isinstance(exc, ConnectionResetError) or "connection reset" in lower:
        return "CONNECTION_RESET"
    if isinstance(exc, ssl.SSLError):
        return "TLS_REJECTED"
    if isinstance(exc, OSError):
        return "TCP_FAILED"
    if isinstance(exc, ValueError):
        return "SCANNER_ERROR"
    return "UNKNOWN_ERROR"


def tls_probe(host, ip, profile, timeout):
    profile_id, requested, groups = profile
    timestamp = utc_now()
    started = time.perf_counter()
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        if requested in TLS_VERSIONS:
            context.minimum_version = TLS_VERSIONS[requested]
            context.maximum_version = TLS_VERSIONS[requested]
        context.set_groups(groups)
        with connect_ip(ip, timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                tls_sock.do_handshake()
                return {
                    "profile_id": profile_id, "timestamp_utc": timestamp, "connected_ip": ip,
                    "response_time_ms": round((time.perf_counter() - started) * 1000, 3),
                    "tls_version_requested": requested, "tls_version": tls_sock.version() or "",
                    "negotiated_group": tls_sock.group() or "", "measurement_status": "SUCCESS",
                    "error_type": "", "error_message": "",
                }
    except Exception as exc:  # The original exception is retained in the output.
        return {
            "profile_id": profile_id, "timestamp_utc": timestamp, "connected_ip": ip,
            "response_time_ms": round((time.perf_counter() - started) * 1000, 3),
            "tls_version_requested": requested, "tls_version": "", "negotiated_group": "",
            "measurement_status": classify_tls_error(exc), "error_type": type(exc).__name__,
            "error_message": str(exc)[:1000],
        }


def check_http(host, timeout):
    try:
        with socket.create_connection((host, 80), timeout=timeout) as sock:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            response = sock.recv(1024).decode("iso-8859-1", errors="replace")
        parts = response.split()
        return (parts[1] if len(parts) > 1 and parts[1].isdigit() else "0"), ""
    except OSError as exc:
        return "", f"{type(exc).__name__}: {str(exc)[:500]}"


def discover_endpoint(domain, timeout, round_id):
    records = []
    selected = None
    for candidate in host_candidates(domain["normalized_domain"]):
        resolution = resolve_domain(candidate, timeout)
        if not resolution["addresses"]:
            records.append(discovery_row(candidate, resolution, error=resolution["error"]))
            continue
        for address in resolution["addresses"]:
            ip = address["address"]
            tcp_status, tcp_error = tcp_probe(ip, timeout)
            if tcp_status != "SUCCESS":
                records.append(discovery_row(candidate, resolution, ip, address["record_type"], address["dns_order"],
                                             tcp_status=tcp_status, error=tcp_error))
                continue
            for profile in PROFILES:
                probe = tls_probe(candidate, ip, profile, timeout)
                records.append(discovery_row(candidate, resolution, ip, address["record_type"], address["dns_order"],
                                             tcp_status=tcp_status, tls_profile=profile[0],
                                             tls_status=probe["measurement_status"], error=probe["error_message"]))
                if probe["measurement_status"] == "SUCCESS" and selected is None:
                    selected = {
                        "endpoint_id": f"ep-{uuid.uuid4().hex[:12]}", "final_host": candidate,
                        "connected_ip": ip, "sni": candidate, "port": PORT,
                        "cname_chain": " | ".join(resolution["cname_chain"]), "round_id": round_id,
                    }
                    break
            if selected is not None:
                break
        if selected is not None:
            break
    http_status, http_error = ("", "") if selected else check_http(domain["normalized_domain"], timeout)
    return selected, records, http_status, http_error


def endpoint_for_round(previous, selected):
    if previous and selected and previous["final_host"] == selected["final_host"] and previous["connected_ip"] == selected["connected_ip"]:
        selected["endpoint_id"] = previous["endpoint_id"]
    return selected


def ripe_data(endpoint, resource, timeout):
    url = f"https://stat.ripe.net/data/{endpoint}/data.json?{urllib.parse.urlencode({'resource': resource})}"
    request = urllib.request.Request(url, headers={"User-Agent": "pqc-tls-scanner-v4/0.1"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        document = json.load(response)
    if document.get("status") != "ok":
        raise ValueError(f"RIPEstat {endpoint}: respuesta no válida")
    return document["data"]


def provider_catalogs(catalog_dir):
    catalogs = []
    if not catalog_dir or not catalog_dir.exists():
        return catalogs
    for path in sorted(catalog_dir.glob("*.json")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            document["snapshot_file"] = str(path)
            document["snapshot_hash"] = file_sha256(path)
            catalogs.append(document)
        except (OSError, ValueError, TypeError):
            continue
    return catalogs


def attribute(ip, timeout, catalogs, cache):
    timestamp = utc_now()
    result = {field: "" for field in INFRASTRUCTURE_FIELDS}
    result.update(connected_ip=ip, attribution_timestamp=timestamp)
    cache_key = ip
    if cache_key in cache:
        return cache[cache_key].copy()
    try:
        network = ripe_data("network-info", ip)
        result["bgp_prefix"] = network.get("prefix") or ""
        asns = network.get("asns") or []
        result["asn"] = "; ".join(str(asn) for asn in asns)
        if len(asns) == 1:
            result["asn_operator"] = (ripe_data("as-overview", f"AS{asns[0]}").get("holder") or "")
    except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError) as exc:
        result["attribution_status"] = "LOOKUP_ERROR"
        result["attribution_source"] = f"RIPEstat: {type(exc).__name__}"
    try:
        address = ipaddress.ip_address(ip)
        matches = []
        for catalog in catalogs:
            for prefix in catalog.get("prefixes", []):
                if address in ipaddress.ip_network(prefix):
                    matches.append((catalog, prefix))
        if len(matches) == 1:
            catalog, prefix = matches[0]
            result.update(infrastructure_provider=catalog.get("provider", ""),
                          infrastructure_type=catalog.get("type", "UNKNOWN"),
                          infrastructure_service=catalog.get("service", ""),
                          matched_prefix=prefix, attribution_status="CONFIRMED",
                          attribution_source=catalog.get("source_url", catalog.get("snapshot_file", "")))
        elif len(matches) > 1:
            result["attribution_status"] = "AMBIGUOUS"
            result["attribution_source"] = "; ".join(item[0].get("provider", "") for item in matches)
        elif result["attribution_status"] == "":
            result["attribution_status"] = "NOT_IDENTIFIED"
    except ValueError as exc:
        result["attribution_status"] = "LOOKUP_ERROR"
        result["attribution_source"] = str(exc)
    cache[cache_key] = result.copy()
    return result


def empty_measurement(domain, endpoint, round_id, profile_id, reason):
    return dict.fromkeys(MEASUREMENT_FIELDS, "") | {
        "endpoint_id": endpoint.get("endpoint_id", "") if endpoint else "",
        "pais": domain["pais"], "prefijo": domain["prefijo"], "top_pais": domain["top_pais"],
        "rank_global": domain["rank_global"], "domain": domain["original_domain"],
        "final_host": endpoint.get("final_host", "") if endpoint else "",
        "round_id": round_id, "profile_id": profile_id, "timestamp_utc": utc_now(),
        "measurement_status": "NOT_EXECUTED", "error_type": "EndpointUnavailable",
        "error_message": reason,
    }


def measurement_row(domain, endpoint, round_id, probe):
    return {"campaign_id": "", "endpoint_id": endpoint["endpoint_id"], "pais": domain["pais"],
            "prefijo": domain["prefijo"], "top_pais": domain["top_pais"], "rank_global": domain["rank_global"],
            "domain": domain["original_domain"], "final_host": endpoint["final_host"],
            "round_id": round_id, "profile_id": probe["profile_id"], "timestamp_utc": probe["timestamp_utc"],
            "response_time_ms": probe["response_time_ms"],
            "connected_ip": probe["connected_ip"], "sni": endpoint["sni"], "port": endpoint["port"],
            "tls_version_requested": probe["tls_version_requested"], "tls_version": probe["tls_version"],
            "negotiated_group": probe["negotiated_group"], "measurement_status": probe["measurement_status"],
             "error_type": probe["error_type"], "error_message": probe["error_message"]}


def global_percentage(round_id, domain_index, profile_index, domain_total, total_measurements):
    completed = ((round_id - 1) * domain_total * len(PROFILES) +
                 (domain_index - 1) * len(PROFILES) + profile_index + 1)
    return completed / total_measurements * 100 if total_measurements else 100.0


def write_workbook(path, domains, discoveries, endpoints, measurements, infrastructures, metadata):
    workbook = Workbook(write_only=True)
    sheets = {
        "domains": (list(REQUIRED_COLUMNS) + ["input_row", "normalized_domain", "input_status", "discovery_status", "http_status", "http_error"], domains),
        "discovery": (list(discoveries[0].keys()) if discoveries else ["candidate", "ip"], discoveries),
        "endpoints": (list(endpoints[0].keys()) if endpoints else ["endpoint_id"], endpoints),
        "measurements": (list(MEASUREMENT_FIELDS), measurements),
        "infrastructure": (list(INFRASTRUCTURE_FIELDS), infrastructures),
    }
    for index, (name, (headers, rows)) in enumerate(sheets.items()):
        sheet = workbook.create_sheet(name)
        sheet.append(headers)
        for row in rows:
            sheet.append([row.get(field, "") for field in headers])
    metadata_sheet = workbook.create_sheet("metadata")
    metadata_sheet.append(("campo", "valor"))
    for key, value in metadata.items():
        metadata_sheet.append((key, value))
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(f".{path.name}.tmp")
    temporary_path.unlink(missing_ok=True)
    try:
        workbook.save(temporary_path)
        os.replace(temporary_path, path)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise


def validate_groups():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for profile_id, _requested, groups in PROFILES:
        try:
            context.set_groups(groups)
        except (AttributeError, ValueError, ssl.SSLError) as exc:
            raise RuntimeError(f"El entorno no reconoce {profile_id} ({groups}): {exc}") from exc


def measure_endpoint(domain, endpoint, round_id, campaign_id, timeout, profile_delay,
                     domain_index, domain_total, total_measurements):
    rows = []
    for index, profile in enumerate(PROFILES):
        if index:
            time.sleep(profile_delay)
        probe = tls_probe(endpoint["sni"], endpoint["connected_ip"], profile, timeout)
        row = measurement_row(domain, endpoint, round_id, probe)
        row["campaign_id"] = campaign_id
        rows.append(row)
        domain_percentage = domain_index / domain_total * 100
        campaign_percentage = global_percentage(
            round_id, domain_index, index, domain_total, total_measurements
        )
        print(
            f"[round {round_id}] [{domain_index}/{domain_total} {domain_percentage:5.1f}%] "
            f"[global {campaign_percentage:6.3f}%] "
            f"{domain['original_domain']} | {profile[0]} | "
            f"{probe['measurement_status']} | {probe['response_time_ms']} ms",
            flush=True,
        )
    return rows


def process_domain(domain, round_id, campaign_id, timeout, profile_delay, catalogs,
                   attribution_cache, previous_endpoints, discoveries, endpoints,
                   measurements, infrastructures, domain_index, domain_total, total_measurements):
    if domain["input_status"] != "VALID":
        domain["discovery_status"] = domain["input_status"]
        return

    selected, discovery_rows, http_status, http_error = discover_endpoint(domain, timeout, round_id)
    for row in discovery_rows:
        row.update(campaign_id=campaign_id, round_id=round_id, domain=domain["original_domain"])
        discoveries.append(row)

    domain.update(
        discovery_status="TLS_OBSERVED" if selected else "HTTP_ONLY" if http_status else "NO_SERVICE",
        http_status=http_status,
        http_error=http_error,
    )
    key = domain["normalized_domain"]
    selected = endpoint_for_round(previous_endpoints.get(key), selected)
    if not selected:
        for index, (profile_id, _requested, _groups) in enumerate(PROFILES):
            measurements.append(
                empty_measurement(domain, None, round_id, profile_id, "No se confirmó un endpoint TLS")
            )
            domain_percentage = domain_index / domain_total * 100
            campaign_percentage = global_percentage(
                round_id, domain_index, index, domain_total, total_measurements
            )
            print(
                f"[round {round_id}] [{domain_index}/{domain_total} {domain_percentage:5.1f}%] "
                f"[global {campaign_percentage:6.3f}%] "
                f"{domain['original_domain']} | {profile_id} | NOT_EXECUTED",
                flush=True,
            )
        return

    selected.update(
        campaign_id=campaign_id,
        domain=domain["original_domain"],
        pais=domain["pais"],
        prefijo=domain["prefijo"],
        top_pais=domain["top_pais"],
        rank_global=domain["rank_global"],
    )
    endpoints.append(selected.copy())
    previous_endpoints[key] = selected.copy()

    infrastructure = attribute(selected["connected_ip"], timeout, catalogs, attribution_cache)
    infrastructure.update(campaign_id=campaign_id, endpoint_id=selected["endpoint_id"], round_id=round_id)
    infrastructures.append(infrastructure)
    measurements.extend(
        measure_endpoint(domain, selected, round_id, campaign_id, timeout, profile_delay,
                         domain_index, domain_total, total_measurements)
    )


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Campaña round-based de medición PQC TLS")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    parser.add_argument("--profile-delay", type=float, default=DEFAULT_PROFILE_DELAY)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--catalog-dir", type=Path, default=BASE_DIR / "data" / "catalogs")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.rounds < 1 or args.profile_delay < 0 or args.timeout <= 0 or (args.limit is not None and args.limit < 1):
        raise SystemExit("rounds, timeout y limit deben ser positivos; profile-delay no puede ser negativo")
    if not args.input.exists():
        raise SystemExit(f"No existe el CSV de entrada: {args.input}")
    validate_groups()
    domains = read_domains(args.input, args.limit)
    campaign_id = f"campaign-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}"
    results_root = args.output or DEFAULT_RESULTS
    if results_root.suffix.lower() == ".xlsx":
        results_root = results_root.parent
    campaign_dir = results_root / campaign_id
    attribution_cache = {}
    catalogs = provider_catalogs(args.catalog_dir)
    started = utc_now()
    metadata = {"schema_version": "v4.0", "scanner_version": "v4.0", "campaign_id": campaign_id,
                "input_file": str(args.input), "input_sha256": file_sha256(args.input),
                "domain_count": len(domains), "rounds": args.rounds, "profile_delay_seconds": args.profile_delay,
                "timeout_seconds": args.timeout, "started_at_utc": started, "campaign_status": "RUNNING",
                "python_version": sys.version.split()[0], "openssl_version": ssl.OPENSSL_VERSION,
                "tls_certificate_policy": "TLS negotiation only; certificate verification disabled",
                "profile_configuration": json.dumps(PROFILES),
                "catalog_files": json.dumps([
                    {key: item.get(key, "") for key in ("provider", "service", "source_url", "retrieved_at", "version", "source_sha256", "snapshot_file", "snapshot_hash")}
                    for item in catalogs
                ])}
    for domain in domains:
        domain.update(discovery_status="NOT_EXECUTED", http_status="", http_error="")
    previous_endpoints = {}
    current_round_id = None
    current_round_output = None
    discoveries, endpoints, measurements, infrastructures = [], [], [], []
    measurement_count = 0
    total_measurements = len(domains) * args.rounds * len(PROFILES)
    try:
        for round_id in range(1, args.rounds + 1):
            current_round_id = round_id
            current_round_output = campaign_dir / f"{campaign_id}_round-{round_id:02d}.xlsx"
            discoveries, endpoints, measurements, infrastructures = [], [], [], []
            round_started = utc_now()
            metadata["round_id"] = round_id
            metadata[f"round_{round_id}_started_at_utc"] = round_started
            for domain_index, domain in enumerate(domains, 1):
                process_domain(
                    domain, round_id, campaign_id, args.timeout, args.profile_delay,
                    catalogs, attribution_cache, previous_endpoints, discoveries,
                    endpoints, measurements, infrastructures, domain_index, len(domains),
                    total_measurements,
                )
            metadata[f"round_{round_id}_ended_at_utc"] = utc_now()
            metadata[f"round_{round_id}_status"] = "COMPLETED"
            metadata["campaign_status"] = "COMPLETED" if round_id == args.rounds else "RUNNING"
            if round_id == args.rounds:
                metadata["ended_at_utc"] = utc_now()
            write_workbook(current_round_output, domains, discoveries, endpoints, measurements, infrastructures, metadata)
            measurement_count += len(measurements)
            discoveries.clear()
            endpoints.clear()
            measurements.clear()
            infrastructures.clear()
    except KeyboardInterrupt:
        metadata["campaign_status"] = "INTERRUPTED"
        metadata["ended_at_utc"] = utc_now()
        if current_round_id is not None and current_round_output is not None:
            metadata[f"round_{current_round_id}_status"] = "INTERRUPTED"
            write_workbook(current_round_output, domains, discoveries, endpoints, measurements, infrastructures, metadata)
        raise
    metadata["campaign_status"] = "COMPLETED"
    metadata["ended_at_utc"] = utc_now()
    print(f"Resultados: {campaign_dir}")
    print(f"Campaña: {campaign_id}; dominios: {len(domains)}; mediciones: {measurement_count}")


if __name__ == "__main__":
    main()
