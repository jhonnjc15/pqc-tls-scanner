"""Measure TLS groups after selecting a working hostname with a classical baseline."""

import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import dns.exception
import dns.resolver
from openpyxl import Workbook


BASE_DIR = Path(__file__).resolve().parent
DOMAINS_FILE = BASE_DIR / "data" / "domains.txt"
RESULTS_DIR = BASE_DIR / "results"
PORT = 443
TIMEOUT_SECONDS = 5
RETRY_DELAY_SECONDS = 0.5
IP_POLICY = "Primera IP con TCP/443 accesible: IPv4 primero, luego IPv6, en orden DNS"
STRIP_PATTERN = re.compile(r"^\d+[.-]*")
CLASSICAL_GROUPS = "X25519:secp256r1:secp384r1:secp521r1"
PROFILES = (
    ("P0", CLASSICAL_GROUPS),
    ("P1", "MLKEM1024:X25519MLKEM768:X25519"),
    ("P2", "X25519"),
    ("P3", "X25519MLKEM768"),
    ("P4", "SecP256r1MLKEM768"),
    ("P5", "SecP384r1MLKEM1024"),
    ("P6", "MLKEM1024"),
)
FIELDS = (
    "domain", "final_host", "protocol", "profile_id", "connected_ip",
    "asn", "bgp_prefix", "asn_operator", "tls_version", "tls_version_requested",
    "measurement_status", "negotiated_group", "error_type", "error_message",
    "retry_count", "dns_retry_count", "fallback_errors", "http_status", "http_error",
)


def read_domains(path):
    return [host for line in path.read_text(encoding="utf-8").splitlines()
            if (host := line.strip()) and not host.startswith("#")]


def host_candidates(host):
    """Build the same original -> www -> stripped -> www-stripped chain as v2."""
    candidates = [host]
    if not host.startswith("www."):
        candidates.append(f"www.{host}")

    stripped = STRIP_PATTERN.sub("", host)
    if stripped and stripped != host:
        candidates.append(stripped)
        if not stripped.startswith("www."):
            candidates.append(f"www.{stripped}")

    return list(dict.fromkeys(candidates))


def resolve_domain(host):
    """Resolve A then AAAA; retry DNS timeouts/server failures once."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = TIMEOUT_SECONDS
    resolver.lifetime = TIMEOUT_SECONDS
    addresses = []
    errors = []
    retries = 0
    for record_type in ("A", "AAAA"):
        for attempt in range(2):
            try:
                answer = resolver.resolve(host, record_type)
                addresses.extend(str(record) for record in answer)
                break
            except (dns.exception.Timeout, dns.resolver.NoNameservers) as exc:
                if attempt == 0:
                    retries += 1
                    time.sleep(RETRY_DELAY_SECONDS)
                    continue
                errors.append(f"{record_type}: {exc}")
                break
            except dns.exception.DNSException as exc:
                errors.append(f"{record_type}: {exc}")
                break
    if addresses:
        return list(dict.fromkeys(addresses)), "", "", retries
    return [], "DNSError", "; ".join(errors) or "DNS sin direcciones A/AAAA", retries


def connect_ip(ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(TIMEOUT_SECONDS)
        sock.connect((ip, PORT))
        return sock
    except OSError:
        sock.close()
        raise


def select_ip(addresses):
    """Test TCP once per resolved IP; later TLS probes use only this destination."""
    errors = []
    for ip in addresses:
        try:
            with connect_ip(ip):
                return ip, "", ""
        except OSError as exc:
            errors.append(f"{ip}: {exc}")
    return "", "TCPConnectionError", "; ".join(errors)


def ripe_data(endpoint, resource):
    url = (f"https://stat.ripe.net/data/{endpoint}/data.json?"
           + urllib.parse.urlencode({"resource": resource}))
    request = urllib.request.Request(url, headers={"User-Agent": "pqc-tls-scanner-v3/0.1"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        document = json.load(response)
    if document.get("status") != "ok":
        raise ValueError(f"RIPEstat {endpoint}: respuesta no válida")
    return document["data"]


def infrastructure(ip):
    result = {"asn": "", "bgp_prefix": "", "asn_operator": ""}
    if not ip:
        return result
    try:
        data = ripe_data("network-info", ip)
        result["bgp_prefix"] = data.get("prefix") or ""
        asns = data.get("asns") or []
        result["asn"] = "; ".join(str(asn) for asn in asns)
        if len(asns) == 1:
            overview = ripe_data("as-overview", f"AS{asns[0]}")
            result["asn_operator"] = overview.get("holder") or ""
    except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError):
        pass  # Attribution is optional and must never block the TLS measurements.
    return result


TLS_VERSION_VALUES = {
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


def is_timeout_error(exc):
    return isinstance(exc, (TimeoutError, socket.timeout)) or "timed out" in str(exc).lower()


def measure(host, ip, groups, row, tls_version=None, retry_timeout=False):
    """Run a profile, optionally retrying one timeout for the baseline only."""
    row["tls_version_requested"] = tls_version or "auto"
    attempts = 2 if retry_timeout else 1
    for attempt in range(attempts):
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            if tls_version:
                version = TLS_VERSION_VALUES.get(tls_version)
                if version is None:
                    raise ValueError(f"Versión TLS no soportada para perfiles: {tls_version}")
                context.minimum_version = version
                context.maximum_version = version
            context.set_groups(groups)

            with connect_ip(ip) as sock:
                row["connected_ip"] = sock.getpeername()[0]
                with context.wrap_socket(sock, server_hostname=host,
                                         do_handshake_on_connect=False) as tls_sock:
                    tls_sock.do_handshake()
                    row["measurement_status"] = "SUCCESS"
                    row["tls_version"] = tls_sock.version() or ""
                    row["negotiated_group"] = tls_sock.group() or ""
                    row["error_type"] = ""
                    row["error_message"] = ""
                    return row
        except (OSError, ValueError) as exc:
            row["measurement_status"] = "FAILED"
            row["error_type"] = type(exc).__name__
            row["error_message"] = str(exc)[:1000]
            if retry_timeout and attempt == 0 and is_timeout_error(exc):
                row["retry_count"] += 1
                time.sleep(RETRY_DELAY_SECONDS)
                continue
            return row
    return row


def new_row(host, profile_id, attribution=None):
    row = {field: "" for field in FIELDS}
    row.update(attribution or {})
    row.update(
        domain=host,
        final_host="",
        profile_id=profile_id,
        measurement_status="NOT_APPLICABLE",
        retry_count=0,
        dns_retry_count=0,
    )
    return row


def mark_not_applicable(row, reason):
    row["measurement_status"] = "NOT_APPLICABLE"
    row["error_type"] = "NotApplicable"
    row["error_message"] = reason
    return row


def check_http(host):
    """Check HTTP/80 on the original input hostname, as in v2."""
    try:
        with socket.create_connection((host, 80), timeout=TIMEOUT_SECONDS) as sock:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            response = sock.recv(1024).decode("iso-8859-1", errors="replace")
        parts = response.split()
        if len(parts) >= 2 and parts[1].isdigit():
            return parts[1], ""
        return "0", ""
    except OSError as exc:
        return "", f"{type(exc).__name__}: {str(exc)[:500]}"


def scan_domain(host):
    candidates = host_candidates(host)
    candidate_errors = []
    total_dns_retries = 0
    baseline_row = None
    final_host = ""
    selected_ip = ""

    for candidate in candidates:
        addresses, error_type, error_message, dns_retries = resolve_domain(candidate)
        total_dns_retries += dns_retries
        if not addresses:
            candidate_errors.append(f"{candidate}: {error_type}: {error_message}")
            baseline_row = new_row(host, "P0")
            baseline_row.update(error_type=error_type, error_message=error_message[:1000],
                                measurement_status="FAILED")
            continue

        ip, error_type, error_message = select_ip(addresses)
        if not ip:
            candidate_errors.append(f"{candidate}: {error_type}: {error_message}")
            baseline_row = new_row(host, "P0")
            baseline_row.update(error_type=error_type, error_message=error_message[:1000],
                                measurement_status="FAILED")
            continue

        candidate_row = new_row(host, "P0")
        measure(candidate, ip, CLASSICAL_GROUPS, candidate_row, retry_timeout=True)
        candidate_row["dns_retry_count"] = total_dns_retries
        if candidate_row["measurement_status"] == "SUCCESS":
            baseline_row = candidate_row
            final_host = candidate
            selected_ip = ip
            break

        candidate_errors.append(
            f"{candidate}: {candidate_row['error_type']}: {candidate_row['error_message']}"
        )
        baseline_row = candidate_row

    fallback_errors = " | ".join(candidate_errors)[:4000]
    baseline_row = baseline_row or new_row(host, "P0")
    baseline_row.update(
        final_host=final_host,
        fallback_errors=fallback_errors,
        dns_retry_count=total_dns_retries,
    )

    http_status = ""
    http_error = ""
    if not final_host:
        http_status, http_error = check_http(host)
    protocol = "https" if final_host else "http" if http_status else "failed"

    attribution = infrastructure(selected_ip) if selected_ip else infrastructure("")
    baseline_row.update(attribution)
    baseline_row["protocol"] = protocol
    baseline_row["http_status"] = http_status
    baseline_row["http_error"] = http_error
    rows_by_profile = {"P0": baseline_row}

    if final_host:
        negotiated_version = baseline_row["tls_version"]
        for profile_id, groups in PROFILES[1:]:
            row = new_row(host, profile_id, attribution)
            row.update(
                final_host=final_host,
                protocol=protocol,
                fallback_errors=fallback_errors,
                http_status=http_status,
                http_error=http_error,
                dns_retry_count=total_dns_retries,
            )
            if negotiated_version == "TLSv1.3":
                measure(final_host, selected_ip, groups, row, tls_version=negotiated_version)
            elif negotiated_version == "TLSv1.2" and profile_id == "P2":
                measure(final_host, selected_ip, groups, row, tls_version=negotiated_version)
            else:
                reason = (f"PQC requiere TLS 1.3; P0 negoció {negotiated_version}"
                          if negotiated_version == "TLSv1.2"
                          else f"Versión negociada no contemplada: {negotiated_version}")
                mark_not_applicable(row, reason)
            rows_by_profile[profile_id] = row
    else:
        for profile_id, _groups in PROFILES[1:]:
            row = new_row(host, profile_id)
            row.update(
                protocol=protocol,
                fallback_errors=fallback_errors,
                http_status=http_status,
                http_error=http_error,
                dns_retry_count=total_dns_retries,
            )
            mark_not_applicable(row, "No se encontró un hostname con P0 exitoso")
            rows_by_profile[profile_id] = row

    rows = [rows_by_profile[profile_id] for profile_id, _ in PROFILES]
    for row in rows:
        if row["measurement_status"] == "SUCCESS":
            status = f"SUCCESS — {row['tls_version']} — {row['negotiated_group']}"
        elif row["measurement_status"] == "NOT_APPLICABLE":
            status = f"N/A — {row['error_message'][:100]}"
        else:
            status = f"ERROR — {row['error_type']}: {row['error_message'][:100]}"
        print(f"  {row['profile_id']}: {status}", flush=True)
    if final_host and final_host != host:
        print(f"  Hostname seleccionado: {final_host}", flush=True)
    if http_status:
        print(f"  HTTP/80 en hostname original: {http_status}", flush=True)
    return rows


def write_excel(rows, started_at, domain_count, output):
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "measurements"
    sheet.append(FIELDS)
    for row in rows:
        sheet.append([row[field] for field in FIELDS])

    metadata = workbook.create_sheet("metadata")
    metadata.append(("campo", "valor"))
    entries = [
        ("started_at_utc", started_at.isoformat(timespec="seconds")),
        ("domains_file", str(DOMAINS_FILE)),
        ("domain_count", domain_count),
        ("python_version", sys.version.split()[0]),
        ("openssl_version", ssl.OPENSSL_VERSION),
        ("scanner_version", "v3.1"),
        ("timeout_seconds", TIMEOUT_SECONDS),
        ("retry_policy", "Un reintento DNS por timeout/NoNameservers y un reintento P0 por timeout"),
        ("ip_selection_policy", IP_POLICY),
        ("hostname_fallback_policy", "Original -> www original -> prefijo numérico eliminado -> www normalizado; detenerse en P0 exitoso"),
        ("numeric_prefix_pattern", STRIP_PATTERN.pattern),
        ("sni_policy", "Hostname final seleccionado por P0"),
        ("asn_source", "RIPEstat network-info; operador: as-overview cuando está disponible"),
        ("tls_policy", "P0 negocia la versión disponible; los perfiles siguientes se fijan a esa versión"),
        ("tls12_policy", "Registrar P0 y ejecutar P2 clásico; P1 y perfiles PQC son no aplicables"),
        ("http_policy", "Si ningún candidato completa P0, comprobar HTTP/80 solo en el hostname original"),
        ("protocol_policy", "https si P0 completa TLS; http si HTTP/80 responde; failed si ninguno responde"),
        ("baseline_profile", f"P0: {CLASSICAL_GROUPS}"),
    ]
    entries.extend((profile_id, groups) for profile_id, groups in PROFILES)
    for entry in entries:
        metadata.append(entry)

    output.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(output)


def main():

    started_at = datetime.now(timezone.utc)
    domains = read_domains(DOMAINS_FILE)
    rows = []
    for index, host in enumerate(domains, 1):
        print(f"[{index}/{len(domains)}] {host}", flush=True)
        rows.extend(scan_domain(host))
    output = RESULTS_DIR / f"scan_{started_at.strftime('%Y%m%d_%H%M%S')}.xlsx"
    write_excel(rows, started_at, len(domains), output)
    print(f"Excel: {output}\nMediciones registradas: {len(rows)}")


if __name__ == "__main__":
    main()
