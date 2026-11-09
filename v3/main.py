"""Six independent TLS 1.3 probes per hostname; keep raw results for later analysis."""

import json
import socket
import ssl
import sys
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
IP_POLICY = "Primera IP con TCP/443 accesible: IPv4 primero, luego IPv6, en orden DNS"
PROFILES = (
    ("P0", "X25519MLKEM768:X25519"),
    ("P1", "X25519"),
    ("P2", "X25519MLKEM768"),
    ("P3", "SecP256r1MLKEM768"),
    ("P4", "SecP384r1MLKEM1024"),
    ("P5", "MLKEM1024"),
)
FIELDS = (
    "domain", "profile_id", "connected_ip", "handshake_success",
    "negotiated_group", "error_type", "error_message", "asn",
    "bgp_prefix", "asn_operator",
)

def read_domains(path):
    return [host for line in path.read_text(encoding="utf-8").splitlines()
            if (host := line.strip()) and not host.startswith("#")]


def resolve_domain(host):
    """Resolve A then AAAA with a timeout, keeping their DNS order."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = TIMEOUT_SECONDS
    resolver.lifetime = TIMEOUT_SECONDS
    addresses = []
    errors = []
    for record_type in ("A", "AAAA"):
        try:
            answer = resolver.resolve(host, record_type)
            addresses.extend(str(record) for record in answer)
        except dns.exception.DNSException as exc:
            errors.append(f"{record_type}: {exc}")
    if addresses:
        return list(dict.fromkeys(addresses)), "", ""
    return [], "DNSError", "; ".join(errors) or "DNS sin direcciones A/AAAA"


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


def measure(host, ip, groups, row):
    """Create a fresh context and socket; record only values actually observed."""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.set_groups(groups)

        with connect_ip(ip) as sock:
            row["connected_ip"] = sock.getpeername()[0]
            with context.wrap_socket(sock, server_hostname=host,
                                     do_handshake_on_connect=False) as tls_sock:
                tls_sock.do_handshake()
                row["handshake_success"] = True
                row["negotiated_group"] = tls_sock.group() or ""
    except (OSError, ValueError) as exc:
        row["error_type"] = type(exc).__name__
        row["error_message"] = str(exc)[:1000]
    return row


def new_row(host, profile_id, attribution):
    row = {field: "" for field in FIELDS}
    row.update(attribution)
    row.update(domain=host, profile_id=profile_id, handshake_success=False)
    return row


def scan_domain(host):
    addresses, error_type, error_message = resolve_domain(host)
    ip = ""
    if addresses:
        ip, error_type, error_message = select_ip(addresses)
    attribution = infrastructure(ip)
    rows = []
    for profile_id, groups in PROFILES:
        row = new_row(host, profile_id, attribution)
        if error_type:
            row["error_type"] = error_type
            row["error_message"] = error_message[:1000]
        else:
            measure(host, ip, groups, row)
        rows.append(row)
        status = f"SUCCESS — {row['negotiated_group']}" if row["handshake_success"] else (
            f"ERROR — {row['error_type']}: {row['error_message'][:100]}")
        print(f"  {profile_id}: {status}", flush=True)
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
        ("scanner_version", "v3.0"),
        ("timeout_seconds", TIMEOUT_SECONDS),
        ("ip_selection_policy", IP_POLICY),
        ("sni_policy", "Hostname original del archivo de dominios; sin fallback"),
        ("asn_source", "RIPEstat network-info; operador: as-overview cuando está disponible"),
        ("tls_policy", "TLS 1.3 exclusivamente; sin verificación de identidad ni cadena de certificados"),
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
    print(f"Excel: {output}\nIntentos registrados: {len(rows)}")


if __name__ == "__main__":
    main()
