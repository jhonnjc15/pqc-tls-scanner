"""Download machine-readable official CDN/cloud range snapshots.

Azure and Akamai are intentionally not guessed here: their official data
needs a provider-specific parser or a manually supplied official snapshot.
"""

import hashlib
import ipaddress
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


OUTPUT_DIR = Path(__file__).resolve().parent / "data" / "catalogs"
SOURCES = {
    "cloudflare": ("Cloudflare", "CDN_EDGE", "", "https://www.cloudflare.com/ips-v4;https://www.cloudflare.com/ips-v6"),
    "aws_cloudfront": ("AWS", "CDN_EDGE", "CloudFront", "https://ip-ranges.amazonaws.com/ip-ranges.json"),
    "fastly": ("Fastly", "CDN_EDGE", "Fastly CDN", "https://api.fastly.com/public-ip-list"),
    "google_cloud": ("Google Cloud", "CLOUD", "Google Cloud", "https://www.gstatic.com/ipranges/cloud.json"),
}


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "pqc-tls-scanner-v4-catalogs/0.1"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def prefixes_for(name, body):
    if name == "cloudflare":
        return [line.strip() for line in body.decode().splitlines() if line.strip()]
    document = json.loads(body)
    if name == "aws_cloudfront":
        return [item["ip_prefix"] for item in document["prefixes"] if item.get("service") == "CLOUDFRONT"] + [
            item["ipv6_prefix"] for item in document["ipv6_prefixes"] if item.get("service") == "CLOUDFRONT"
        ]
    if name == "fastly":
        return document.get("addresses", []) + document.get("ipv6_addresses", [])
    if name == "google_cloud":
        return [prefix for item in document["prefixes"] for prefix in (item.get("ipv4Prefix"), item.get("ipv6Prefix")) if prefix]
    raise ValueError(f"Fuente no soportada: {name}")


def valid_prefixes(prefixes):
    result = []
    for prefix in prefixes:
        try:
            ipaddress.ip_network(prefix)
        except ValueError:
            continue
        result.append(prefix)
    return result


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    retrieved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for name, (provider, infrastructure_type, service, url) in SOURCES.items():
        urls = url.split(";")
        body = b"".join(download(item) for item in urls)
        document = {
            "provider": provider,
            "type": infrastructure_type,
            "service": service,
            "source_url": url,
            "retrieved_at": retrieved_at,
            "version": "",
            "source_sha256": hashlib.sha256(body).hexdigest(),
            "prefixes": valid_prefixes(prefixes_for(name, body)),
        }
        path = OUTPUT_DIR / f"{name}.json"
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        print(f"{path}: {len(document['prefixes'])} prefixes")


if __name__ == "__main__":
    main()
