# Catálogos de infraestructura

Esta carpeta acepta snapshots JSON oficiales. Cada archivo debe tener esta
forma mínima:

```json
{
  "provider": "Cloudflare",
  "type": "CDN_EDGE",
  "service": "",
  "source_url": "https://www.cloudflare.com/ips/",
  "retrieved_at": "2026-01-01T00:00:00Z",
  "version": "",
  "prefixes": ["192.0.2.0/24"]
}
```

No se incluyen rangos inventados. Si no hay snapshots, la atribución queda
como `NOT_IDENTIFIED` o `LOOKUP_ERROR`.
