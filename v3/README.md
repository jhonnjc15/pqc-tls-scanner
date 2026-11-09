# v3 — mediciones TLS 1.3

Desde la raíz del repositorio:

```bash
uv run python v3/main.py
```

Lee `v3/data/domains.txt` (un hostname por línea; admite líneas vacías y comentarios que empiezan por `#`) y guarda un Excel en `v3/results/scan_YYYYMMDD_HHMMSS.xlsx`. Requiere Python 3.15, OpenSSL 3.5+, `openpyxl` y `dnspython`; `uv` instala las dependencias declaradas en `pyproject.toml`.

Cada dominio se resuelve una sola vez. Se intenta TCP/443 con las IP IPv4 primero y luego IPv6, en el orden recibido, y se usa la primera alcanzable para seis conexiones TLS independientes con el hostname original como SNI. No se prueban otros hostnames si falla. El timeout para DNS, TCP, TLS y RIPEstat se configura con `TIMEOUT_SECONDS` en `v3/main.py`.

P0 ofrece `X25519MLKEM768:X25519` como referencia: el grupo negociado indica cuál se seleccionó, no enumera todos los grupos del servidor. P1 es el control `X25519`. P2–P5 ofrecen individualmente `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` y `MLKEM1024`. Los grupos ofrecidos para cada ID se conservan en `metadata`. Un éxito con un solo grupo indica soporte observado bajo estas condiciones; un fallo conserva su causa y no prueba ausencia de soporte.

El Excel no tiene colores, filtros ni formatos especiales. `measurements` contiene una fila por intento, incluso si falla, con solo diez columnas: `domain`, `profile_id`, `connected_ip`, `handshake_success`, `negotiated_group`, `error_type`, `error_message`, `asn`, `bgp_prefix` y `asn_operator`. `metadata` conserva la fecha de inicio, los grupos por perfil y los parámetros compartidos. Las IP se consultan por DNS para elegir el destino, pero no se guardan todas las direcciones resueltas ni el CNAME. ASN, prefijo y operador proceden de RIPEstat cuando están disponibles; no se infiere CDN ni ubicación. Se conserva el hostname original como SNI, pero **se deshabilita la verificación de certificados**: un handshake exitoso no autentica la identidad del servidor ni valida su cadena de confianza.

En ERRC 2026 se utilizó una lista PQC-first de 19 grupos. v3 usa seis perfiles independientes para separar la negociación de referencia del soporte observado, sin ejecutar el perfil histórico.
