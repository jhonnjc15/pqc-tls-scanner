import ssl
import sys
print(sys.version)

ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
print("Groups")
print(ctx.get_groups(include_aliases=True))

print("Versión:", ssl.OPENSSL_VERSION)
print("Número:", ssl.OPENSSL_VERSION_NUMBER)      # entero, ej: 805306368
print("Info:", ssl.OPENSSL_VERSION_INFO)