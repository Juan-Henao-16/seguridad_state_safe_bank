import hashlib
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

def generar_hash_transaccion(datos_transaccion):
    hash_objeto = hashlib.sha256(datos_transaccion.encode())
    return hash_objeto.hexdigest()

def generar_llaves_rsa():
    llave = RSA.generate(2048)
    llave_privada = llave.export_key()
    llave_publica = llave.publickey().export_key()
    return llave_privada, llave_publica

def firmar_transaccion(datos_transaccion, llave_privada_bytes):
    llave_privada = RSA.import_key(llave_privada_bytes)
    hash_datos = SHA256.new(datos_transaccion.encode())
    firma = pkcs1_15.new(llave_privada).sign(hash_datos)
    return firma

def verificar_firma_transaccion(datos_transaccion, firma, llave_publica_bytes):
    llave_publica = RSA.import_key(llave_publica_bytes)
    hash_datos = SHA256.new(datos_transaccion.encode())
    try:
        pkcs1_15.new(llave_publica).verify(hash_datos, firma)
        return True
    except (ValueError, TypeError):
        return False

print("--- simulacion de seguridad state safe bank ---")
transaccion_ejemplo = "cuenta_origen: 12345, cuenta_destino: 67890, monto: 500000 cop"

hash_resultado = generar_hash_transaccion(transaccion_ejemplo)
print(f"hash sha256 de la transaccion: {hash_resultado}")

print("generando par de llaves rsa para el cliente...")
priv_key, pub_key = generar_llaves_rsa()

print("firmando la transaccion digitalmente...")
firma_digital = firmar_transaccion(transaccion_ejemplo, priv_key)
print(f"firma digital generada exitosamente")

print("verificando la autenticidad de la firma...")
es_valida = verificar_firma_transaccion(transaccion_ejemplo, firma_digital, pub_key)
print(f"es la firma autentica y valida?: {es_valida}")