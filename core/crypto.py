import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Tamaño del nonce para AES-256-GCM
TAMANIO_NONCE = 12  # 96 bits — estándar para GCM
TAMANIO_LLAVE = 32  # 256 bits — AES-256


# ─────────────────────────────────────────────
#  PARTE 1 — Intercambio de llaves (ECDH)
#  Curve25519: el mismo algoritmo que usa WireGuard y Signal
# ─────────────────────────────────────────────

def generar_par_llaves():
    """
    Genera un par de llaves Curve25519.
    Retorna (llave_privada, llave_publica_bytes)
    
    La llave privada NUNCA sale del proceso.
    La llave pública se envía al otro extremo durante el handshake.
    """
    privada = X25519PrivateKey.generate()
    publica = privada.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return privada, publica


def derivar_llave_compartida(llave_privada, llave_publica_bytes: bytes) -> bytes:
    """
    ECDH: combina tu llave privada con la llave pública del otro
    para derivar una llave compartida secreta.
    
    Matemática: shared = privada_A * publica_B
                       = privada_B * publica_A
    Ambos lados llegan al mismo resultado sin enviarse la llave privada.
    """
    llave_publica = X25519PublicKey.from_public_bytes(llave_publica_bytes)
    shared_secret = llave_privada.exchange(llave_publica)

    # HKDF: convierte el shared_secret en una llave AES de 32 bytes
    # Agrega contexto ("vpn-proyecto") para que la llave sea única
    llave = HKDF(
        algorithm=hashes.SHA256(),
        length=TAMANIO_LLAVE,
        salt=None,
        info=b"vpn-proyecto-v1"
    ).derive(shared_secret)

    return llave


# ─────────────────────────────────────────────
#  PARTE 2 — Cifrado simétrico (AES-256-GCM)
#  Cada paquete IP se cifra con esta llave compartida
# ─────────────────────────────────────────────

def cifrar(llave: bytes, datos: bytes) -> bytes:
    """
    Cifra datos con AES-256-GCM.
    
    Retorna: nonce (12 bytes) + datos_cifrados
    El nonce es aleatorio en cada paquete — nunca se repite.
    
    GCM incluye autenticación: si alguien modifica
    el paquete en tránsito, el descifrado falla.
    """
    nonce = os.urandom(TAMANIO_NONCE)
    aesgcm = AESGCM(llave)
    cifrado = aesgcm.encrypt(nonce, datos, None)
    return nonce + cifrado


def descifrar(llave: bytes, datos_cifrados: bytes) -> bytes:
    """
    Descifra datos con AES-256-GCM.
    
    Separa el nonce de los datos, descifra y verifica integridad.
    Lanza excepción si el paquete fue alterado.
    """
    if len(datos_cifrados) < TAMANIO_NONCE:
        raise ValueError("Paquete cifrado demasiado corto")

    nonce   = datos_cifrados[:TAMANIO_NONCE]
    cifrado = datos_cifrados[TAMANIO_NONCE:]

    aesgcm = AESGCM(llave)
    return aesgcm.decrypt(nonce, cifrado, None)
