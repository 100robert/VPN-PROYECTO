import struct
import time

# Identificador único de tu protocolo
# Cualquier paquete que no tenga esto al inicio se descarta
MAGIC = 0x5650  # "VP" en hex — de VPN Proyecto

# Tipos de paquete
TIPO_HANDSHAKE = 0x01  # inicio de conexión
TIPO_DATOS     = 0x02  # paquete IP cifrado
TIPO_KEEPALIVE = 0x03  # señal de vida (evita que la conexión muera)
TIPO_CIERRE    = 0x04  # cierre de sesión
TIPO_REKEY     = 0x05  # rotación de llaves


# Formato del header:
# 2 bytes  MAGIC
# 1 byte   TIPO
# 4 bytes  ID de sesión
# 4 bytes  timestamp (unix time)
# 2 bytes  longitud de los datos
# N bytes  datos
FORMATO_HEADER = "!HBIIH"  # ! = big-endian de red
TAMANIO_HEADER = struct.calcsize(FORMATO_HEADER)  # 13 bytes


def empaquetar(tipo, sesion_id, datos: bytes) -> bytes:
    """
    Construye un paquete VPN completo listo para enviar por UDP.
    
    tipo      : TIPO_HANDSHAKE, TIPO_DATOS, etc.
    sesion_id : número único que identifica al cliente
    datos     : payload (paquete IP cifrado o mensaje de handshake)
    """
    timestamp = int(time.time())
    header = struct.pack(
        FORMATO_HEADER,
        MAGIC,
        tipo,
        sesion_id,
        timestamp,
        len(datos)
    )
    return header + datos


def desempaquetar(raw: bytes):
    """
    Parsea un paquete VPN recibido por UDP.
    Retorna (tipo, sesion_id, timestamp, datos) o None si es inválido.
    """
    if len(raw) < TAMANIO_HEADER:
        print("[PROTO] Paquete demasiado corto, descartado")
        return None

    magic, tipo, sesion_id, timestamp, longitud = struct.unpack(
        FORMATO_HEADER,
        raw[:TAMANIO_HEADER]
    )

    # Verificamos que sea un paquete de nuestra VPN
    if magic != MAGIC:
        print(f"[PROTO] Magic inválido: {hex(magic)}, descartado")
        return None

    datos = raw[TAMANIO_HEADER:TAMANIO_HEADER + longitud]

    if len(datos) != longitud:
        print("[PROTO] Longitud no coincide, descartado")
        return None

    return tipo, sesion_id, timestamp, datos


def nombre_tipo(tipo):
    """Retorna el nombre legible del tipo de paquete"""
    nombres = {
        TIPO_HANDSHAKE: "HANDSHAKE",
        TIPO_DATOS:     "DATOS",
        TIPO_KEEPALIVE: "KEEPALIVE",
        TIPO_CIERRE:    "CIERRE",
        TIPO_REKEY:     "REKEY"
    }
    return nombres.get(tipo, f"DESCONOCIDO({hex(tipo)})")
