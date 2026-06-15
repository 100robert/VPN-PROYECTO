"""
NAT (Network Address Translation) en Python puro.

Cuando un cliente envía tráfico web por el túnel VPN,
el servidor debe:
1. Cambiar la IP origen del cliente (10.0.0.x) por la IP real del servidor
2. Recordar la traducción para revertirla cuando llegue la respuesta
3. Reenviar la respuesta al cliente correcto

Ejemplo:
  Cliente (10.0.0.2) → google.com
  Servidor traduce:  10.0.0.2:54321 → 10.24.108.7:40001
  Google responde a: 10.24.108.7:40001
  Servidor revierte: 10.24.108.7:40001 → 10.0.0.2:54321
  Cliente recibe la respuesta correctamente
"""
import socket
import struct
import threading
import time

# Tabla NAT: puerto_externo → (ip_cliente_vpn, puerto_origen, ip_cliente_real)
_tabla_nat  = {}
_tabla_lock = threading.Lock()

# Puerto externo base para NAT
_puerto_base    = 40000
_puerto_actual  = _puerto_base
_puerto_max     = 50000


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i+1]
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff


def _siguiente_puerto() -> int:
    global _puerto_actual
    with _tabla_lock:
        puerto = _puerto_actual
        _puerto_actual += 1
        if _puerto_actual > _puerto_max:
            _puerto_actual = _puerto_base
        return puerto


def traducir_salida(paquete_ip: bytes, ip_servidor: str) -> tuple:
    """
    Traduce un paquete saliente del cliente:
    - Cambia IP origen (10.0.0.x) por IP del servidor
    - Asigna puerto NAT único
    - Guarda la traducción en la tabla

    Retorna (paquete_traducido, puerto_nat) o (None, None) si no aplica
    """
    if len(paquete_ip) < 20:
        return None, None

    version = paquete_ip[0] >> 4
    if version != 4:
        return None, None

    ihl      = (paquete_ip[0] & 0x0f) * 4
    protocolo = paquete_ip[9]
    ip_origen  = paquete_ip[12:16]
    ip_destino = paquete_ip[16:20]

    # Solo TCP (6) y UDP (17)
    if protocolo not in (6, 17):
        return None, None

    if len(paquete_ip) < ihl + 4:
        return None, None

    puerto_origen  = struct.unpack('!H', paquete_ip[ihl:ihl+2])[0]
    puerto_destino = struct.unpack('!H', paquete_ip[ihl+2:ihl+4])[0]

    # Asignamos puerto NAT
    puerto_nat     = _siguiente_puerto()
    ip_servidor_b  = socket.inet_aton(ip_servidor)
    ip_origen_str  = socket.inet_ntoa(ip_origen)

    # Guardamos traducción
    with _tabla_lock:
        _tabla_nat[puerto_nat] = {
            "ip_vpn":        ip_origen_str,
            "puerto_origen": puerto_origen,
            "protocolo":     protocolo,
            "timestamp":     time.time()
        }

    # Construimos paquete traducido
    paquete = bytearray(paquete_ip)

    # Cambiamos IP origen
    paquete[12:16] = ip_servidor_b

    # Cambiamos puerto origen en la capa de transporte
    struct.pack_into('!H', paquete, ihl, puerto_nat)

    # Recalculamos checksum IP
    paquete[10] = 0
    paquete[11] = 0
    cs_ip = checksum(bytes(paquete[:ihl]))
    paquete[10] = (cs_ip >> 8) & 0xff
    paquete[11] = cs_ip & 0xff

    # Recalculamos checksum TCP/UDP
    if protocolo == 17:  # UDP
        if len(paquete) >= ihl + 8:
            paquete[ihl+6] = 0
            paquete[ihl+7] = 0
    elif protocolo == 6:  # TCP
        if len(paquete) >= ihl + 20:
            paquete[ihl+16] = 0
            paquete[ihl+17] = 0

    return bytes(paquete), puerto_nat


def traducir_entrada(paquete_ip: bytes, ip_servidor: str) -> tuple:
    """
    Traduce un paquete entrante (respuesta del internet):
    - Busca el puerto destino en la tabla NAT
    - Restaura IP destino original (10.0.0.x)
    - Restaura puerto destino original

    Retorna (paquete_traducido, ip_vpn_cliente) o (None, None) si no aplica
    """
    if len(paquete_ip) < 20:
        return None, None

    version = paquete_ip[0] >> 4
    if version != 4:
        return None, None

    ihl       = (paquete_ip[0] & 0x0f) * 4
    protocolo = paquete_ip[9]

    if protocolo not in (6, 17):
        return None, None

    if len(paquete_ip) < ihl + 4:
        return None, None

    puerto_destino = struct.unpack('!H', paquete_ip[ihl+2:ihl+4])[0]

    with _tabla_lock:
        entrada = _tabla_nat.get(puerto_destino)

    if entrada is None:
        return None, None

    ip_vpn_cliente  = entrada["ip_vpn"]
    puerto_original = entrada["puerto_origen"]
    ip_cliente_b    = socket.inet_aton(ip_vpn_cliente)

    paquete = bytearray(paquete_ip)

    # Restauramos IP destino
    paquete[16:20] = ip_cliente_b

    # Restauramos puerto destino
    struct.pack_into('!H', paquete, ihl+2, puerto_original)

    # Recalculamos checksum IP
    paquete[10] = 0
    paquete[11] = 0
    cs_ip = checksum(bytes(paquete[:ihl]))
    paquete[10] = (cs_ip >> 8) & 0xff
    paquete[11] = cs_ip & 0xff

    return bytes(paquete), ip_vpn_cliente


def limpiar_tabla(max_edad: int = 300):
    """Elimina entradas NAT más antiguas que max_edad segundos"""
    ahora = time.time()
    with _tabla_lock:
        expiradas = [p for p, e in _tabla_nat.items()
                     if ahora - e["timestamp"] > max_edad]
        for p in expiradas:
            del _tabla_nat[p]
    if expiradas:
        print(f"[NAT] {len(expiradas)} entradas expiradas eliminadas")
