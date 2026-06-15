import socket
import struct
import time
import sys
import os

sys.path.insert(0, "/home/Robert/vpn-proyecto")
from core.crypto   import generar_par_llaves, derivar_llave_compartida, cifrar, descifrar
from core.protocol import empaquetar, desempaquetar, TIPO_HANDSHAKE, TIPO_DATOS, TIPO_CIERRE

SERVIDOR_IP   = "10.24.108.7"
SERVIDOR_PORT = 5555
CLIENTE_PORT  = 5557  # puerto diferente al cliente normal
SESION_ID     = 2
USUARIO       = "robert"
PASSWORD      = "clave123"

def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i+1]
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff

def hacer_handshake(sock):
    privada, publica = generar_par_llaves()
    user_b = USUARIO.encode()
    pass_b = PASSWORD.encode()
    datos  = (bytes([SESION_ID]) + publica +
              bytes([len(user_b)]) + user_b +
              bytes([len(pass_b)]) + pass_b)
    paquete = empaquetar(TIPO_HANDSHAKE, SESION_ID, datos)
    sock.sendto(paquete, (SERVIDOR_IP, SERVIDOR_PORT))

    sock.settimeout(5.0)
    raw, _ = sock.recvfrom(4096)
    resultado = desempaquetar(raw)
    tipo, _, _, datos_resp = resultado

    if tipo == TIPO_CIERRE:
        raise ConnectionError("Credenciales rechazadas")

    publica_servidor = datos_resp[:32]
    vpn_ip           = datos_resp[32:48].decode().strip()
    llave = derivar_llave_compartida(privada, publica_servidor)
    print(f"[HS] Autenticado — IP VPN: {vpn_ip} — llave: {llave.hex()[:16]}...")
    sock.settimeout(1.0)
    return llave, vpn_ip

def construir_icmp_request(src_ip, dst_ip, seq):
    icmp_data   = b'vpn-proyecto-ping'
    icmp_header = struct.pack('!BBHHH', 8, 0, 0, 0x1234, seq)
    cs = checksum(icmp_header + icmp_data)
    icmp_header = struct.pack('!BBHHH', 8, 0, cs, 0x1234, seq)
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)
    ip_header = struct.pack('!BBHHHBBH4s4s',
        0x45, 0, 20 + len(icmp_header) + len(icmp_data),
        seq, 0, 64, 1, 0, src, dst)
    cs_ip = checksum(ip_header)
    ip_header = struct.pack('!BBHHHBBH4s4s',
        0x45, 0, 20 + len(icmp_header) + len(icmp_data),
        seq, 0, 64, 1, cs_ip, src, dst)
    return ip_header + icmp_header + icmp_data

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", CLIENTE_PORT))

    print("=" * 50)
    print("  Test Ping VPN — vpn-proyecto")
    print("=" * 50)

    llave, vpn_ip = hacer_handshake(sock)
    src_ip = vpn_ip.strip()
    dst_ip = "10.0.0.1"

    enviados = recibidos = 0

    for seq in range(1, 5):
        paquete_ip = construir_icmp_request(src_ip, dst_ip, seq)
        cifrado    = cifrar(llave, paquete_ip)
        paquete    = empaquetar(TIPO_DATOS, SESION_ID, cifrado)
        sock.sendto(paquete, (SERVIDOR_IP, SERVIDOR_PORT))
        enviados += 1
        print(f"[PING] Enviado seq={seq} {src_ip} → {dst_ip}")

        try:
            raw, _ = sock.recvfrom(4096)
            resultado = desempaquetar(raw)
            if resultado:
                tipo, _, _, datos = resultado
                if tipo == TIPO_DATOS:
                    reply  = descifrar(llave, datos)
                    ip_src = ".".join(str(b) for b in reply[12:16])
                    ip_dst = ".".join(str(b) for b in reply[16:20])
                    icmp_t = reply[20]
                    recibidos += 1
                    print(f"[PONG] Recibido seq={seq} {ip_src} → {ip_dst} ICMP tipo={icmp_t} ✅")
        except socket.timeout:
            print(f"[PING] seq={seq} timeout ❌")

        time.sleep(0.5)

    print(f"\n--- Resultado ---")
    print(f"{enviados} enviados, {recibidos} recibidos, {enviados-recibidos} perdidos")

if __name__ == "__main__":
    main()
