import socket
import threading
import subprocess
import struct
import sys
import os
import time
from core.rekey    import rekey_manager, INTERVALO_REKEY
from core.protocol import TIPO_REKEY
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.tunnel   import abrir_tun, leer_paquete, escribir_paquete
from core.crypto   import generar_par_llaves, derivar_llave_compartida, cifrar, descifrar
from core.protocol import (empaquetar, desempaquetar,
                           TIPO_HANDSHAKE, TIPO_DATOS,
                           TIPO_KEEPALIVE, TIPO_CIERRE)
from core.replay   import replay_guard_servidor
from core.nat      import traducir_salida, traducir_entrada, limpiar_tabla
from server.config  import (SERVIDOR_IP, SERVIDOR_PORT, CLIENTE_PORT,
                            TUN_NOMBRE, TUN_IP, TUN_MASCARA)
from server.auth    import inicializar_db, verificar_usuario, registrar_usuario
from server.health  import iniciar_health_server
from server.session import (registrar_sesion, obtener_sesion,
                            obtener_sesion_por_vpn_ip,
                            eliminar_sesion, actualizar_stats, asignar_ip)

tun_fd      = None
sock_global = None

# IP real del servidor (para NAT)
IP_SERVIDOR = None


def obtener_ip_local() -> str:
    """Obtiene la IP real de la interfaz de red (wlan0/eth0)"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def configurar_interfaz(nombre, ip, mascara):
    subprocess.run(["ip", "addr", "add", f"{ip}/{mascara}", "dev", nombre], check=True)
    subprocess.run(["ip", "link", "set", "dev", nombre, "up"], check=True)
    subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], check=True)
    print(f"[NET] Interfaz {nombre} activa — IP {ip}/{mascara}")


def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i+1]
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff


def construir_respuesta_icmp(paquete_ip):
    try:
        if len(paquete_ip) < 28:
            return None
        ihl    = (paquete_ip[0] & 0x0f) * 4
        proto  = paquete_ip[9]
        ip_src = paquete_ip[12:16]
        ip_dst = paquete_ip[16:20]
        if proto != 1:
            return None
        icmp = paquete_ip[ihl:]
        if icmp[0] != 8:
            return None
        icmp_reply = bytearray(icmp)
        icmp_reply[0] = 0
        icmp_reply[2] = 0
        icmp_reply[3] = 0
        cs = checksum(bytes(icmp_reply))
        icmp_reply[2] = (cs >> 8) & 0xff
        icmp_reply[3] = cs & 0xff
        ip_header = bytearray(paquete_ip[:ihl])
        ip_header[12:16] = ip_dst
        ip_header[16:20] = ip_src
        ip_header[10] = 0
        ip_header[11] = 0
        cs_ip = checksum(bytes(ip_header))
        ip_header[10] = (cs_ip >> 8) & 0xff
        ip_header[11] = cs_ip & 0xff
        return bytes(ip_header) + bytes(icmp_reply)
    except Exception as e:
        print(f"[ICMP] Error: {e}")
        return None


def enviar_a_cliente(ip_cliente: str, sesion: dict, paquete_ip: bytes):
    cifrado = cifrar(sesion["llave"], paquete_ip)
    paquete = empaquetar(TIPO_DATOS, sesion["sesion_id"], cifrado)
    sock_global.sendto(paquete, (ip_cliente, sesion["port"]))
    actualizar_stats(ip_cliente, tx=len(paquete_ip))


def manejar_handshake(sock, addr, datos):
    if len(datos) < 35:
        return

    ip_cliente      = addr[0]
    sesion_id       = datos[0]
    publica_cliente = datos[1:33]

    try:
        offset   = 33
        len_user = datos[offset]; offset += 1
        usuario  = datos[offset:offset+len_user].decode(); offset += len_user
        len_pass = datos[offset]; offset += 1
        password = datos[offset:offset+len_pass].decode()
    except Exception:
        return

    exito, mensaje = verificar_usuario(usuario, password, ip=ip_cliente)
    if not exito:
        print(f"[HS] Login fallido para '{usuario}' desde {ip_cliente}: {mensaje}")
        rechazo = empaquetar(TIPO_CIERRE, sesion_id, b"AUTH_FAILED")
        sock.sendto(rechazo, (ip_cliente, addr[1]))
        return

    privada_servidor, publica_servidor = generar_par_llaves()
    llave  = derivar_llave_compartida(privada_servidor, publica_cliente)
    vpn_ip = asignar_ip()

    registrar_sesion(ip_cliente, sesion_id, llave, vpn_ip, usuario, puerto=addr[1])

    vpn_ip_bytes = vpn_ip.encode().ljust(16)
    respuesta    = publica_servidor + vpn_ip_bytes
    paquete      = empaquetar(TIPO_HANDSHAKE, sesion_id, respuesta)
    sock.sendto(paquete, (ip_cliente, addr[1]))
    print(f"[HS] '{usuario}' autenticado — IP VPN: {vpn_ip}")


def hilo_udp_a_tun(sock):
    while True:
        try:
            raw, addr = sock.recvfrom(4096)
            resultado = desempaquetar(raw)
            if resultado is None:
                continue

            tipo, sesion_id, timestamp, datos = resultado
            ip_cliente = addr[0]

            if tipo == TIPO_DATOS:
                valido, motivo = replay_guard_servidor.registrar(raw, timestamp)
                if not valido:
                    print(f"[ANTI-REPLAY] Paquete descartado desde {ip_cliente}: {motivo}")
                    continue

            if tipo == TIPO_HANDSHAKE:
                manejar_handshake(sock, addr, datos)
                continue

            if tipo == TIPO_KEEPALIVE:
                continue
            
            if tipo == TIPO_REKEY:
                sesion = obtener_sesion(ip_cliente)
                if sesion and len(datos) == 32:
                    nueva_llave = rekey_manager.completar_rekey(ip_cliente, datos)
                    if nueva_llave:
                        from server.session import sesiones, sesiones_lock
                        with sesiones_lock:
                            if ip_cliente in sesiones:
                                sesiones[ip_cliente]["llave"] = nueva_llave
                        print(f"[REKEY] ✅ Llave rotada para {ip_cliente}")
                continue
            
            if tipo == TIPO_CIERRE:
                eliminar_sesion(ip_cliente)
                continue

            if tipo == TIPO_DATOS:
                sesion = obtener_sesion(ip_cliente)
                if sesion is None:
                    continue
                try:
                    paquete_ip = descifrar(sesion["llave"], datos)
                    ip_src  = ".".join(str(b) for b in paquete_ip[12:16])
                    ip_dst  = ".".join(str(b) for b in paquete_ip[16:20])
                    proto   = paquete_ip[9]
                    actualizar_stats(ip_cliente, rx=len(paquete_ip))

                    # ICMP al servidor → respondemos directamente
                    if ip_dst == TUN_IP and proto == 1:
                        reply = construir_respuesta_icmp(paquete_ip)
                        if reply:
                            enviar_a_cliente(ip_cliente, sesion, reply)

                    # TCP/UDP → NAT y reenviar a internet
                    elif proto in (6, 17):
                        print(f"[NAT] {ip_src}:{proto} → {ip_dst} (salida)")
                        traducido, puerto_nat = traducir_salida(paquete_ip, IP_SERVIDOR)
                        if traducido:
                            escribir_paquete(tun_fd, traducido)

                    else:
                        escribir_paquete(tun_fd, paquete_ip)

                except Exception as e:
                    print(f"[SRV] Error: {e}")

        except Exception as e:
            print(f"[SRV] Error hilo UDP: {e}")


def hilo_tun_a_udp(sock):
    """Lee paquetes de TUN — respuestas de internet — y los reenvía al cliente"""
    while True:
        try:
            paquete_ip = leer_paquete(tun_fd)
            if len(paquete_ip) < 20:
                continue

            ip_destino = ".".join(str(b) for b in paquete_ip[16:20])

            # Primero verificamos si es para un cliente VPN directo
            ip_cliente, sesion = obtener_sesion_por_vpn_ip(ip_destino)
            if sesion:
                enviar_a_cliente(ip_cliente, sesion, paquete_ip)
                continue

            # Si no, intentamos traducción NAT inversa
            traducido, ip_vpn = traducir_entrada(paquete_ip, IP_SERVIDOR)
            if traducido and ip_vpn:
                ip_cliente, sesion = obtener_sesion_por_vpn_ip(ip_vpn)
                if sesion:
                    print(f"[NAT] Respuesta → {ip_vpn} (entrada)")
                    enviar_a_cliente(ip_cliente, sesion, traducido)

        except Exception as e:
            print(f"[SRV] Error hilo TUN: {e}")


def hilo_limpieza_nat():
    """Limpia entradas NAT expiradas cada 60 segundos"""
    while True:
        time.sleep(60)
        limpiar_tabla()

def hilo_rekey():
    """Inicia rekey con todos los clientes cada INTERVALO_REKEY segundos"""
    while True:
        time.sleep(INTERVALO_REKEY)
        from server.session import sesiones, sesiones_lock
        with sesiones_lock:
            clientes_activos = list(sesiones.items())

        for ip_cliente, sesion in clientes_activos:
            try:
                _, publica = rekey_manager.iniciar_rekey(ip_cliente)
                paquete = empaquetar(TIPO_REKEY, sesion["sesion_id"], publica)
                sock_global.sendto(paquete, (ip_cliente, sesion["port"]))
                print(f"[REKEY] Iniciando rotación de llaves con {ip_cliente}")
            except Exception as e:
                print(f"[REKEY] Error con {ip_cliente}: {e}")

def main():
    global tun_fd, sock_global, IP_SERVIDOR

    print("=" * 50)
    print("  Servidor VPN — vpn-proyecto")
    print("=" * 50)

    IP_SERVIDOR = obtener_ip_local()
    print(f"[SRV] IP del servidor: {IP_SERVIDOR}")

    inicializar_db()
    iniciar_health_server()

    tun_fd = abrir_tun(TUN_NOMBRE)
    configurar_interfaz(TUN_NOMBRE, TUN_IP, TUN_MASCARA)

    sock_global = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_global.bind((SERVIDOR_IP, SERVIDOR_PORT))
    print(f"[SRV] Escuchando en UDP {SERVIDOR_IP}:{SERVIDOR_PORT}")
    print("[SRV] Esperando clientes...\n")

    hilos = [
        threading.Thread(target=hilo_udp_a_tun,    args=(sock_global,), daemon=True),
        threading.Thread(target=hilo_tun_a_udp,    args=(sock_global,), daemon=True),
        threading.Thread(target=hilo_limpieza_nat,                       daemon=True),
        threading.Thread(target=hilo_rekey, daemon=True),
    ]
    for h in hilos:
        h.start()

    try:
        hilos[0].join()
    except KeyboardInterrupt:
        print("\n[SRV] Cerrando servidor...")
        sock_global.close()


if __name__ == "__main__":
    main()
