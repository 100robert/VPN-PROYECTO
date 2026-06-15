import socket
import threading
import subprocess
import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.tunnel   import abrir_tun, leer_paquete, escribir_paquete
from core.crypto   import generar_par_llaves, derivar_llave_compartida, cifrar, descifrar
from core.protocol import (empaquetar, desempaquetar,
                           TIPO_HANDSHAKE, TIPO_DATOS,
                           TIPO_KEEPALIVE, TIPO_CIERRE, TIPO_REKEY)
from core.rekey    import rekey_manager
from core.replay   import replay_guard_cliente
from client.config    import SESION_ID, KEEPALIVE_INTERVAL
from client.connector import obtener_config
from client.security import activar_protecciones, desactivar_protecciones, SecurityError


# Estado compartido
llave_sesion = None
vpn_ip_local = None
tun_fd       = None
sock         = None
config       = None
TUN_NOMBRE   = "tun1"
MODO_DESARROLLO = True  # True en desarrollo, False en produccion Windows
seguridad    = None


def configurar_interfaz(nombre, ip, mascara="24"):
    subprocess.run(["ip", "addr", "add", f"{ip}/{mascara}", "dev", nombre], check=True)
    subprocess.run(["ip", "link", "set", "dev", nombre, "up"], check=True)
    print(f"[NET] Interfaz {nombre} activa — IP {ip}/{mascara}")


def hacer_handshake(usuario: str, password: str):
    global llave_sesion, vpn_ip_local

    print(f"[HS] Conectando como '{usuario}'...")

    privada, publica = generar_par_llaves()

    # datos = sesion_id(1B) + pub_key(32B) + len_user(1B) + user + len_pass(1B) + pass
    user_b = usuario.encode()
    pass_b = password.encode()
    datos  = (bytes([SESION_ID]) + publica +
              bytes([len(user_b)]) + user_b +
              bytes([len(pass_b)]) + pass_b)

    paquete = empaquetar(TIPO_HANDSHAKE, SESION_ID, datos)
    sock.sendto(paquete, (config["servidor_ip"], config["servidor_port"]))

    sock.settimeout(5.0)
    try:
        raw, _ = sock.recvfrom(4096)
    except socket.timeout:
        raise ConnectionError("Servidor no respondió")
    finally:
        sock.settimeout(None)

    resultado = desempaquetar(raw)
    if resultado is None:
        raise ConnectionError("Respuesta inválida")

    tipo, _, _, datos_resp = resultado

    if tipo == TIPO_CIERRE:
        raise ConnectionError("Credenciales incorrectas — acceso denegado")

    if tipo != TIPO_HANDSHAKE:
        raise ConnectionError(f"Tipo inesperado: {tipo}")

    publica_servidor = datos_resp[:32]
    vpn_ip_local     = datos_resp[32:48].decode().strip()
    llave_sesion     = derivar_llave_compartida(privada, publica_servidor)

    print(f"[HS] Autenticado correctamente")
    print(f"[HS] IP VPN asignada : {vpn_ip_local}")
    print(f"[HS] Llave sesión    : {llave_sesion.hex()[:16]}...")


def hilo_udp_a_tun():
    while True:
        try:
            raw, _ = sock.recvfrom(4096)
            resultado = desempaquetar(raw)
            if resultado is None:
                continue

            tipo, _, _, datos = resultado

            if tipo == TIPO_DATOS:
                valido, motivo = replay_guard_cliente.registrar(raw, resultado[2])
                if not valido:
                    print(f"[ANTI-REPLAY] Paquete descartado: {motivo}")
                    continue

            if tipo == TIPO_DATOS and llave_sesion:
                try:
                    paquete_ip = descifrar(llave_sesion, datos)
                    ip_src = ".".join(str(b) for b in paquete_ip[12:16])
                    ip_dst = ".".join(str(b) for b in paquete_ip[16:20])
                    print(f"[CLI] ← {ip_src} → {ip_dst} ({len(paquete_ip)}b)")
                    escribir_paquete(tun_fd, paquete_ip)
                except Exception as e:
                    print(f"[CLI] Error descifrado: {e}")

            elif tipo == TIPO_REKEY and len(datos) == 32:
                # Servidor inicia rekey — generamos nuevas llaves y respondemos
                privada, publica = generar_par_llaves()
                nueva_llave = derivar_llave_compartida(privada, datos)
                # Actualizamos llave usando la referencia del módulo
                import client.main as _self
                _self.llave_sesion = nueva_llave
                llave_sesion = nueva_llave
                paquete = empaquetar(TIPO_REKEY, SESION_ID, publica)
                sock.sendto(paquete, (config["servidor_ip"], config["servidor_port"]))
                print(f"[REKEY] ✅ Llave rotada correctamente")

        except Exception as e:
            print(f"[CLI] Error hilo UDP: {e}")


def hilo_tun_a_udp():
    while True:
        try:
            paquete_ip = leer_paquete(tun_fd)
            if llave_sesion is None:
                continue
            cifrado = cifrar(llave_sesion, paquete_ip)
            paquete = empaquetar(TIPO_DATOS, SESION_ID, cifrado)
            sock.sendto(paquete, (config["servidor_ip"], config["servidor_port"]))
        except Exception as e:
            print(f"[CLI] Error hilo TUN: {e}")


def hilo_keepalive():
    while True:
        time.sleep(KEEPALIVE_INTERVAL)
        if llave_sesion:
            paquete = empaquetar(TIPO_KEEPALIVE, SESION_ID, b"")
            sock.sendto(paquete, (config["servidor_ip"], config["servidor_port"]))


def main(usuario: str = None, password: str = None):
    global tun_fd, sock, config, seguridad

    print("=" * 50)
    print("  Cliente VPN — vpn-proyecto")
    print("=" * 50)
    # Actualizar DuckDNS con IP actual
    import subprocess as sp
    sp.run(["bash", "scripts/actualizar_dns.sh"], 
           capture_output=True)
    print(f"[DNS] vpn-robert.duckdns.org actualizado")

    # Obtener configuración del servidor
    config = obtener_config()

    # Credenciales por argumento o input
    if usuario is None:
        usuario  = input("Usuario  : ")
        password = input("Password : ")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", config["cliente_port"]))

    try:
        hacer_handshake(usuario, password)

        tun_fd = abrir_tun(TUN_NOMBRE)
        configurar_interfaz(TUN_NOMBRE, vpn_ip_local)

        seguridad = activar_protecciones
        if not MODO_DESARROLLO:
            seguridad = activar_protecciones(
                config["servidor_ip"],
                config["servidor_port"],
                TUN_NOMBRE,
            )
        else:
            seguridad = None
            print("[CLI] Modo desarrollo — kill switch desactivado")

        print("[CLI] Túnel activo — tráfico cifrado con AES-256-GCM\n")

        hilos = [
            threading.Thread(target=hilo_udp_a_tun,  daemon=True),
            threading.Thread(target=hilo_tun_a_udp,  daemon=True),
            threading.Thread(target=hilo_keepalive,   daemon=True),
        ]
        for h in hilos:
            h.start()

        try:
            hilos[0].join()
        except KeyboardInterrupt:
            print("\n[CLI] Desconectando...")
            paquete = empaquetar(TIPO_CIERRE, SESION_ID, b"")
            sock.sendto(paquete, (config["servidor_ip"], config["servidor_port"]))

    except SecurityError as e:
        print(f"[CLI] {e}")
    finally:
        if seguridad is not None:
            desactivar_protecciones(seguridad)
            seguridad = None
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


if __name__ == "__main__":
    main()
