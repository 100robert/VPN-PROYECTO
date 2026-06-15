import os
import struct
import fcntl
import platform

# Constantes del kernel Linux para abrir la interfaz TUN
TUNSETIFF = 0x400454ca
IFF_TUN   = 0x0001
IFF_NO_PI = 0x1000

def abrir_tun(nombre="tun0"):
    """
    Abre una interfaz TUN virtual en el sistema.
    Retorna el file descriptor para leer/escribir paquetes IP.
    """
    if platform.system() != "Linux":
        raise OSError("TUN nativo solo funciona en Linux. "
                      "En Windows usar TAP-Windows.")

    # Abrimos el dispositivo TUN del kernel
    tun_fd = open("/dev/net/tun", "r+b", buffering=0)

    # Le decimos al kernel: quiero una interfaz TUN llamada tun0
    # sin cabecera extra (IFF_NO_PI)
    ifr = struct.pack("16sH", nombre.encode(), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(tun_fd, TUNSETIFF, ifr)

    print(f"[TUN] Interfaz '{nombre}' abierta correctamente")
    return tun_fd


def leer_paquete(tun_fd):
    """
    Lee un paquete IP completo desde la interfaz TUN.
    Bloquea hasta que llega un paquete.
    """
    paquete = tun_fd.read(4096)
    return paquete


def escribir_paquete(tun_fd, paquete):
    """
    Inyecta un paquete IP en la interfaz TUN.
    El kernel lo procesa como si viniera de la red.
    """
    tun_fd.write(paquete)
