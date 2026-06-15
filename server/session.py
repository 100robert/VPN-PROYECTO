import time
import threading
from server.config import IP_BASE, IP_INICIO

# ─────────────────────────────────────────
#  Gestión de sesiones de clientes conectados
# ─────────────────────────────────────────

sesiones      = {}   # clave: ip_cliente (string), valor: dict sesión
sesiones_lock = threading.Lock()

# Pool de IPs disponibles para asignar a clientes
_ips_en_uso = set()
_ips_lock   = threading.Lock()


def asignar_ip() -> str:
    """Asigna la siguiente IP libre del rango 10.0.0.2 - 10.0.0.254"""
    with _ips_lock:
        for i in range(IP_INICIO, 255):
            ip = f"{IP_BASE}{i}"
            if ip not in _ips_en_uso:
                _ips_en_uso.add(ip)
                return ip
    raise RuntimeError("No hay IPs disponibles en el rango VPN")


def liberar_ip(ip: str):
    """Devuelve una IP al pool cuando el cliente se desconecta"""
    with _ips_lock:
        _ips_en_uso.discard(ip)


def registrar_sesion(ip_cliente: str, sesion_id: int,
                     llave: bytes, vpn_ip: str, usuario: str, puerto: int = 5556):
    """Registra un cliente conectado"""
    with sesiones_lock:
        sesiones[ip_cliente] = {
            "sesion_id": sesion_id,
            "llave":     llave,
            "vpn_ip":    vpn_ip,
            "usuario":   usuario,
            "port":      puerto,
            "conectado": int(time.time()),
            "tx_bytes":  0,
            "rx_bytes":  0,
        }
    print(f"[SES] '{usuario}' conectado desde {ip_cliente} — IP VPN: {vpn_ip}")


def obtener_sesion(ip_cliente: str) -> dict:
    with sesiones_lock:
        return sesiones.get(ip_cliente)


def obtener_sesion_por_vpn_ip(vpn_ip: str) -> tuple:
    """Retorna (ip_cliente, sesion) dado una IP VPN"""
    with sesiones_lock:
        for ip_cli, ses in sesiones.items():
            if ses["vpn_ip"] == vpn_ip:
                return ip_cli, ses
    return None, None


def eliminar_sesion(ip_cliente: str):
    with sesiones_lock:
        ses = sesiones.pop(ip_cliente, None)
    if ses:
        liberar_ip(ses["vpn_ip"])
        print(f"[SES] '{ses['usuario']}' desconectado desde {ip_cliente}")


def actualizar_stats(ip_cliente: str, tx: int = 0, rx: int = 0):
    with sesiones_lock:
        if ip_cliente in sesiones:
            sesiones[ip_cliente]["tx_bytes"] += tx
            sesiones[ip_cliente]["rx_bytes"] += rx


def listar_sesiones() -> list:
    with sesiones_lock:
        return list(sesiones.values())
