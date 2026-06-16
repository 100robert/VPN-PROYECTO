import json
import os
import socket
import urllib.request
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# ─────────────────────────────────────────
#  Configuración del connector
# ─────────────────────────────────────────
DUCKDNS_DOMINIO    = "vpn-robert.duckdns.org"
CONFIG_SERVER_PORT = 8080
CONFIG_SERVER_ENV_KEY = "VPN_CONFIG_SERVER"
FALLBACK_PORT      = 5555
FALLBACK_CLI_PORT  = 5556


def _obtener_ip_propia() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def _obtener_subnet() -> str:
    ip = _obtener_ip_propia()
    return ".".join(ip.split(".")[:3])


def _pedir_config(url: str, timeout: float = 3) -> dict | None:
    try:
        req = urllib.request.urlopen(url, timeout=timeout)
        config = json.loads(req.read().decode())
        if "servidor_ip" in config:
            return config
    except:
        pass
    return None


def obtener_config() -> dict:
    """
    Resuelve el servidor VPN en este orden:
    1. Variable de entorno VPN_CONFIG_SERVER (para Windows con IP directa)
    2. Config server via DuckDNS (internet)
    3. Config server en red local (escaneo)
    4. Fallback con IP del gateway de la subnet
    """
    # 1. Variable de entorno — útil en Windows cuando subredes son distintas
    env_url = os.environ.get(CONFIG_SERVER_ENV_KEY)
    if env_url:
        if not env_url.startswith("http"):
            env_url = f"http://{env_url}:{CONFIG_SERVER_PORT}/config"
        print(f"[CON] Usando variable de entorno: {env_url}")
        config = _pedir_config(env_url)
        if config:
            print(f"[CON] ✅ Config via entorno: {config['servidor_ip']}:{config['servidor_port']}")
            return config

    # 2. DuckDNS — funciona desde internet
    print(f"[CON] Intentando via DuckDNS: {DUCKDNS_DOMINIO}...")
    config = _pedir_config(f"http://{DUCKDNS_DOMINIO}:{CONFIG_SERVER_PORT}/config")
    if config:
        print(f"[CON] ✅ Config via DuckDNS: {config['servidor_ip']}:{config['servidor_port']}")
        return config

    # 3. Escaneo red local — para demo en aula
    subnet = _obtener_subnet()
    print(f"[CON] Buscando en red local {subnet}.0/24 ...")
    for i in range(1, 255):
        ip = f"{subnet}.{i}"
        config = _pedir_config(f"http://{ip}:{CONFIG_SERVER_PORT}/config", timeout=0.3)
        if config:
            print(f"[CON] ✅ Config en red local: {ip}")
            return config

    # 4. Fallback
    gateway = f"{subnet}.1"
    print(f"[CON] ⚠ Fallback: {gateway}:{FALLBACK_PORT}")
    return {
        "servidor_ip":   gateway,
        "servidor_port": FALLBACK_PORT,
        "cliente_port":  FALLBACK_CLI_PORT,
    }