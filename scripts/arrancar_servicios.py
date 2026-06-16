"""
Script que verifica y arranca servicios locales si no están activos.
Se ejecuta automáticamente al iniciar la GUI.
"""
import urllib.request
import subprocess
import sys
import os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _port_activo(host: str, port: int) -> bool:
    try:
        urllib.request.urlopen(f"http://{host}:{port}/ping", timeout=1)
        return True
    except:
        return False


def main():
    # Verificar config server
    if not _port_activo("127.0.0.1", 8080):
        print("[SVC] Iniciando config server...")
        subprocess.Popen(
            [sys.executable, os.path.join(BASE, "config_server", "main.py")],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    else:
        print("[SVC] Config server ya activo")


if __name__ == "__main__":
    main()
