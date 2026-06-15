import subprocess
from core.tunnel import abrir_tun, leer_paquete

def configurar_interfaz(nombre, ip):
    """Asigna IP y activa la interfaz TUN recién creada"""
    subprocess.run(["ip", "addr", "add", ip, "dev", nombre], check=True)
    subprocess.run(["ip", "link", "set", "dev", nombre, "up"], check=True)
    print(f"[NET] Interfaz {nombre} activa con IP {ip}")

def main():
    # Abrimos la interfaz TUN
    tun = abrir_tun("tun0")

    # Le asignamos una IP dentro de la VPN
    # 10.0.0.1 = IP del servidor dentro del túnel
    configurar_interfaz("tun0", "10.0.0.1/24")

    print("[*] Esperando paquetes... (Ctrl+C para salir)")
    print("[*] En otra terminal ejecuta: ping 10.0.0.1")

    while True:
        paquete = leer_paquete(tun)
        
        # Mostramos info básica del paquete recibido
        if len(paquete) >= 20:
            version    = paquete[0] >> 4
            protocolo  = paquete[9]
            ip_origen  = ".".join(str(b) for b in paquete[12:16])
            ip_destino = ".".join(str(b) for b in paquete[16:20])
            
            print(f"[PKT] IPv{version} | proto={protocolo} | "
                  f"{ip_origen} → {ip_destino} | "
                  f"{len(paquete)} bytes")

if __name__ == "__main__":
    main()

