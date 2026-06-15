# ─────────────────────────────────────────
#  Configuración del cliente VPN
# ─────────────────────────────────────────

# ID único de este cliente (1-253)
# Cada compañero usa un número distinto
SESION_ID = 1

# Interfaz TUN a usar
TUN_NOMBRE = "tun0"   # Linux: tun0, tun1, etc.
               # Windows: se detecta automáticamente

# Keepalive cada N segundos
KEEPALIVE_INTERVAL = 10
