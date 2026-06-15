# ─────────────────────────────────────────
#  Configuración central del servidor VPN
# ─────────────────────────────────────────

# Red
SERVIDOR_IP   = "0.0.0.0"
SERVIDOR_PORT = 5555
CLIENTE_PORT  = 5556

# Interfaz TUN
TUN_NOMBRE  = "tun0"
TUN_IP      = "10.0.0.1"
TUN_MASCARA = "24"
TUN_RED     = "10.0.0.0/24"

# Rango de IPs para clientes
# 10.0.0.2 → 10.0.0.254
IP_BASE     = "10.0.0."
IP_INICIO   = 2

# Base de datos de usuarios
DB_PATH = "server/usuarios.db"

# Config server HTTP
CONFIG_SERVER_PORT = 8080
