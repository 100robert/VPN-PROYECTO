"""
Health endpoint — expone el estado del servidor VPN via HTTP.
Útil para monitoreo y para la demo.

Endpoints:
  GET /health  — estado general del servidor
  GET /clients — clientes conectados
  GET /stats   — estadísticas de tráfico
"""
import json
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from server.session import listar_sesiones

HEALTH_PORT = 8081
_inicio     = time.time()


class HealthHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path == "/health":
            self._health()
        elif self.path == "/clients":
            self._clients()
        elif self.path == "/stats":
            self._stats()
        else:
            self._responder(404, {"error": "ruta no encontrada"})

    def _health(self):
        uptime = int(time.time() - _inicio)
        horas, resto = divmod(uptime, 3600)
        mins, segs   = divmod(resto, 60)
        sesiones = listar_sesiones()
        self._responder(200, {
            "status":   "ok",
            "uptime":   f"{horas:02d}:{mins:02d}:{segs:02d}",
            "clientes": len(sesiones),
            "version":  "vpn-proyecto-v1"
        })

    def _clients(self):
        sesiones = listar_sesiones()
        clientes = []
        for s in sesiones:
            clientes.append({
                "usuario":   s["usuario"],
                "vpn_ip":    s["vpn_ip"],
                "tx_bytes":  s["tx_bytes"],
                "rx_bytes":  s["rx_bytes"],
                "conectado": int(time.time() - s["conectado"]),
            })
        self._responder(200, {"clientes": clientes})

    def _stats(self):
        sesiones = listar_sesiones()
        total_tx = sum(s["tx_bytes"] for s in sesiones)
        total_rx = sum(s["rx_bytes"] for s in sesiones)
        self._responder(200, {
            "total_clientes": len(sesiones),
            "total_tx_kb":    round(total_tx / 1024, 2),
            "total_rx_kb":    round(total_rx / 1024, 2),
        })

    def _responder(self, codigo, data):
        body = json.dumps(data, indent=2).encode()
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        print(f"[HLT] {self.address_string()} — {format % args}")


def iniciar_health_server():
    """Inicia el health server en un hilo separado"""
    import threading
    server = HTTPServer(("0.0.0.0", HEALTH_PORT), HealthHandler)
    print(f"[HLT] Health server en http://0.0.0.0:{HEALTH_PORT}")
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server
