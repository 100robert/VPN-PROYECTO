import json
import socket
from http.server import HTTPServer, BaseHTTPRequestHandler
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from server.config import SERVIDOR_PORT, CONFIG_SERVER_PORT


def obtener_ip_local() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


class ConfigHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path == "/config":
            ip_actual = obtener_ip_local()
            config = {
                "servidor_ip":   ip_actual,
                "servidor_port": SERVIDOR_PORT,
                "cliente_port":  5556,
                "vpn_red":       "10.0.0.0/24",
                "protocolo":     "vpn-proyecto-v1",
                "cifrado":       "AES-256-GCM",
                "intercambio":   "Curve25519-ECDH",
            }
            self._responder(200, json.dumps(config, indent=2))
        elif self.path == "/ping":
            self._responder(200, json.dumps({"status": "ok"}))
        else:
            self._responder(404, json.dumps({"error": "no encontrado"}))

    def _responder(self, codigo, body):
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, format, *args):
        print(f"[CFG] {self.address_string()} — {format % args}")


def main():
    ip = obtener_ip_local()
    server = HTTPServer(("0.0.0.0", CONFIG_SERVER_PORT), ConfigHandler)
    print(f"[CFG] Config server corriendo en http://0.0.0.0:{CONFIG_SERVER_PORT}")
    print(f"[CFG] IP detectada automáticamente: {ip}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[CFG] Cerrando config server...")


if __name__ == "__main__":
    main()
