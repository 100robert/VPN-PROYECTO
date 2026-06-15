"""
Rekey periódico — rotación de llaves de cifrado.

Cada INTERVALO_REKEY segundos, el servidor inicia una nueva
negociación ECDH con cada cliente activo y reemplaza la llave
de sesión sin interrumpir la conexión.

Flujo:
  Servidor → REKEY(nueva_pub_key) → Cliente
  Cliente  → REKEY(nueva_pub_key) → Servidor
  Ambos derivan nueva llave compartida
  Tráfico siguiente usa la nueva llave
"""
import threading
import time
from core.crypto import generar_par_llaves, derivar_llave_compartida

INTERVALO_REKEY = 180  # segundos — igual que WireGuard


class RekeyManager:

    def __init__(self):
        self._pendientes = {}   # ip_cliente → privada_temporal
        self._lock       = threading.Lock()

    def iniciar_rekey(self, ip_cliente: str) -> tuple:
        """
        Genera par de llaves temporal para el rekey.
        Retorna (privada, publica_bytes) — publica se envía al cliente.
        """
        privada, publica = generar_par_llaves()
        with self._lock:
            self._pendientes[ip_cliente] = privada
        return privada, publica

    def completar_rekey(self, ip_cliente: str,
                        publica_cliente: bytes) -> bytes | None:
        """
        Completa el rekey con la llave pública del cliente.
        Retorna la nueva llave compartida o None si no hay rekey pendiente.
        """
        with self._lock:
            privada = self._pendientes.pop(ip_cliente, None)
        if privada is None:
            return None
        return derivar_llave_compartida(privada, publica_cliente)

    def cancelar_rekey(self, ip_cliente: str):
        with self._lock:
            self._pendientes.pop(ip_cliente, None)

    def tiene_rekey_pendiente(self, ip_cliente: str) -> bool:
        with self._lock:
            return ip_cliente in self._pendientes


rekey_manager = RekeyManager()
