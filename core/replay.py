import hashlib
import threading
import time


class ReplayGuard:
    """Detecta paquetes repetidos dentro de una ventana temporal.

    El guarda y  usa un hash del paquete completo recibido y una ventana de
    tiempo basada en el timestamp del encabezado del protocolo.
    """

    def __init__(self, ventana_segundos: int = 180, max_entradas: int = 4096):
        self.ventana_segundos = ventana_segundos
        self.max_entradas = max_entradas
        self._vistas = {}
        self._lock = threading.Lock()

    def _limpiar(self, ahora: int):
        expirados = [token for token, vence_en in self._vistas.items() if vence_en <= ahora]
        for token in expirados:
            self._vistas.pop(token, None)

        if len(self._vistas) <= self.max_entradas:
            return

        ordenadas = sorted(self._vistas.items(), key=lambda item: item[1])
        for token, _ in ordenadas[: len(self._vistas) - self.max_entradas]:
            self._vistas.pop(token, None)

    def registrar(self, paquete_raw: bytes, timestamp: int) -> tuple[bool, str | None]:
        """Registra un paquete y retorna False si parece ser un replay."""
        ahora = int(time.time())

        if abs(ahora - timestamp) > self.ventana_segundos:
            return False, "timestamp fuera de ventana"

        token = hashlib.sha256(paquete_raw).digest()

        with self._lock:
            self._limpiar(ahora)

            vence_en = self._vistas.get(token)
            if vence_en and vence_en > ahora:
                return False, "paquete repetido"

            self._vistas[token] = ahora + self.ventana_segundos

        return True, None


replay_guard_servidor = ReplayGuard()
replay_guard_cliente = ReplayGuard()