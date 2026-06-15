import time

from core.protocol import empaquetar, TIPO_DATOS
from core.replay import ReplayGuard


def test_replay_guard_bloquea_duplicados():
    guard = ReplayGuard(ventana_segundos=180)
    paquete = empaquetar(TIPO_DATOS, 1, b"datos-cifrados")
    ahora = int(time.time())

    aceptado, motivo = guard.registrar(paquete, ahora)
    assert aceptado is True
    assert motivo is None

    repetido, motivo = guard.registrar(paquete, ahora)
    assert repetido is False
    assert motivo == "paquete repetido"


def test_replay_guard_rechaza_paquetes_viejos():
    guard = ReplayGuard(ventana_segundos=180)
    paquete = empaquetar(TIPO_DATOS, 1, b"datos-cifrados")
    ahora = int(time.time())

    aceptado, motivo = guard.registrar(paquete, ahora - 1000)
    assert aceptado is False
    assert motivo == "timestamp fuera de ventana"


if __name__ == "__main__":
    test_replay_guard_bloquea_duplicados()
    test_replay_guard_rechaza_paquetes_viejos()
    print("✅ TODOS LOS TESTS PASARON — replay.py listo")