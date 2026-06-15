from core.protocol import (
    empaquetar, desempaquetar, nombre_tipo,
    TIPO_HANDSHAKE, TIPO_DATOS, TIPO_KEEPALIVE, TIPO_CIERRE,
    TAMANIO_HEADER
)

def test_empaquetar_desempaquetar():
    print("=" * 50)
    print("TEST 1 — Empaquetar y desempaquetar datos normales")
    print("=" * 50)

    datos_originales = b"hola mundo desde la VPN"
    paquete = empaquetar(TIPO_DATOS, sesion_id=1001, datos=datos_originales)

    print(f"Tamaño header    : {TAMANIO_HEADER} bytes")
    print(f"Tamaño datos     : {len(datos_originales)} bytes")
    print(f"Tamaño total     : {len(paquete)} bytes")
    print(f"Paquete en hex   : {paquete.hex()}")

    resultado = desempaquetar(paquete)
    assert resultado is not None, "ERROR: desempaquetar retornó None"

    tipo, sesion_id, timestamp, datos = resultado
    print(f"\nTipo             : {nombre_tipo(tipo)}")
    print(f"Sesión ID        : {sesion_id}")
    print(f"Timestamp        : {timestamp}")
    print(f"Datos recibidos  : {datos}")

    assert tipo == TIPO_DATOS
    assert sesion_id == 1001
    assert datos == datos_originales
    print("\n✅ TEST 1 PASADO")


def test_magic_invalido():
    print("\n" + "=" * 50)
    print("TEST 2 — Paquete con magic inválido (basura de red)")
    print("=" * 50)

    paquete_basura = b"\xFF\xFF\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    resultado = desempaquetar(paquete_basura)
    assert resultado is None, "ERROR: debió retornar None"
    print("✅ TEST 2 PASADO — paquete basura descartado correctamente")


def test_paquete_corto():
    print("\n" + "=" * 50)
    print("TEST 3 — Paquete demasiado corto")
    print("=" * 50)

    resultado = desempaquetar(b"\x56\x50")
    assert resultado is None
    print("✅ TEST 3 PASADO — paquete corto descartado correctamente")


def test_todos_los_tipos():
    print("\n" + "=" * 50)
    print("TEST 4 — Todos los tipos de paquete")
    print("=" * 50)

    tipos = [TIPO_HANDSHAKE, TIPO_DATOS, TIPO_KEEPALIVE, TIPO_CIERRE]
    for t in tipos:
        paquete = empaquetar(t, sesion_id=42, datos=b"test")
        tipo, sid, ts, datos = desempaquetar(paquete)
        assert tipo == t
        assert sid == 42
        print(f"  ✅ {nombre_tipo(t)} OK")

    print("✅ TEST 4 PASADO")


if __name__ == "__main__":
    test_empaquetar_desempaquetar()
    test_magic_invalido()
    test_paquete_corto()
    test_todos_los_tipos()
    print("\n" + "=" * 50)
    print("✅ TODOS LOS TESTS PASARON — protocol.py listo")
    print("=" * 50)

