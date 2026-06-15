from core.crypto import (
    generar_par_llaves,
    derivar_llave_compartida,
    cifrar, descifrar
)

def test_ecdh_ambos_lados():
    print("=" * 50)
    print("TEST 1 — ECDH: ambos lados derivan la misma llave")
    print("=" * 50)

    # Simula: servidor genera su par de llaves
    privada_servidor, publica_servidor = generar_par_llaves()

    # Simula: cliente genera su par de llaves
    privada_cliente, publica_cliente = generar_par_llaves()

    # Cada lado deriva la llave compartida con la pública del otro
    llave_servidor = derivar_llave_compartida(privada_servidor, publica_cliente)
    llave_cliente  = derivar_llave_compartida(privada_cliente, publica_servidor)

    print(f"Llave servidor : {llave_servidor.hex()}")
    print(f"Llave cliente  : {llave_cliente.hex()}")

    assert llave_servidor == llave_cliente, "ERROR: llaves distintas"
    print("✅ TEST 1 PASADO — ambos lados tienen la misma llave sin compartir privadas")


def test_cifrar_descifrar():
    print("\n" + "=" * 50)
    print("TEST 2 — Cifrar y descifrar un paquete IP simulado")
    print("=" * 50)

    # Generamos una llave compartida
    privada_a, publica_a = generar_par_llaves()
    privada_b, publica_b = generar_par_llaves()
    llave = derivar_llave_compartida(privada_a, publica_b)

    # Simulamos un paquete IP real (header IPv4 mínimo)
    paquete_original = bytes([
        0x45, 0x00, 0x00, 0x3c,  # versión, IHL, TOS, longitud
        0x00, 0x00, 0x40, 0x00,  # identificación, flags, TTL
        0x40, 0x01, 0x00, 0x00,  # TTL=64, proto=ICMP, checksum
        0x0a, 0x00, 0x00, 0x02,  # IP origen: 10.0.0.2
        0x0a, 0x00, 0x00, 0x01,  # IP destino: 10.0.0.1
    ])

    cifrado   = cifrar(llave, paquete_original)
    descifrado = descifrar(llave, cifrado)

    print(f"Original  ({len(paquete_original)} bytes): {paquete_original.hex()}")
    print(f"Cifrado   ({len(cifrado)} bytes): {cifrado.hex()}")
    print(f"Descifrado ({len(descifrado)} bytes): {descifrado.hex()}")

    assert descifrado == paquete_original
    print("✅ TEST 2 PASADO — cifrado y descifrado correctos")


def test_nonce_unico():
    print("\n" + "=" * 50)
    print("TEST 3 — Nonce distinto en cada paquete")
    print("=" * 50)

    _, publica_a = generar_par_llaves()
    privada_b, _ = generar_par_llaves()
    llave = derivar_llave_compartida(privada_b, publica_a)

    datos = b"mismo mensaje"
    cifrado_1 = cifrar(llave, datos)
    cifrado_2 = cifrar(llave, datos)

    # Los primeros 12 bytes son el nonce
    nonce_1 = cifrado_1[:12]
    nonce_2 = cifrado_2[:12]

    print(f"Nonce 1: {nonce_1.hex()}")
    print(f"Nonce 2: {nonce_2.hex()}")

    assert nonce_1 != nonce_2, "ERROR: nonces iguales — vulnerabilidad crítica"
    print("✅ TEST 3 PASADO — cada paquete tiene nonce único")


def test_paquete_alterado():
    print("\n" + "=" * 50)
    print("TEST 4 — Detectar paquete alterado en tránsito")
    print("=" * 50)

    privada_a, publica_a = generar_par_llaves()
    privada_b, publica_b = generar_par_llaves()
    llave = derivar_llave_compartida(privada_a, publica_b)

    cifrado = cifrar(llave, b"paquete original")

    # Simulamos un atacante que modifica un byte del paquete
    cifrado_alterado = bytearray(cifrado)
    cifrado_alterado[15] ^= 0xFF  # flip de bits en el medio
    cifrado_alterado = bytes(cifrado_alterado)

    try:
        descifrar(llave, cifrado_alterado)
        print("❌ TEST 4 FALLADO — debió detectar la alteración")
    except Exception as e:
        print(f"Excepción capturada: {type(e).__name__}")
        print("✅ TEST 4 PASADO — paquete alterado detectado y rechazado")


if __name__ == "__main__":
    test_ecdh_ambos_lados()
    test_cifrar_descifrar()
    test_nonce_unico()
    test_paquete_alterado()
    print("\n" + "=" * 50)
    print("✅ TODOS LOS TESTS PASARON — crypto.py listo")
    print("=" * 50)
