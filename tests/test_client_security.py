from client.security import (
    CHAIN_IPV4,
    CHAIN_IPV6,
    construir_comandos_ipv4,
    construir_comandos_ipv6,
)


def test_comandos_ipv4_incluyen_allow_y_dns_block():
    comandos = construir_comandos_ipv4("10.24.108.7", 5555, "tun1")
    flatten = [" ".join(cmd) for cmd in comandos]

    assert any(CHAIN_IPV4 in cmd for cmd in flatten)
    assert any("-o tun1 -j ACCEPT" in cmd for cmd in flatten)
    assert any("-p udp -d 10.24.108.7 --dport 5555 -j ACCEPT" in cmd for cmd in flatten)
    assert any("--dport 53 -j REJECT" in cmd for cmd in flatten)


def test_comandos_ipv6_bloquean_salida_general():
    comandos = construir_comandos_ipv6("tun1")
    flatten = [" ".join(cmd) for cmd in comandos]

    assert any(CHAIN_IPV6 in cmd for cmd in flatten)
    assert any("-o tun1 -j ACCEPT" in cmd for cmd in flatten)
    assert any(cmd.endswith("-j REJECT") for cmd in flatten)


if __name__ == "__main__":
    test_comandos_ipv4_incluyen_allow_y_dns_block()
    test_comandos_ipv6_bloquean_salida_general()
    print("✅ TODOS LOS TESTS PASARON — client/security.py listo")