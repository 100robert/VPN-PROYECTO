from __future__ import annotations

from dataclasses import dataclass
import platform
import shutil
import subprocess


CHAIN_IPV4 = "VPN_PROYECTO_V4"
CHAIN_IPV6 = "VPN_PROYECTO_V6"


@dataclass
class SecurityState:
    ipv4_activado: bool = False
    ipv6_activado: bool = False


class SecurityError(RuntimeError):
    pass


def construir_comandos_ipv4(server_ip: str, server_port: int, tun_name: str) -> list[list[str]]:
    return [
        ["iptables", "-N", CHAIN_IPV4],
        ["iptables", "-F", CHAIN_IPV4],
        ["iptables", "-A", CHAIN_IPV4, "-o", "lo", "-j", "ACCEPT"],
        ["iptables", "-A", CHAIN_IPV4, "-o", tun_name, "-j", "ACCEPT"],
        ["iptables", "-A", CHAIN_IPV4, "-p", "udp", "-d", server_ip, "--dport", str(server_port), "-j", "ACCEPT"],
        ["iptables", "-A", CHAIN_IPV4, "-p", "tcp", "-d", server_ip, "--dport", str(server_port), "-j", "ACCEPT"],
        ["iptables", "-A", CHAIN_IPV4, "-p", "udp", "--dport", "53", "-j", "REJECT"],
        ["iptables", "-A", CHAIN_IPV4, "-p", "tcp", "--dport", "53", "-j", "REJECT"],
        ["iptables", "-A", CHAIN_IPV4, "-p", "udp", "--dport", "853", "-j", "REJECT"],
        ["iptables", "-A", CHAIN_IPV4, "-p", "tcp", "--dport", "853", "-j", "REJECT"],
        ["iptables", "-A", CHAIN_IPV4, "-j", "REJECT"],
        ["iptables", "-C", "OUTPUT", "-j", CHAIN_IPV4],
    ]


def construir_comandos_ipv6(tun_name: str) -> list[list[str]]:
    return [
        ["ip6tables", "-N", CHAIN_IPV6],
        ["ip6tables", "-F", CHAIN_IPV6],
        ["ip6tables", "-A", CHAIN_IPV6, "-o", "lo", "-j", "ACCEPT"],
        ["ip6tables", "-A", CHAIN_IPV6, "-o", tun_name, "-j", "ACCEPT"],
        ["ip6tables", "-A", CHAIN_IPV6, "-j", "REJECT"],
        ["ip6tables", "-C", "OUTPUT", "-j", CHAIN_IPV6],
    ]


def _ejecutar(cmd: list[str], dry_run: bool):
    if dry_run:
        return
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def _instalar_cadena(comandos: list[list[str]], binary: str, chain_name: str, dry_run: bool):
    if not dry_run:
        subprocess.run([binary, "-N", chain_name], check=False, capture_output=True, text=True)
    _ejecutar([binary, "-F", chain_name], dry_run)
    for cmd in comandos:
        if cmd[0] != binary:
            continue
        if cmd[1] in {"-N", "-F"}:
            continue
        if cmd[1] == "-C":
            if dry_run:
                continue
            proceso = subprocess.run(cmd, capture_output=True, text=True)
            if proceso.returncode == 0:
                continue
            _ejecutar([binary, "-I", cmd[2], "1", "-j", chain_name], dry_run)
            continue
        _ejecutar(cmd, dry_run)


def _eliminar_cadena(binary: str, chain_name: str, dry_run: bool):
    if dry_run:
        return
    subprocess.run([binary, "-D", "OUTPUT", "-j", chain_name], check=False, capture_output=True, text=True)
    subprocess.run([binary, "-F", chain_name], check=False, capture_output=True, text=True)
    subprocess.run([binary, "-X", chain_name], check=False, capture_output=True, text=True)


def activar_protecciones(server_ip: str, server_port: int, tun_name: str, dry_run: bool = False) -> SecurityState:
    if platform.system() != "Linux":
        return SecurityState()

    estado = SecurityState()

    if shutil.which("iptables"):
        try:
            _instalar_cadena(construir_comandos_ipv4(server_ip, server_port, tun_name), "iptables", CHAIN_IPV4, dry_run)
            estado.ipv4_activado = True
        except subprocess.CalledProcessError as exc:
            raise SecurityError(f"No se pudo activar el kill switch IPv4: {exc}") from exc

    if shutil.which("ip6tables"):
        try:
            _instalar_cadena(construir_comandos_ipv6(tun_name), "ip6tables", CHAIN_IPV6, dry_run)
            estado.ipv6_activado = True
        except subprocess.CalledProcessError as exc:
            if estado.ipv4_activado:
                _eliminar_cadena("iptables", CHAIN_IPV4, dry_run)
            raise SecurityError(f"No se pudo activar el bloqueo IPv6: {exc}") from exc

    return estado


def desactivar_protecciones(estado: SecurityState, dry_run: bool = False):
    if platform.system() != "Linux":
        return

    if estado.ipv4_activado:
        _eliminar_cadena("iptables", CHAIN_IPV4, dry_run)

    if estado.ipv6_activado:
        _eliminar_cadena("ip6tables", CHAIN_IPV6, dry_run)