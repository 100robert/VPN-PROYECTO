# Documentacion de avance - 2026-06-10

Este archivo resume lo que ya quedo implementado para que el proyecto pueda revisarse despues sin rehacer el diagnostico.

## Lo que ya funciona

- `core/protocol.py`: empaquetado y desempaquetado del header propio del VPN.
- `core/crypto.py`: ECDH Curve25519 + HKDF-SHA256 + AES-256-GCM.
- `core/tunnel.py`: apertura y uso de la interfaz TUN en Linux.
- `core/nat.py`: modulo NAT integrado en el servidor.
- `server/main.py`: servidor UDP principal con handshake, ICMP y reenvio.
- `server/auth.py`: autenticacion con Argon2id, control de acceso y rate limiting.
- `server/session.py`: gestion de sesiones e IPs VPN.
- `client/main.py`: cliente CLI con handshake, tunel y keepalive.
- `client/connector.py`: resolucion de configuracion del servidor.
- `config_server/main.py`: servidor de configuracion.
- `gui/app.py`: GUI funcional para conectar y ver estado.

## Lo que se agrego en la ultima ronda

- Anti-replay por sesion con ventana temporal en `core/replay.py`.
- Integracion del anti-replay en cliente y servidor.
- Kill switch y proteccion contra fugas DNS/IPv6 en Linux con `iptables` e `ip6tables`.
- Pruebas automaticas nuevas para anti-replay y proteccion de cliente.

## Resultados de validacion

- `tests/test_protocol.py`: pasa.
- `tests/test_crypto.py`: pasa.
- `tests/test_replay.py`: pasa.
- `tests/test_client_security.py`: pasa.
- Importacion de `server.main` y `client.main` en la `.venv`: pasa tras instalar dependencias.

## Dependencias que tuvo que tener la .venv

- `cryptography`
- `argon2-cffi`

## Limitaciones actuales

- El kill switch depende de Linux y de `iptables`/`ip6tables`.
- `tests/test_ping_vpn.py` sigue dependiendo de un servidor VPN accesible en red.
- `pytest` no estaba instalado en el entorno usado al validar.

## Siguiente pendiente

- Instalador `.exe` para Windows.
- Mejoras de GUI para heredar el flujo de seguridad del cliente.
- Revisión final de NAT y pruebas de conectividad real.