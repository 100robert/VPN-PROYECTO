# VPN-Proyecto — Redes de Datos

VPN implementada desde cero en Python. Proyecto grupal universitario.

## Integrantes
- Robert (servidor, infraestructura, integración)
- [Compañero 2] (criptografía)
- [Compañero 3] (túnel de red)
- [Compañero 4] (protocolo VPN)
- [Compañero 5] (cliente GUI)

---

## Arquitectura
Cliente (Windows/Linux)
│
│  UDP cifrado (AES-256-GCM)
│  Handshake ECDH (Curve25519)
▼
Servidor VPN (Arch Linux — laptop Robert)
│
│  NAT → tráfico sale con IP del servidor
▼
Internet

---

## Estructura del proyecto
vpn-proyecto/
├── core/
│   ├── tunnel.py      — Interfaz TUN/TAP (leer/escribir paquetes IP)
│   ├── crypto.py      — ECDH Curve25519 + AES-256-GCM + HKDF
│   ├── protocol.py    — Estructura de paquetes del protocolo propio
│   └── replay.py      — Anti-replay por ventana temporal
│
├── server/
│   ├── main.py        — Servidor UDP principal, hilos, ICMP handler
│   ├── auth.py        — Registro/login de usuarios (SQLite + SHA-256)
│   ├── session.py     — Gestión de sesiones y pool de IPs VPN
│   └── config.py      — Configuración central (IPs, puertos, rutas)
│
├── client/
│   ├── main.py        — Cliente VPN (handshake, túnel, keepalive, seguridad)
│   ├── connector.py   — Resolución de servidor (IP fija o config server)
│   ├── security.py    — Kill switch + anti DNS/IPv6 leak en Linux
│   └── config.py      — Configuración del cliente
│
├── config_server/
│   └── main.py        — Servidor HTTP que entrega IP/puerto del servidor
│                        (aquí apunta el dominio en el futuro)
│
├── gui/
│   └── app.py         — Interfaz gráfica (tkinter) → empaquetada en .exe
│
└── tests/
├── test_tunnel.py    — Prueba interfaz TUN
├── test_protocol.py  — Prueba empaquetar/desempaquetar
├── test_crypto.py    — Prueba ECDH + AES-256-GCM
├── test_replay.py    — Prueba anti-replay
├── test_client_security.py — Prueba de reglas de seguridad del cliente
└── test_ping_vpn.py  — Prueba ping end-to-end por el túnel

---

## Protocolo propio

### Header de cada paquete UDP
┌─────────┬────────┬────────────┬───────────┬──────────┬──────────┐
│ 2 bytes │ 1 byte │  4 bytes   │  4 bytes  │ 2 bytes  │  N bytes │
│  MAGIC  │  TIPO  │ SESIÓN ID  │ TIMESTAMP │ LONGITUD │  DATOS   │
│  0x5650 │        │            │           │          │          │
└─────────┴────────┴────────────┴───────────┴──────────┴──────────┘

### Tipos de paquete

| Código | Nombre    | Descripción                        |
|--------|-----------|------------------------------------|
| 0x01   | HANDSHAKE | Intercambio de llaves ECDH         |
| 0x02   | DATOS     | Paquete IP cifrado                 |
| 0x03   | KEEPALIVE | Señal de vida cada 10 segundos     |
| 0x04   | CIERRE    | Notificación de desconexión        |

### Handshake ECDH
Cliente                          Servidor
│                                │
│── HANDSHAKE ──────────────────→│
│   [sesion_id(1B) + pub_key(32B)]│
│                                │
│←── HANDSHAKE ─────────────────│
│   [pub_key(32B) + vpn_ip(16B)] │
│                                │
│  Ambos derivan:                │
│  shared = ECDH(priv, pub_otro) │
│  llave  = HKDF(shared, SHA256) │
│                                │
│══ Túnel AES-256-GCM activo ═══│

---

## Cifrado

| Componente        | Algoritmo        | Propósito                    |
|-------------------|------------------|------------------------------|
| Intercambio llaves| Curve25519 ECDH  | Derivar llave compartida     |
| KDF               | HKDF-SHA256      | Convertir shared a llave AES |
| Cifrado           | AES-256-GCM      | Cifrar cada paquete IP       |
| Nonce             | 12 bytes random  | Único por paquete            |
| Autenticación     | GCM tag          | Detectar alteraciones        |

---

## Instalación y uso

### Requisitos (servidor — Arch Linux)
```bash
pip install cryptography
```

### Requisitos (cliente — Windows)

Instalar Python 3.x desde python.org
pip install cryptography
Instalar TAP-Windows driver (incluido en el instalador)


### Arrancar el servidor
```bash
sudo python server/main.py
```

### Conectar cliente (Linux)
```bash
sudo python client/main.py
```

### Conectar cliente (Windows — GUI)
Ejecutar VPN-Proyecto.exe
Ingresar usuario y contraseña
Clic en Conectar

---

## Tests

```bash
python tests/test_protocol.py   # sin sudo
python tests/test_crypto.py     # sin sudo
python tests/test_replay.py     # sin sudo
python tests/test_client_security.py  # sin sudo
sudo python tests/test_tunnel.py
python tests/test_ping_vpn.py   # con servidor corriendo
```

---

## Estado del desarrollo

| Módulo            | Estado | Descripción                  |
|-------------------|--------|------------------------------|
| core/tunnel.py    | ✅     | Completo y probado           |
| core/protocol.py  | ✅     | Completo y probado           |
| core/crypto.py    | ✅     | Completo y probado           |
| server/main.py    | ✅     | Funcional, ICMP handler OK   |
| server/auth.py    | ✅     | Argon2id + rate limiting     |
| server/session.py | ✅     | Gestion de sesiones e IPs    |
| client/main.py    | ✅     | Funcional + seguridad Linux  |
| client/security.py| ✅     | Kill switch + anti leaks     |
| core/replay.py    | ✅     | Anti-replay por sesion      |
| config_server/    | ✅     | Servidor de configuracion    |
| gui/app.py        | ✅     | GUI funcional                |
| NAT               | ✅     | Integrado en servidor        |

---

## Semanas de desarrollo
Semana 1  ✅  tunnel.py + protocol.py + crypto.py
Semana 2  ✅  server/main.py + client/main.py + ping end-to-end
Semana 3  ✅  auth + session + NAT + config_server
Semana 4  🔄  GUI + instalador .exe + pruebas multi-cliente
Semana 5  ⬜  Demo Wireshark + celular + ajustes
Semana 6  ⬜  Informe LaTeX + presentación

---

## Nota de avance

La documentacion de este archivo refleja el estado despues de agregar anti-replay y la proteccion de cliente contra fugas. Si cambian esas piezas, actualiza tambien `DOCUMENTACION_AVANCE_2026-06-10.md` para mantener sincronizado el contexto.
EOF