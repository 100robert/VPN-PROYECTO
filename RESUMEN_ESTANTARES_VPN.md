# Resumen de estandares para la VPN

Este documento esta separado del analisis anterior para no tocar `estandares_cumplir.md`.
Sirve como referencia rapida del nivel que deberia cumplir una VPN academica que quiera verse cercana a una comercial.

## Estado general estimado

- Avance tecnico global: 72%
- Base ya lograda: criptografia moderna, handshake, autenticacion, sesiones, cliente, config server y GUI.
- Pendientes mas importantes: NAT robusto para trafico real, hardening de seguridad, instalador `.exe` y pruebas de estabilidad.

## Estandares que deberia cumplir

### 1. Cifrado y claves
- AEAD moderno como AES-256-GCM o ChaCha20-Poly1305.
- Intercambio de claves con Curve25519 o equivalente.
- Derivacion con HKDF-SHA256.
- Rotacion periodica de llaves.
- Proteccion anti-replay.

### 2. Autenticacion
- Verificacion fuerte de usuario.
- Hash de contraseñas con Argon2id o scrypt.
- Rate limiting y bloqueo por intentos fallidos.
- Capacidad de revocar accesos.

### 3. Protocolo y sesion
- Handshake autenticado.
- Integridad en mensajes de control.
- Cierre seguro de sesion.
- Versionado para evitar downgrade.

### 4. NAT y trafico real
- Reescritura correcta de IP y puertos.
- Checksum correcto en IP/TCP/UDP.
- Manejo de multiples clientes.
- Limpieza de tablas por expiracion.

### 5. Cliente
- Kill switch.
- Evitar fugas DNS e IPv6.
- Conexion y reconexion confiables.
- UX clara en CLI y GUI.

### 6. Operacion y pruebas
- Logs minimizados.
- Health checks y metricas.
- Pruebas unitarias, integracion y end-to-end.
- Pruebas de carga y estabilidad.

## Que ya tienen hecho

- `core/protocol.py` y `core/crypto.py` ya dan la base del protocolo y cifrado.
- `core/tunnel.py` ya maneja la interfaz de tunel.
- `server/main.py` ya recibe, autentica, cifra y reenvia trafico.
- `server/auth.py` ya valida usuarios.
- `server/session.py` ya administra IPs y sesiones.
- `client/main.py` ya levanta el tunel del cliente.
- `client/connector.py` ya resuelve la configuracion del servidor.
- `config_server/main.py` ya entrega la configuracion central.
- `gui/app.py` ya ofrece una interfaz grafica completa.
- `core/nat.py` ya existe e integra la traduccion, aunque todavia necesita robustecerse.

## Que falta para acercarse a una VPN comercial

1. NAT completamente robusto para trafico web real.
2. Mejores controles de autenticacion y seguridad de credenciales.
3. Kill switch y proteccion contra fugas en el cliente.
4. Reglas de rekey y anti-replay.
5. Empaquetado e instalador `.exe` para Windows.
6. Pruebas prolongadas y observabilidad basica.

## Prioridad sugerida

- Primera prioridad: NAT y trafico real estable.
- Segunda prioridad: seguridad de credenciales y sesiones.
- Tercera prioridad: cliente protegido y empaquetado final.
- Cuarta prioridad: metricas, pruebas largas y documentacion final.
