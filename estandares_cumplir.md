# Estandares que debe cumplir nuestra VPN (nivel casi comercial)

Documento de referencia academica para medir que tanto se acerca el proyecto a una VPN comercial.
Evaluacion basada en revision del codigo actual (no en pruebas de produccion continuas).

## 1) Resumen rapido

- Estado general estimado: 78%
- Base tecnica fuerte: protocolo propio, cifrado moderno, handshake, auth, sesiones, cliente GUI/CLI, config server.
- Brechas principales para nivel comercial: NAT robusto al 100%, hardening de autenticacion, protecciones de cliente (kill switch y leaks), observabilidad y pruebas avanzadas.

## 2) Matriz de cumplimiento

| Area | Estandar esperado (casi comercial) | Que ya tenemos | Avance estimado | Falta para cerrar |
|---|---|---|---:|---|
| Criptografia de tunel | AEAD moderno + intercambio seguro + KDF | AES-256-GCM + ECDH Curve25519 + HKDF-SHA256 | 90% | Rotacion de llaves (rekey), politica estricta de nonces por sesion |
| Seguridad del handshake | Handshake autenticado, resistente a MITM/downgrade | Handshake funcional con llave compartida y autenticacion por usuario | 70% | Autenticacion fuerte del servidor (cert/pinning), versioning anti-downgrade, validaciones extra |
| Autenticacion de usuarios | Password hashing robusto, controles anti abuso | Login con SQLite + salt + hash, control de usuarios activos | 65% | Migrar a Argon2id/scrypt, rate limiting, bloqueo temporal por intentos fallidos |
| Gestion de sesiones | Sesiones concurrentes estables y trazables | Registro/eliminacion de sesiones, asignacion IP VPN, stats basicas | 80% | Robustecer clave de sesion para escenarios multi-cliente detras del mismo NAT publico |
| NAT y trafico real | Traduccion completa TCP/UDP estable en internet real | Modulo NAT integrado en servidor y tabla de traducciones | 60% | Recalculo correcto de checksum TCP/UDP/IP, pruebas de navegacion real, manejo de bordes |
| TUN/TAP y encapsulacion | TUN estable Linux + flujo cliente-servidor | Flujo TUN operativo y cifrado end-to-end funcional | 80% | Cobertura completa en Windows TAP y pruebas cruzadas Linux/Windows |
| Cliente GUI | UX funcional para conexion y estado | GUI completa con login, estado, estadisticas y logs | 85% | Manejo avanzado de errores, reconexion automatica, empaquetado final .exe |
| Configuracion dinamica | Descubrimiento de servidor y fallback | Config server HTTP + connector con fallback | 80% | Endurecer seguridad (firma/autenticacion de config), normalizar despliegue multi-entorno |
| Privacidad y logs | Minimizacion de datos y politicas de retencion | Logs tecnicos de operacion utiles para debug | 60% | Politica formal de logs, sanitizacion de datos sensibles, retencion configurable |
| Hardening del servidor | Minimo privilegio + firewall + secretos fuera de codigo | Activacion de ip_forward y estructura modular de servidor | 50% | Reglas firewall estrictas, secretos por variables de entorno, guia de hardening |
| Observabilidad | Metricas, health checks y alertas | Stats basicas por sesion (tx/rx) | 45% | Exportar metricas, health endpoint de servidor VPN, alertas minimas |
| Pruebas y calidad | Unitarias + integracion + e2e + carga | Tests de protocol, crypto, replay, seguridad de cliente y ping VPN | 78% | Suite automatizada completa, pruebas de carga/estabilidad, fuzzing de parser/protocolo |
| Empaquetado Windows | Instalador firmado y reproducible | Base GUI lista para empaquetar | 40% | Pipeline PyInstaller/Inno Setup, instalador TAP, validacion en Windows limpio |

## 3) Lo que YA hicimos bien (fortalezas)

- Protocolo VPN propio implementado y funcional.
- Capa criptografica moderna para entorno academico (Curve25519 + HKDF + AES-GCM).
- Servidor y cliente operativos con trafico cifrado.
- Auth y sesiones implementadas.
- Config server implementado para descubrimiento.
- GUI funcional con experiencia de uso completa.
- NAT ya integrado (falta robustecer para nivel comercial).

## 4) Lo que TODAVIA falta para verse "casi comercial"

1. NAT de nivel produccion para trafico web real continuo.
2. Endurecer autenticacion (Argon2id, rate limit, lockout).
3. Seguridad de cliente: kill switch + anti DNS leak + anti IPv6 leak.
4. Seguridad de control: anti-replay + rekey periodico + anti-downgrade.
5. Instalador .exe completo y validado en Windows limpio.
6. Observabilidad y pruebas de larga duracion (24h/48h) con metricas.

## 5) Prioridad recomendada (orden de trabajo)

### Fase 1 (critico tecnico)
- NAT robusto (checksums y casos borde).
- Sesiones multi-cliente sin colisiones.
- Pruebas de navegacion real (HTTP/HTTPS/DNS) por tunel.

### Fase 2 (seguridad)
- Argon2id/scrypt para passwords.
- Rate limiting y lockout.
- Anti-replay + rekey.

### Fase 3 (producto)
- Kill switch y proteccion de leaks.
- Instalador .exe y validaciones en Windows.
- Telemetria minima y tablero de estado.

## 6) Meta academica sugerida

Objetivo realista para entrega final:

- 85% de cumplimiento tecnico (segun esta matriz).
- Demo estable multi-cliente con trafico real por tunel.
- Instalador Windows funcional + evidencia de pruebas.
- Informe con riesgos residuales y mejoras futuras.

---

Ultima actualizacion: 2026-06-08
