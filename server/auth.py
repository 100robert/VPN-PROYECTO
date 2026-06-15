import sqlite3
import time
import threading
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from server.config import DB_PATH

# ─────────────────────────────────────────
#  Configuración Argon2id
#  Parámetros recomendados OWASP 2024
# ─────────────────────────────────────────
ph = PasswordHasher(
    time_cost=2,        # iteraciones
    memory_cost=65536,  # 64 MB RAM
    parallelism=2,      # hilos
    hash_len=32,        # bytes del hash
    salt_len=16         # bytes del salt
)

# ─────────────────────────────────────────
#  Rate limiting — anti fuerza bruta
# ─────────────────────────────────────────
MAX_INTENTOS   = 5     # intentos antes de bloqueo
BLOQUEO_SEG    = 300   # 5 minutos bloqueado

_intentos      = {}    # ip → {count, ultimo}
_intentos_lock = threading.Lock()


def _conectar():
    return sqlite3.connect(DB_PATH)


def inicializar_db():
    con = _conectar()
    con.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario   TEXT    UNIQUE NOT NULL,
            password  TEXT    NOT NULL,
            creado_en INTEGER NOT NULL,
            activo    INTEGER DEFAULT 1
        )
    """)
    # Tabla de intentos fallidos persistente
    con.execute("""
        CREATE TABLE IF NOT EXISTS intentos_fallidos (
            ip         TEXT    NOT NULL,
            usuario    TEXT    NOT NULL,
            timestamp  INTEGER NOT NULL
        )
    """)
    con.commit()
    con.close()
    print("[AUTH] Base de datos inicializada (Argon2id)")


def registrar_usuario(usuario: str, password: str) -> bool:
    """
    Registra usuario con hash Argon2id.
    Argon2id es resistente a ataques de GPU y side-channel.
    """
    hash_pw = ph.hash(password)
    try:
        con = _conectar()
        con.execute(
            "INSERT INTO usuarios (usuario, password, creado_en) VALUES (?,?,?)",
            (usuario, hash_pw, int(time.time()))
        )
        con.commit()
        con.close()
        print(f"[AUTH] Usuario '{usuario}' registrado (Argon2id)")
        return True
    except sqlite3.IntegrityError:
        print(f"[AUTH] Usuario '{usuario}' ya existe")
        return False


def _verificar_rate_limit(ip: str) -> tuple:
    """
    Verifica si la IP está bloqueada por intentos fallidos.
    Retorna (permitido, segundos_restantes)
    """
    with _intentos_lock:
        if ip not in _intentos:
            return True, 0

        datos = _intentos[ip]
        ahora = time.time()

        # Si pasó el tiempo de bloqueo, resetear
        if ahora - datos["ultimo"] > BLOQUEO_SEG:
            del _intentos[ip]
            return True, 0

        # Si está bloqueado
        if datos["count"] >= MAX_INTENTOS:
            restante = int(BLOQUEO_SEG - (ahora - datos["ultimo"]))
            return False, restante

        return True, 0


def _registrar_intento_fallido(ip: str):
    with _intentos_lock:
        ahora = time.time()
        if ip not in _intentos:
            _intentos[ip] = {"count": 1, "ultimo": ahora}
        else:
            _intentos[ip]["count"] += 1
            _intentos[ip]["ultimo"] = ahora
        count = _intentos[ip]["count"]

    if count >= MAX_INTENTOS:
        print(f"[AUTH] IP {ip} bloqueada por {BLOQUEO_SEG}s ({count} intentos)")
    else:
        print(f"[AUTH] Intento fallido desde {ip} ({count}/{MAX_INTENTOS})")


def _resetear_intentos(ip: str):
    with _intentos_lock:
        _intentos.pop(ip, None)


def verificar_usuario(usuario: str, password: str, ip: str = "0.0.0.0") -> tuple:
    """
    Verifica credenciales con protección anti fuerza bruta.
    Retorna (exito, mensaje)
    """
    # Verificar rate limit
    permitido, restante = _verificar_rate_limit(ip)
    if not permitido:
        return False, f"IP bloqueada por {restante}s por intentos fallidos"

    con = _conectar()
    row = con.execute(
        "SELECT password, activo FROM usuarios WHERE usuario=?",
        (usuario,)
    ).fetchone()
    con.close()

    if row is None:
        _registrar_intento_fallido(ip)
        return False, "Usuario no encontrado"

    hash_guardado, activo = row

    if not activo:
        return False, "Usuario desactivado"

    try:
        ph.verify(hash_guardado, password)
        _resetear_intentos(ip)

        # Argon2id rehash si los parámetros cambiaron
        if ph.check_needs_rehash(hash_guardado):
            nuevo_hash = ph.hash(password)
            con = _conectar()
            con.execute("UPDATE usuarios SET password=? WHERE usuario=?",
                       (nuevo_hash, usuario))
            con.commit()
            con.close()
            print(f"[AUTH] Hash de '{usuario}' actualizado")

        return True, "OK"

    except (VerifyMismatchError, VerificationError):
        _registrar_intento_fallido(ip)
        return False, "Contraseña incorrecta"


def listar_usuarios() -> list:
    con = _conectar()
    rows = con.execute(
        "SELECT usuario, creado_en, activo FROM usuarios"
    ).fetchall()
    con.close()
    return rows
