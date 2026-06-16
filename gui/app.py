import customtkinter as ctk
import threading
import socket
import time
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.crypto   import generar_par_llaves, derivar_llave_compartida, cifrar, descifrar
from core.protocol import (empaquetar, desempaquetar,
                           TIPO_HANDSHAKE, TIPO_DATOS,
                           TIPO_KEEPALIVE, TIPO_CIERRE)
from client.connector import obtener_config

# ── Tema ──────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

SESION_ID = 1
TUN_NOMBRE = "tun0" if sys.platform != "win32" else None


class VPNApp(ctk.CTk):

    def __init__(self):
        super().__init__()
        self.title("VPN Proyecto — Redes de Datos")
        self.geometry("480x700")
        self.resizable(False, False)

        # Estado
        self.conectado    = False
        self.llave_sesion = None
        self.vpn_ip       = None
        self.sock         = None
        self.config       = None
        self.tx_bytes     = 0
        self.rx_bytes     = 0
        self._hilo_vpn    = None

        self._arrancar_servicios_automaticos()
        self._construir_ui()
        self._actualizar_stats_loop()

    # ── UI ────────────────────────────────────

    def _construir_ui(self):
        # Header
        header = ctk.CTkFrame(self, fg_color="#1a1a2e", corner_radius=0, height=80)
        header.pack(fill="x")
        header.pack_propagate(False)

        ctk.CTkLabel(header, text="🔒 VPN Proyecto",
                     font=ctk.CTkFont(size=24, weight="bold"),
                     text_color="#4fc3f7").pack(side="left", padx=20, pady=20)

        self.lbl_version = ctk.CTkLabel(header, text="v1.0 — Redes de Datos",
                                         font=ctk.CTkFont(size=11),
                                         text_color="#888").pack(side="right", padx=20)

        # Estado de conexión
        self.frame_estado = ctk.CTkFrame(self, fg_color="#0d1117", corner_radius=16)
        self.frame_estado.pack(fill="x", padx=20, pady=(20, 0))

        self.indicador = ctk.CTkLabel(self.frame_estado, text="⬤",
                                       font=ctk.CTkFont(size=32),
                                       text_color="#ef5350")
        self.indicador.pack(pady=(20, 5))

        self.lbl_estado = ctk.CTkLabel(self.frame_estado, text="Desconectado",
                                        font=ctk.CTkFont(size=16, weight="bold"))
        self.lbl_estado.pack()

        self.lbl_vpn_ip = ctk.CTkLabel(self.frame_estado, text="IP VPN: —",
                                         font=ctk.CTkFont(size=12),
                                         text_color="#888")
        self.lbl_vpn_ip.pack(pady=(2, 20))

        # Stats
        frame_stats = ctk.CTkFrame(self, fg_color="#0d1117", corner_radius=16)
        frame_stats.pack(fill="x", padx=20, pady=(10, 0))
        frame_stats.columnconfigure((0, 1, 2), weight=1)

        self._stat_box(frame_stats, "↑ Enviado",  "0 KB", 0, "tx")
        self._stat_box(frame_stats, "↓ Recibido", "0 KB", 1, "rx")
        self._stat_box(frame_stats, "⏱ Tiempo",  "00:00", 2, "tiempo")

        # Servidor
        frame_srv = ctk.CTkFrame(self, fg_color="#0d1117", corner_radius=16)
        frame_srv.pack(fill="x", padx=20, pady=(10, 0))

        ctk.CTkLabel(frame_srv, text="Servidor VPN",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     text_color="#4fc3f7").pack(anchor="w", padx=16, pady=(14, 4))

        self.lbl_servidor = ctk.CTkLabel(frame_srv, text="Obteniendo configuración...",
                                          font=ctk.CTkFont(size=12),
                                          text_color="#888")
        self.lbl_servidor.pack(anchor="w", padx=16, pady=(0, 14))

        # Login
        frame_login = ctk.CTkFrame(self, fg_color="#0d1117", corner_radius=16)
        frame_login.pack(fill="x", padx=20, pady=(10, 0))

        ctk.CTkLabel(frame_login, text="Credenciales",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     text_color="#4fc3f7").pack(anchor="w", padx=16, pady=(14, 8))

        self.entry_usuario = ctk.CTkEntry(frame_login, placeholder_text="Usuario",
                                           height=40, corner_radius=8)
        self.entry_usuario.pack(fill="x", padx=16, pady=(0, 8))

        self.entry_password = ctk.CTkEntry(frame_login, placeholder_text="Contraseña",
                                            show="•", height=40, corner_radius=8)
        self.entry_password.pack(fill="x", padx=16, pady=(0, 14))

        # Botón conectar
        self.btn_conectar = ctk.CTkButton(self, text="Conectar",
                                           height=48,
                                           font=ctk.CTkFont(size=15, weight="bold"),
                                           fg_color="#1565c0",
                                           hover_color="#1976d2",
                                           corner_radius=12,
                                           command=self._toggle_conexion)
        self.btn_conectar.pack(fill="x", padx=20, pady=(16, 0))

        # Log
        self.log_box = ctk.CTkTextbox(self, height=110, corner_radius=12,
                                       font=ctk.CTkFont(family="monospace", size=11),
                                       fg_color="#0d1117", text_color="#80cbc4")
        self.log_box.pack(fill="x", padx=20, pady=(10, 20))
        self.log_box.configure(state="disabled")

        # Cargar config
        threading.Thread(target=self._cargar_config, daemon=True).start()

    def _stat_box(self, parent, label, valor, col, attr):
        frame = ctk.CTkFrame(parent, fg_color="#161b22", corner_radius=10)
        frame.grid(row=0, column=col, padx=8, pady=12, sticky="ew")
        ctk.CTkLabel(frame, text=label,
                     font=ctk.CTkFont(size=10),
                     text_color="#888").pack(pady=(8, 2))
        lbl = ctk.CTkLabel(frame, text=valor,
                            font=ctk.CTkFont(size=13, weight="bold"))
        lbl.pack(pady=(0, 8))
        setattr(self, f"lbl_{attr}", lbl)

    # ── Lógica ────────────────────────────────

    def _log(self, msg: str):
        timestamp = time.strftime("%H:%M:%S")
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"[{timestamp}] {msg}\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _cargar_config(self):
        self.config = obtener_config()
        ip   = self.config["servidor_ip"]
        port = self.config["servidor_port"]
        self.after(0, lambda: self.lbl_servidor.configure(
            text=f"{ip}:{port}",
            text_color="#80cbc4"
        ))
        self.after(0, lambda: self._log(f"Config cargada: {ip}:{port}"))

    def _toggle_conexion(self):
        if not self.conectado:
            self._conectar()
        else:
            self._desconectar()

    def _conectar(self):
        usuario  = self.entry_usuario.get().strip()
        password = self.entry_password.get().strip()

        if not usuario or not password:
            self._log("⚠ Ingresa usuario y contraseña")
            return

        self.btn_conectar.configure(text="Conectando...", state="disabled")
        self._log(f"Conectando como '{usuario}'...")
        threading.Thread(target=self._hilo_conectar,
                         args=(usuario, password), daemon=True).start()

    def _hilo_conectar(self, usuario: str, password: str):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind(("0.0.0.0", self.config["cliente_port"]))

            privada, publica = generar_par_llaves()
            user_b = usuario.encode()
            pass_b = password.encode()
            datos  = (bytes([SESION_ID]) + publica +
                      bytes([len(user_b)]) + user_b +
                      bytes([len(pass_b)]) + pass_b)

            paquete = empaquetar(TIPO_HANDSHAKE, SESION_ID, datos)
            self.sock.sendto(paquete,
                (self.config["servidor_ip"], self.config["servidor_port"]))

            self.sock.settimeout(5.0)
            raw, _ = self.sock.recvfrom(4096)
            self.sock.settimeout(None)

            resultado = desempaquetar(raw)
            tipo, _, _, datos_resp = resultado

            if tipo == TIPO_CIERRE:
                raise ConnectionError("Credenciales incorrectas")

            publica_srv      = datos_resp[:32]
            self.vpn_ip      = datos_resp[32:48].decode().strip()
            self.llave_sesion = derivar_llave_compartida(privada, publica_srv)

            self.conectado   = True
            self.tx_bytes    = 0
            self.rx_bytes    = 0
            self._t_inicio   = time.time()

            self.after(0, self._ui_conectado)
            self._log(f"✅ Conectado — IP VPN: {self.vpn_ip}")
            self._log(f"🔐 Cifrado: AES-256-GCM + Curve25519")

            # Hilo keepalive
            threading.Thread(target=self._hilo_keepalive, daemon=True).start()

        except ConnectionError as e:
            self.after(0, lambda: self._log(f"❌ {e}"))
            self.after(0, self._ui_desconectado)
        except Exception as e:
            self.after(0, lambda: self._log(f"❌ Error: {e}"))
            self.after(0, self._ui_desconectado)

    def _desconectar(self):
        if self.sock and self.llave_sesion:
            paquete = empaquetar(TIPO_CIERRE, SESION_ID, b"")
            self.sock.sendto(paquete,
                (self.config["servidor_ip"], self.config["servidor_port"]))
            self.sock.close()

        self.conectado    = False
        self.llave_sesion = None
        self.vpn_ip       = None
        self._ui_desconectado()
        self._log("🔌 Desconectado")

    def _hilo_keepalive(self):
        while self.conectado:
            time.sleep(10)
            if self.conectado and self.llave_sesion:
                try:
                    paquete = empaquetar(TIPO_KEEPALIVE, SESION_ID, b"")
                    self.sock.sendto(paquete,
                        (self.config["servidor_ip"], self.config["servidor_port"]))
                except:
                    pass

    # ── UI estados ────────────────────────────

    def _ui_conectado(self):
        self.indicador.configure(text_color="#66bb6a")
        self.lbl_estado.configure(text="Conectado")
        self.lbl_vpn_ip.configure(text=f"IP VPN: {self.vpn_ip}")
        self.btn_conectar.configure(text="Desconectar",
                                     fg_color="#c62828",
                                     hover_color="#d32f2f",
                                     state="normal")
        self.entry_usuario.configure(state="disabled")
        self.entry_password.configure(state="disabled")

    def _ui_desconectado(self):
        self.indicador.configure(text_color="#ef5350")
        self.lbl_estado.configure(text="Desconectado")
        self.lbl_vpn_ip.configure(text="IP VPN: —")
        self.btn_conectar.configure(text="Conectar",
                                     fg_color="#1565c0",
                                     hover_color="#1976d2",
                                     state="normal")
        self.entry_usuario.configure(state="normal")
        self.entry_password.configure(state="normal")

    def _actualizar_stats_loop(self):
        if self.conectado:
            tx = self.tx_bytes / 1024
            rx = self.rx_bytes / 1024
            elapsed = int(time.time() - self._t_inicio)
            mins, secs = divmod(elapsed, 60)
            self.lbl_tx.configure(text=f"{tx:.1f} KB")
            self.lbl_rx.configure(text=f"{rx:.1f} KB")
            self.lbl_tiempo.configure(text=f"{mins:02d}:{secs:02d}")
        self.after(1000, self._actualizar_stats_loop)

    def _arrancar_servicios_automaticos(self):
        """Inicia servicios en segundo plano al arrancar la GUI"""
        import threading
        threading.Thread(target=self._hilo_arranque_automatico,
                        daemon=True).start()

    def _hilo_arranque_automatico(self):
        """Verifica y arranca servicios locales si es necesario"""
        import subprocess
        import os
        script = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "scripts", "arrancar_servicios.py"
        )
        if os.path.exists(script):
            try:
                subprocess.run(
                    [sys.executable, script],
                    timeout=10,
                    capture_output=True
                )
            except Exception as e:
                print(f"[GUI] Servicios automáticos: {e}")

if __name__ == "__main__":
    app = VPNApp()
    app.mainloop()
