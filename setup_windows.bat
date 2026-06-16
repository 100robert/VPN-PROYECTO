@echo off
echo ============================================
echo   VPN Proyecto - Setup Windows
echo ============================================
echo.

echo [1/3] Instalando dependencias Python...
pip install customtkinter cryptography argon2-cffi pyinstaller

echo.
echo [2/3] Generando ejecutable...
pyinstaller --onefile --windowed --name "VPN-Proyecto" ^
    --add-data "core;core" ^
    --add-data "client;client" ^
    --add-data "scripts;scripts" ^
    --hidden-import customtkinter ^
    --hidden-import cryptography ^
    --hidden-import argon2 ^
    --hidden-import darkdetect ^
    gui/app.py

echo.
echo [3/3] Listo!
echo El archivo VPN-Proyecto.exe esta en la carpeta dist/
echo.
pause
