"""
Genera el ejecutable de Cybersecurity Tool con PyInstaller.

    python build_exe.py            # carpeta dist/CybersecurityTool/ (arranca rápido, menos falsos positivos)
    python build_exe.py --onefile  # un único archivo .exe (más cómodo de repartir, arranca más lento)
    python build_exe.py --admin    # (Windows) el .exe solicita ejecutarse como administrador

Hay que ejecutarlo en el sistema operativo de destino (Windows -> .exe, macOS -> .app, Linux -> binario).
"""
import os
import platform
import shutil
import sys

import PyInstaller.__main__

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "CybersecurityTool"
system = platform.system()
icon = {"Windows": "icon.ico", "Darwin": "icon.icns"}.get(system, "icon.png")

args = [
    os.path.join(HERE, "main.py"),
    "--name", NAME,
    "--windowed",                     # sin consola negra
    "--clean", "--noconfirm",
    "--icon", os.path.join(HERE, "assets", icon),
    "--add-data", f"{os.path.join(HERE, 'assets')}{os.pathsep}assets",
    "--collect-submodules", "dns",    # dnspython carga módulos dinámicamente
    "--distpath", os.path.join(HERE, "dist"),
    "--workpath", os.path.join(HERE, "build"),
    "--specpath", os.path.join(HERE, "build"),
]
if "--admin" in sys.argv and system == "Windows":
    args.append("--uac-admin")        # el .exe pide permisos de administrador al abrirse (necesario para cerrar puertos)
if "--onefile" in sys.argv:
    args.append("--onefile")
else:
    args.append("--onedir")

if system == "Darwin":
    args += ["--osx-bundle-identifier", "com.ashleidy.cybersecuritytool"]

PyInstaller.__main__.run(args)

out = os.path.join(HERE, "dist")
print("\n✅ Listo. Resultado en:", out)
for item in sorted(os.listdir(out)):
    print("   ", item)
