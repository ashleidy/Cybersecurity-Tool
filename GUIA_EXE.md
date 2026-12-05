# Cómo generar el ejecutable de Cybersecurity Tool

Desarrollado por Ashleidy Archbold.

El ejecutable se genera con **PyInstaller**. El logo ya está incluido como icono del
`.exe`, de la ventana y de la barra de tareas (`assets/icon.ico`).

> Un ejecutable solo funciona en el sistema donde se compila: para un `.exe` hay que
> compilar en **Windows**, para macOS en un Mac y para Linux en Linux.

---

## Windows (el caso más común)

### Opción rápida: un solo doble clic
1. Instala **Python 3.10 o superior** desde https://www.python.org/downloads/
   - ⚠️ En el instalador marca **"Add python.exe to PATH"**.
2. Descomprime `cyberwatch-qt.zip` (por ejemplo en `C:\cyberwatch-qt`).
3. Haz doble clic en **`build_windows.bat`**.
4. Espera unos minutos (descarga librerías y compila).
5. El resultado queda en:
   `dist\CybersecurityTool\CybersecurityTool.exe`

### Opción manual (paso a paso)
Abre **CMD** o **PowerShell** dentro de la carpeta del proyecto:

```bat
python -m venv venv
venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt pyinstaller
python build_exe.py
```

Para un único archivo `.exe` (más cómodo de enviar, pero arranca más lento):

```bat
python build_exe.py --onefile
```
El resultado será `dist\CybersecurityTool.exe`.

### Probarlo
```bat
dist\CybersecurityTool\CybersecurityTool.exe
```
Comprueba que se ve el logo arriba, el icono en la barra de título y el texto
"Developed by Ashleidy Archbold" abajo.

---

## macOS
```bash
chmod +x build_unix.sh
./build_unix.sh
```
Resultado: `dist/CybersecurityTool.app` (usa `assets/icon.icns`).
La primera vez, clic derecho → **Abrir** para saltar el aviso de Gatekeeper.

## Linux
```bash
chmod +x build_unix.sh
./build_unix.sh
```
Resultado: `dist/CybersecurityTool/CybersecurityTool`.

---

## Cómo repartirlo
- **Modo carpeta (por defecto):** comprime toda la carpeta `dist\CybersecurityTool` en un
  ZIP. Quien lo reciba la descomprime y ejecuta `CybersecurityTool.exe`. Arranca rápido y
  los antivirus lo marcan menos.
- **Modo `--onefile`:** envías un solo `.exe`. Arranca más lento (se descomprime en una
  carpeta temporal cada vez).
- **Instalador (opcional):** con [Inno Setup](https://jrsoftware.org/isinfo.php) puedes
  crear un `Setup.exe` con acceso directo en el escritorio, apuntando a la carpeta `dist`.

## Problemas frecuentes

| Problema | Solución |
|---|---|
| `python` no se reconoce | Reinstala Python marcando **Add to PATH**, o usa `py -m venv venv`. |
| El antivirus bloquea o borra el `.exe` | Es un falso positivo habitual en ejecutables de PyInstaller, más aún en herramientas de seguridad. Usa el modo carpeta, añade una excepción, o firma el ejecutable con un certificado de firma de código. |
| El icono antiguo sigue apareciendo | Windows guarda los iconos en caché. Renombra el `.exe` o reinicia el Explorador de archivos. |
| Falla al empaquetar `dns` | Ya se usa `--collect-submodules dns`. Comprueba que `dnspython` esté instalado. |
| Se abre una consola negra | Debe usarse `--windowed` (ya está en `build_exe.py`). |
| Quiero ver errores al arrancar | Quita `--windowed` de `build_exe.py`, recompila y ejecuta desde CMD. |
| Antes de recompilar | Borra las carpetas `build` y `dist`. |

## Cambiar el logo o el icono más adelante
Reemplaza los archivos de la carpeta `assets/` manteniendo los nombres:
`logo.png` (cabecera), `icon.ico` (Windows), `icon.icns` (macOS) e `icon_16…256.png`
(icono de la ventana). Luego vuelve a compilar.

## Cambiar el texto del footer
Edita `DEVELOPER` en `cyberwatch/common.py`.
