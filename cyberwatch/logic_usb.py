"""Lógica pura (sin Qt) del módulo de puertos USB: detección, estado de la directiva de almacenamiento,
habilitar/bloquear y copia verificada a una memoria."""
import hashlib
import json
import os
import re
import shutil

from .common import L
from .logic_ext import IS_LINUX, IS_MAC, IS_WIN, _read, _reg, ps, psutil, run_cmd

SYSFS = "/sys"                                  # sobreescribible en pruebas
MODPROBE_DIR = "/etc/modprobe.d"
OUR_CONF = "cw-usb-storage-block.conf"
USBSTOR = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
WPROT = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
POLICY = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
DENY_VALUES = ("Deny_All", "Deny_Read", "Deny_Write")

CLASS_NAMES = {"01": "Audio", "03": "HID (teclado/ratón)", "07": "Impresora", "08": "Almacenamiento masivo",
               "09": "Hub", "0b": "Tarjeta inteligente", "0e": "Cámara/vídeo", "e0": "Inalámbrico/Bluetooth", "ff": "Específico del fabricante"}


# ═══ Windows (registro) ══════════════════════════════════════════════════════
def _win_policy_keys():
    """Rutas de la directiva de dispositivos extraíbles (la base y sus subclaves por clase de dispositivo)."""
    import winreg
    paths = [POLICY]
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, POLICY) as k:
            i = 0
            while True:
                paths.append(POLICY + "\\" + winreg.EnumKey(k, i))
                i += 1
    except OSError:
        pass
    return paths


def _win_state():
    reasons, managed = [], False
    start = _reg("HKEY_LOCAL_MACHINE", USBSTOR, "Start")
    if start == 4:
        reasons.append(L("El controlador de almacenamiento USB (USBSTOR) está deshabilitado.", "The USB storage driver (USBSTOR) is disabled."))
    wp = _reg("HKEY_LOCAL_MACHINE", WPROT, "WriteProtect") == 1
    deny_read = deny_write = False
    for path in _win_policy_keys():
        for name in DENY_VALUES:
            if _reg("HKEY_LOCAL_MACHINE", path, name) == 1:
                managed = True
                if name in ("Deny_All", "Deny_Read"):
                    deny_read = True
                    deny_write = True
                else:
                    deny_write = True
                reasons_txt = L(f"Directiva de dispositivos extraíbles activa: {name}.", f"Removable-storage policy active: {name}.")
                if reasons_txt not in reasons:
                    reasons.append(reasons_txt)
    if wp:
        reasons.append(L("La escritura en dispositivos USB está bloqueada (WriteProtect=1).", "Writing to USB devices is blocked (WriteProtect=1)."))
    return {"storage": not (start == 4 or deny_read), "write_protected": bool(wp or deny_write),
            "reasons": reasons, "managed": managed}


def _win_set(path, name, value):
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, value)


def _win_del(path, name):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
            return True
    except FileNotFoundError:
        return False


def _win_enable():
    out = []
    _win_set(USBSTOR, "Start", 3)
    out.append((True, L("USBSTOR activado (Start=3).", "USBSTOR enabled (Start=3).")))
    _win_set(WPROT, "WriteProtect", 0)
    out.append((True, L("Escritura permitida (WriteProtect=0).", "Writing allowed (WriteProtect=0).")))
    removed = []
    for path in _win_policy_keys():
        for name in DENY_VALUES:
            if _win_del(path, name):
                removed.append(name)
    if removed:
        out.append((True, L("Directiva retirada: ", "Policy removed: ") + ", ".join(sorted(set(removed)))))
    rc, txt = run_cmd(["pnputil", "/scan-devices"], 30)
    out.append((True, L("Dispositivos reescaneados: desconecta y vuelve a conectar la memoria.", "Devices rescanned: unplug and replug the USB drive.")))
    return out


def _win_disable():
    _win_set(USBSTOR, "Start", 4)
    return [(True, L("Almacenamiento USB bloqueado (Start=4). Las memorias ya conectadas siguen activas hasta desconectarlas.",
                     "USB storage blocked (Start=4). Already-connected drives stay active until unplugged."))]


# ═══ Linux (sysfs + modprobe) ════════════════════════════════════════════════
_BLOCK_RX = re.compile(r"^\s*(blacklist\s+usb[_-]storage\b|install\s+usb[_-]storage\s+\S*(true|false)\b)", re.M)


def _linux_blockers():
    found = []
    if os.path.isdir(MODPROBE_DIR):
        for fn in sorted(os.listdir(MODPROBE_DIR)):
            txt = _read(os.path.join(MODPROBE_DIR, fn)) or ""
            if _BLOCK_RX.search(txt):
                found.append(fn)
    return found


def _usb_dirs():
    base = os.path.join(SYSFS, "bus", "usb", "devices")
    return [os.path.join(base, d) for d in sorted(os.listdir(base))] if os.path.isdir(base) else []


def _attr(d, name):
    v = _read(os.path.join(d, name))
    return v.strip() if v else ""


def _linux_state():
    reasons = []
    blockers = _linux_blockers()
    if blockers:
        reasons.append(L("usb-storage está bloqueado en ", "usb-storage is blocked in ") + ", ".join(f"{MODPROBE_DIR}/{b}" for b in blockers))
    for d in _usb_dirs():
        if os.path.basename(d).startswith("usb") and _attr(d, "authorized_default") == "0":
            reasons.append(L(f"{os.path.basename(d)}: authorized_default=0 (los dispositivos nuevos no se autorizan).",
                             f"{os.path.basename(d)}: authorized_default=0 (new devices are not authorized)."))
    unauth = [os.path.basename(d) for d in _usb_dirs() if ":" not in os.path.basename(d) and _attr(d, "authorized") == "0"]
    if unauth:
        reasons.append(L("Dispositivos sin autorizar: ", "Unauthorized devices: ") + ", ".join(unauth))
    return {"storage": not reasons, "write_protected": None, "reasons": reasons, "managed": False}


def _linux_enable():
    out = []
    conf = os.path.join(MODPROBE_DIR, OUR_CONF)
    if os.path.exists(conf):
        os.remove(conf)
        out.append((True, L(f"Eliminado {conf}.", f"Removed {conf}.")))
    others = [b for b in _linux_blockers() if b != OUR_CONF]
    if others:
        out.append((False, L("Otros archivos bloquean usb-storage y deben editarse a mano: ", "Other files block usb-storage and must be edited manually: ")
                    + ", ".join(f"{MODPROBE_DIR}/{b}" for b in others)))
    for d in _usb_dirs():
        name = os.path.basename(d)
        if name.startswith("usb") and _attr(d, "authorized_default") == "0":
            _write(os.path.join(d, "authorized_default"), "1")
            out.append((True, f"{name}: authorized_default=1"))
        if ":" not in name and _attr(d, "authorized") == "0":
            _write(os.path.join(d, "authorized"), "1")
            out.append((True, L(f"Dispositivo {name} autorizado.", f"Device {name} authorized.")))
    rc, txt = run_cmd(["modprobe", "usb_storage"])
    out.append((rc == 0 or not others, L("Módulo usb_storage cargado.", "usb_storage module loaded.") if rc == 0
                else L("No se pudo cargar usb_storage con modprobe: ", "Could not load usb_storage with modprobe: ") + txt.strip()[:120]))
    return out


def _write(path, text):
    with open(path, "w") as f:
        f.write(text)


def _linux_disable():
    conf = os.path.join(MODPROBE_DIR, OUR_CONF)
    _write(conf, "# Creado por Cybersecurity Tool: bloquea el almacenamiento USB\nblacklist usb-storage\ninstall usb-storage /bin/false\n")
    out = [(True, L(f"Creado {conf}.", f"Created {conf}."))]
    rc, txt = run_cmd(["modprobe", "-r", "usb_storage"])
    out.append((True, L("Módulo descargado.", "Module unloaded.") if rc == 0 else
                L("El módulo está en uso: el bloqueo se aplicará tras desconectar la memoria o reiniciar.", "Module in use: the block applies after unplugging the drive or rebooting.")))
    return out


# ═══ API común ═══════════════════════════════════════════════════════════════
def usb_state():
    """{'storage': True/False/None, 'write_protected': True/False/None, 'reasons': [...], 'managed': bool}"""
    try:
        if IS_WIN:
            return _win_state()
        if IS_LINUX:
            return _linux_state()
    except Exception as e:  # noqa: BLE001
        return {"storage": None, "write_protected": None, "reasons": [f"{type(e).__name__}: {e}"], "managed": False}
    return {"storage": None, "write_protected": None, "managed": False,
            "reasons": [L("macOS no permite cambiar esto desde una aplicación: revisa Ajustes del Sistema → Privacidad y seguridad → «Permitir accesorios».",
                          "macOS does not allow apps to change this: see System Settings → Privacy & Security → “Allow accessories”.")]}


def set_usb_storage(enable):
    """Habilita o bloquea el almacenamiento USB. Devuelve [(ok, mensaje)]; lanza PermissionError sin administrador."""
    if IS_WIN:
        return _win_enable() if enable else _win_disable()
    if IS_LINUX:
        return _linux_enable() if enable else _linux_disable()
    raise NotImplementedError(L("No disponible en este sistema operativo.", "Not available on this operating system."))


def _pretty_class(code):
    return CLASS_NAMES.get(code.lower(), L("Otro", "Other") if code else "—")


def _linux_devices():
    rows, ports = [], 0
    for d in _usb_dirs():
        name = os.path.basename(d)
        if ":" in name:
            continue
        vid, pid = _attr(d, "idVendor"), _attr(d, "idProduct")
        if not vid:
            continue
        dclass = _attr(d, "bDeviceClass")
        ifaces = sorted({_attr(os.path.join(d, e), "bInterfaceClass") for e in os.listdir(d) if e.startswith(name + ":")})
        classes = ifaces if dclass in ("00", "") else [dclass]
        kind = ", ".join(_pretty_class(c) for c in classes if c) or "—"
        title = " ".join(x for x in (_attr(d, "manufacturer"), _attr(d, "product")) if x) or name
        if name.startswith("usb"):
            n = int(_attr(d, "maxchild") or 0)
            ports += n
            rows.append((L(f"Controlador / hub raíz ({name})", f"Root hub ({name})"), f"{vid}:{pid}", L(f"{n} puertos", f"{n} ports"),
                         L("Autorizado", "Authorized") if _attr(d, "authorized") != "0" else L("BLOQUEADO", "BLOCKED"), name))
        else:
            auth = _attr(d, "authorized") != "0"
            rows.append((title, f"{vid}:{pid}", kind, L("Autorizado", "Authorized") if auth else L("BLOQUEADO", "BLOCKED"), name))
    return rows, ports


def _win_devices():
    rc, out = ps("Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match '^(USB|USBSTOR)\\\\' } | "
                 "Select-Object FriendlyName,Class,Status,InstanceId,Problem | ConvertTo-Json -Compress", 40)
    rows = []
    try:
        data = json.loads(out) if out.strip() else []
    except ValueError:
        return rows
    if isinstance(data, dict):
        data = [data]
    for d in data:
        iid = d.get("InstanceId", "") or ""
        m = re.search(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", iid, re.I)
        problem = str(d.get("Problem") or "")
        state = L("Correcto", "OK") if d.get("Status") == "OK" else (L("BLOQUEADO/Error: ", "BLOCKED/Error: ") + problem.replace("CM_PROB_", ""))
        rows.append((d.get("FriendlyName") or iid, f"{m.group(1)}:{m.group(2)}".lower() if m else "—", d.get("Class") or "—", state, iid[:60]))
    return rows


def _mac_devices():
    rc, out = run_cmd(["system_profiler", "SPUSBDataType", "-json"], 30)
    rows = []

    def walk(items):
        for it in items:
            if "vendor_id" in it or "product_id" in it:
                rows.append((it.get("_name", "?"), f"{str(it.get('vendor_id', '')).split()[0]}:{it.get('product_id', '')}", "USB",
                             L("Conectado", "Connected"), it.get("serial_num", "")))
            walk(it.get("_items", []))
    try:
        walk(json.loads(out).get("SPUSBDataType", []))
    except ValueError:
        pass
    return rows


def list_usb_devices():
    """Devuelve (filas, nº de puertos conocido o None). Fila: (nombre, VID:PID, tipo, estado, detalle)."""
    try:
        if IS_LINUX:
            return _linux_devices()
        if IS_WIN:
            return _win_devices(), None
        if IS_MAC:
            return _mac_devices(), None
    except Exception:  # noqa: BLE001
        pass
    return [], None


def removable_drives():
    """Unidades extraíbles montadas: (dispositivo, punto de montaje, sistema de archivos, total, libre, modo)."""
    out = []
    if not psutil:
        return out
    for p in psutil.disk_partitions(all=False):
        opts = set(p.opts.lower().replace(";", ",").split(","))
        if IS_WIN:
            removable = "removable" in opts
        elif IS_MAC:
            removable = p.mountpoint.startswith("/Volumes/")
        else:
            dev = os.path.basename(p.device)
            parent = re.sub(r"p?\d+$", "", dev) if not dev.startswith("sr") else dev
            removable = (_read(os.path.join(SYSFS, "block", parent, "removable")) or "").strip() == "1" or p.mountpoint.startswith(("/media/", "/run/media/"))
        if not removable:
            continue
        try:
            u = shutil.disk_usage(p.mountpoint)
            total, free = u.total, u.free
        except OSError:
            total = free = 0
        out.append((p.device, p.mountpoint, p.fstype, total, free, L("solo lectura", "read-only") if "ro" in opts else L("lectura/escritura", "read/write")))
    return out


# ═══ Copia verificada ════════════════════════════════════════════════════════
def _collect(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            base = os.path.dirname(p.rstrip("/\\"))
            for dp, _, fns in os.walk(p):
                for fn in fns:
                    full = os.path.join(dp, fn)
                    files.append((full, os.path.relpath(full, base)))
        elif os.path.isfile(p):
            files.append((p, os.path.basename(p)))
    return files


def _unique(path):
    if not os.path.exists(path):
        return path
    stem, ext = os.path.splitext(path)
    n = 1
    while os.path.exists(f"{stem} ({n}){ext}"):
        n += 1
    return f"{stem} ({n}){ext}"


def copy_verified(paths, dest_dir, progress, cancelled):
    """Copia archivos/carpetas a dest_dir comprobando el SHA-256 de lo escrito. Devuelve [(archivo, tamaño, ok, detalle)]."""
    files = _collect(paths)
    total = sum(os.path.getsize(f) for f, _ in files) or 1
    free = shutil.disk_usage(dest_dir).free
    if total > free:
        raise RuntimeError(L(f"No hay espacio suficiente en la memoria (faltan {(total - free) / 1e6:,.1f} MB).",
                             f"Not enough space on the drive ({(total - free) / 1e6:,.1f} MB short)."))
    done, results = 0, []
    for src, rel in files:
        if cancelled():
            break
        dst = _unique(os.path.join(dest_dir, rel))
        size = os.path.getsize(src)
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            h = hashlib.sha256()
            with open(src, "rb") as fi, open(dst, "wb") as fo:
                while chunk := fi.read(1 << 20):
                    fo.write(chunk)
                    h.update(chunk)
                    done += len(chunk)
                    progress(done, total)
                    if cancelled():
                        raise RuntimeError(L("Cancelado", "Cancelled"))
                fo.flush()
                os.fsync(fo.fileno())
            h2 = hashlib.sha256()
            with open(dst, "rb") as f:
                while chunk := f.read(1 << 20):
                    h2.update(chunk)
            ok = h.hexdigest() == h2.hexdigest()
            results.append((rel, size, ok, L("Verificado (SHA-256)", "Verified (SHA-256)") if ok else L("¡La copia no coincide!", "Copy mismatch!")))
        except (OSError, RuntimeError) as e:
            results.append((rel, size, False, str(e)))
            if isinstance(e, RuntimeError):
                break
    if hasattr(os, "sync"):
        os.sync()
    return results
