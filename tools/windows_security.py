"""Bridge existing protected Windows state without sending secrets to a shell."""

import ctypes as ct
from ctypes import wintypes as win
from pathlib import Path
import re
import subprocess
import sys


def require_windows():
    if sys.platform != "win32":
        raise ValueError("This operation requires Windows Credential Manager or DPAPI.")


class Blob(ct.Structure):
    _fields_ = [("size", win.DWORD), ("data", ct.POINTER(ct.c_ubyte))]


class Credential(ct.Structure):
    _fields_ = [
        ("flags", win.DWORD), ("type", win.DWORD),
        ("target", win.LPWSTR), ("comment", win.LPWSTR), ("updated", win.FILETIME),
        ("size", win.DWORD), ("data", ct.POINTER(ct.c_ubyte)),
        ("persist", win.DWORD), ("attributes_count", win.DWORD), ("attributes", ct.c_void_p),
        ("alias", win.LPWSTR), ("username", win.LPWSTR),
    ]


def credential(target, username):
    require_windows()
    lib = ct.WinDLL("Advapi32", use_last_error=True)
    lib.CredReadW.argtypes = (win.LPCWSTR, win.DWORD, win.DWORD, ct.POINTER(ct.POINTER(Credential)))
    lib.CredReadW.restype = win.BOOL
    lib.CredFree.argtypes = (ct.c_void_p,)
    lib.CredFree.restype = None
    ref = ct.POINTER(Credential)()
    if not lib.CredReadW(target, 1, 0, ct.byref(ref)):
        raise ValueError("The pinned Windows credential is unavailable.")
    try:
        value = ref.contents
        if value.type != 1 or value.username != username or not value.data or not 15 <= value.size <= 4096:
            raise ValueError("Unexpected Windows credential metadata.")
        raw = ct.string_at(value.data, value.size)
    finally:
        lib.CredFree(ref)
    try:
        unicode_blob = len(raw) % 2 == 0 and raw[1::2].count(0) >= len(raw) / 4
        result = raw.decode("utf-16-le" if unicode_blob else "utf-8").rstrip("\0").strip()
    except UnicodeError:
        raise ValueError("Unexpected Windows credential encoding.") from None
    if not re.fullmatch(r"[^\s\x00]{15,2048}", result):
        raise ValueError("Unexpected Windows credential format.")
    return result


def dpapi(value, *, protect=False):
    require_windows()
    crypt = ct.WinDLL("Crypt32", use_last_error=True)
    local = ct.WinDLL("Kernel32", use_last_error=True)
    local.LocalFree.argtypes = (ct.c_void_p,)
    local.LocalFree.restype = ct.c_void_p
    output = Blob()
    pinned = (ct.c_ubyte * len(value)).from_buffer_copy(value)
    blob = Blob(len(value), pinned)
    method = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    method.argtypes = (
        ct.POINTER(Blob), ct.c_void_p, ct.c_void_p,
        ct.c_void_p, ct.c_void_p, win.DWORD, ct.POINTER(Blob),
    )
    method.restype = win.BOOL
    try:
        if not method(ct.byref(blob), None, None, None, None, 1, ct.byref(output)):
            raise ValueError("DPAPI could not process the current user's protected data.")
        return ct.string_at(output.data, output.size)
    finally:
        ct.memset(pinned, 0, len(value))
        if output.data:
            if not protect:
                ct.memset(output.data, 0, output.size)
            local.LocalFree(output.data)


def private_directory(path: Path, *, existing=False):
    """Create a private workspace before writing any protected material."""
    if not existing:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("Private directory must not be a link.")
    if sys.platform != "win32":
        if path.stat().st_mode & 0o077:
            raise ValueError("Private directory must have mode 0700.")
        return path
    import csv

    account = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True,
        text=True, check=True,
    ).stdout.strip()
    row = next(csv.reader([account]))
    sid = row[1]
    if not re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", sid):
        raise ValueError("Cannot verify the current Windows user SID.")
    if not existing:
        subprocess.run(
            ["icacls", path, "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F",
             "/remove:g", "*S-1-5-18", "*S-1-5-32-544", "*S-1-3-4"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
        )
    # An existing directory may have explicit entries. Inspect its DACL before use.
    advapi = ct.WinDLL("Advapi32", use_last_error=True)
    local = ct.WinDLL("Kernel32", use_last_error=True)
    local.LocalFree.argtypes = (ct.c_void_p,)
    advapi.GetNamedSecurityInfoW.argtypes = (
        win.LPCWSTR, win.DWORD, win.DWORD, ct.c_void_p, ct.c_void_p,
        ct.c_void_p, ct.c_void_p, ct.POINTER(ct.c_void_p),
    )
    advapi.GetNamedSecurityInfoW.restype = win.DWORD
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = (
        ct.c_void_p, win.DWORD, win.DWORD, ct.POINTER(win.LPWSTR), ct.c_void_p,
    )
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = win.BOOL
    descriptor = ct.c_void_p()
    sddl = win.LPWSTR()
    try:
        if advapi.GetNamedSecurityInfoW(str(path), 1, 4, None, None, None, None, ct.byref(descriptor)):
            raise ValueError("Cannot inspect the private directory ACL.")
        if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 4, ct.byref(sddl), None):
            raise ValueError("Cannot decode the private directory ACL.")
        if not re.fullmatch(rf"D:P[^()]*(?:\(A;[^;]*;[^;]*;;;{re.escape(sid)}\))+", sddl.value):
            raise ValueError("The private directory ACL grants access beyond the current user.")
    finally:
        if sddl:
            local.LocalFree(sddl)
        if descriptor:
            local.LocalFree(descriptor)
    return path
