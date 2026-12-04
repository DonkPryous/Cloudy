"""Read-only Windows host routing and signature checks for official VPN clients."""

import ctypes as ct
from ctypes import wintypes as win
from ipaddress import ip_address, IPv4Address, IPv6Address
import re
from uuid import UUID

from tools.qualification.wss import quiet
from tools.windows_security import require_windows


class Address(ct.Structure):
    _fields_ = [("pointer", ct.c_void_p), ("length", ct.c_int)]


class AddressNode(ct.Structure):
    pass


AddressNode._fields_ = [
    ("alignment", ct.c_uint64), ("next", ct.POINTER(AddressNode)), ("address", Address),
]


class Adapter(ct.Structure):
    pass


Adapter._fields_ = [
    ("index_or_alignment", ct.c_uint64), ("next", ct.POINTER(Adapter)),
    ("adapter_name", ct.c_char_p), ("unicast", ct.POINTER(AddressNode)),
    ("anycast", ct.c_void_p), ("multicast", ct.c_void_p), ("dns_server", ct.POINTER(AddressNode)),
    ("dns_suffix", win.LPWSTR), ("description", win.LPWSTR), ("friendly_name", win.LPWSTR),
    ("physical_address", ct.c_ubyte * 8), ("physical_address_length", win.ULONG),
    ("flags", win.ULONG), ("mtu", win.ULONG), ("interface_type", win.ULONG), ("oper_status", ct.c_int),
]


def adapters(*, include_ipv6=False):
    require_windows()
    library = ct.WinDLL("iphlpapi")
    call = library.GetAdaptersAddresses
    call.argtypes = (win.ULONG, win.ULONG, ct.c_void_p, ct.c_void_p, ct.POINTER(win.ULONG))
    call.restype = win.ULONG
    size = win.ULONG(16384)
    for _ in range(3):
        if size.value > 4 * 1024 * 1024:
            raise ValueError("Windows adapter enumeration exceeded its limit.")
        buffer = ct.create_string_buffer(size.value)
        result = call(0 if include_ipv6 else 2, 0, None, buffer, ct.byref(size))
        if not result:
            break
        if result != 111:
            raise ValueError("Could not enumerate Windows network adapters.")
    else:
        raise ValueError("Windows adapter list kept changing.")
    cursor = ct.cast(buffer, ct.POINTER(Adapter))
    while cursor:
        adapter = cursor.contents
        yield {
            "index": adapter.index_or_alignment >> 32, "name": adapter.friendly_name or "",
            "description": adapter.description or "", "addresses": list(addresses(adapter.unicast)),
            "up": adapter.oper_status == 1, "dns": tuple(addresses(adapter.dns_server)),
            "dns_suffix": adapter.dns_suffix or "",
        }
        cursor = adapter.next


def addresses(node):
    while node:
        address = node.contents.address
        if address.pointer and address.length >= 8:
            raw = ct.string_at(address.pointer, min(address.length, 28))
            family = int.from_bytes(raw[:2], "little")
            if family == 2:
                yield str(IPv4Address(raw[4:8]))
            elif family == 23 and len(raw) >= 24:
                yield str(IPv6Address(raw[8:24]))
        node = node.contents.next


def effective_dns(interfaces):
    # A disconnected TAP adapter can keep its previous DHCP DNS lease.
    return tuple(sorted((item["index"], item["dns"], item["dns_suffix"])
                        for item in interfaces if item["up"] and (item["dns"] or item["dns_suffix"])))


def best_interface(address):
    require_windows()
    library = ct.WinDLL("iphlpapi")
    parsed = ip_address(address)
    if parsed.version == 6:
        call = library.GetBestInterfaceEx
        call.argtypes = (ct.c_void_p, ct.POINTER(win.DWORD))
        call.restype = win.DWORD
        sockaddr = ct.create_string_buffer(28)
        ct.memmove(sockaddr, b"\x17\x00" + b"\x00" * 6 + parsed.packed, 24)
        result = win.DWORD()
        status = call(sockaddr, ct.byref(result))
        if status in (1168, 1231, 1232):
            return None
        if status:
            raise ValueError("Could not verify the selected IPv6 route.")
        return result.value
    call = library.GetBestInterface
    call.argtypes = (win.DWORD, ct.POINTER(win.DWORD))
    call.restype = win.DWORD
    result = win.DWORD()
    destination = int.from_bytes(parsed.packed, "little")
    if call(destination, ct.byref(result)):
        raise ValueError("The selected endpoint has no IPv4 route.")
    return result.value


def routes():
    data = quiet(["route.exe", "print", "-4"]).stdout.decode("utf-8", errors="replace")
    rows = []
    for line in data.splitlines():
        match = re.match(r"\s+(\d+(?:\.\d+){3})\s+(\d+(?:\.\d+){3})\s+(\S+)\s+(\d+(?:\.\d+){3})\s+(\d+)\s*$", line)
        if match:
            rows.append(tuple(match.groups()))
    if not rows:
        raise ValueError("Windows route snapshot did not contain active routes.")
    return tuple(sorted(rows))


class TrustFile(ct.Structure):
    _fields_ = [("size", win.DWORD), ("path", win.LPCWSTR),
                ("handle", win.HANDLE), ("subject", ct.c_void_p)]


class TrustData(ct.Structure):
    _fields_ = [
        ("size", win.DWORD), ("policy", ct.c_void_p), ("sip", ct.c_void_p),
        ("ui", win.DWORD), ("revocation", win.DWORD), ("choice", win.DWORD),
        ("file", ct.POINTER(TrustFile)), ("state_action", win.DWORD), ("state", win.HANDLE),
        ("url", win.LPCWSTR), ("flags", win.DWORD), ("context", win.DWORD),
        ("settings", ct.c_void_p),
    ]


class ProviderCert(ct.Structure):
    _fields_ = [("size", win.DWORD), ("certificate", ct.c_void_p)]


def signature(path, publisher):
    require_windows()
    if not path.is_file():
        return False
    trust = ct.WinDLL("Wintrust")
    crypt = ct.WinDLL("Crypt32")
    trust.WinVerifyTrust.argtypes = (win.HWND, ct.c_void_p, ct.POINTER(TrustData))
    trust.WinVerifyTrust.restype = win.LONG
    trust.WTHelperProvDataFromStateData.argtypes = (win.HANDLE,)
    trust.WTHelperProvDataFromStateData.restype = ct.c_void_p
    trust.WTHelperGetProvSignerFromChain.argtypes = (ct.c_void_p, win.DWORD, win.BOOL, win.DWORD)
    trust.WTHelperGetProvSignerFromChain.restype = ct.c_void_p
    trust.WTHelperGetProvCertFromChain.argtypes = (ct.c_void_p, win.DWORD)
    trust.WTHelperGetProvCertFromChain.restype = ct.POINTER(ProviderCert)
    crypt.CertGetNameStringW.argtypes = (ct.c_void_p, win.DWORD, win.DWORD, ct.c_void_p, win.LPWSTR, win.DWORD)
    crypt.CertGetNameStringW.restype = win.DWORD
    guid = (ct.c_ubyte * 16).from_buffer_copy(UUID("00AAC56B-CD44-11D0-8CC2-00C04FC295EE").bytes_le)
    info = TrustFile(ct.sizeof(TrustFile), str(path.resolve()), None, None)
    # No UI; use the local trust store and cached certificate material.
    data = TrustData(ct.sizeof(TrustData), None, None, 2, 0, 1, ct.pointer(info), 1, None,
                     None, 0x00001000, 0, None)
    try:
        if trust.WinVerifyTrust(None, ct.byref(guid), ct.byref(data)) != 0 or not data.state:
            return False
        provider = trust.WTHelperProvDataFromStateData(data.state)
        signer = trust.WTHelperGetProvSignerFromChain(provider, 0, False, 0) if provider else None
        cert = trust.WTHelperGetProvCertFromChain(signer, 0) if signer else None
        if not cert or not cert.contents.certificate:
            return False
        name = ct.create_unicode_buffer(1024)
        if not crypt.CertGetNameStringW(cert.contents.certificate, 4, 0, None, name, len(name)):
            return False
        return name.value.rstrip(".").casefold() == publisher.rstrip(".").casefold()
    finally:
        data.state_action = 2
        if data.state:
            trust.WinVerifyTrust(None, ct.byref(guid), ct.byref(data))
