"""Bounded SOCKS5 and DNS checks for Cloudy's own proxy tests."""

import secrets
import socket
import struct
from ipaddress import ip_address


def exact(connection, size):
    chunks = bytearray()
    while len(chunks) < size:
        piece = connection.recv(size - len(chunks))
        if not piece:
            raise EOFError("SOCKS peer closed.")
        chunks.extend(piece)
    return bytes(chunks)


def address(host, port):
    try:
        ip = ip_address(host)
    except ValueError:
        label = host.encode("idna")
        if not 0 < len(label) <= 255:
            raise ValueError("Invalid SOCKS host.") from None
        return bytes((3, len(label))) + label + struct.pack("!H", port)
    return bytes((1 if ip.version == 4 else 4,)) + ip.packed + struct.pack("!H", port)


def open_socks(port):
    connection = socket.create_connection(("127.0.0.1", port), 8)
    try:
        connection.sendall(b"\x05\x01\x00")
        if exact(connection, 2) != b"\x05\x00":
            raise ValueError("SOCKS helper refused negotiation.")
    except BaseException:
        connection.close()
        raise
    return connection


def refused(port, host, target_port):
    with open_socks(port) as connection:
        connection.sendall(b"\x05\x01\x00" + address(host, target_port))
        try:
            reply = exact(connection, 3)
        except EOFError:
            return "closed"
        except TimeoutError:
            return "timeout"
        if reply[0] != 5 or reply[2] != 0:
            return "invalid"
        return "connected" if not reply[1] else f"reply:{reply[1]}"


def dns_request(name, qtype=1, qclass=1):
    labels = b"".join(bytes((len(label),)) + label.encode("ascii") for label in name.split("."))
    return secrets.token_bytes(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\0" + struct.pack("!HH", qtype, qclass)


def dns_answer(port, query):
    with open_socks(port) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        control.sendall(b"\x05\x03\x00" + address("0.0.0.0", 0))
        if exact(control, 4) != b"\x05\x00\x00\x01":
            raise ValueError("SOCKS helper refused IPv4 UDP association.")
        peer = socket.inet_ntoa(exact(control, 4))
        relay_port, = struct.unpack("!H", exact(control, 2))
        if peer == "0.0.0.0":
            peer = "127.0.0.1"
        if not ip_address(peer).is_loopback:
            raise ValueError("SOCKS relay did not return a loopback address.")
        udp.connect((peer, relay_port))
        udp.settimeout(6)
        frame = b"\0\0\0" + address("1.1.1.1", 53) + query
        for _ in range(3):
            udp.send(frame)
            try:
                response = udp.recv(65535)
            except TimeoutError:
                continue
            if len(response) < 14 or response[:3] != b"\0\0\0":
                continue
            offset = {1: 10, 4: 22}.get(response[3])
            if offset is not None and response[offset:offset + 2] == query[:2]:
                return response[offset:]
    raise ValueError("No matching SOCKS UDP response.")
