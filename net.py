# net.py - Sending and receiving whole messages over TCP (shared by client, server and MITM demo).
# Each message = 4-byte length + JSON body, so the receiver knows exactly how much to read.

import json
import struct


def send_msg(sock, obj):
    data = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_exact(sock, n):
    # TCP may deliver data in pieces: keep reading until n bytes have arrived
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data += chunk
    return data


def recv_msg(sock):
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    return json.loads(recv_exact(sock, length).decode("utf-8"))
