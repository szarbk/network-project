import json
import struct

MAX_PAYLOAD = 1_048_576  # 1 MiB


def recv_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data.extend(chunk)
    return bytes(data)


def recv_message(sock):
    header = recv_exact(sock, 4)
    length = struct.unpack("!I", header)[0]
    if not (0 < length <= MAX_PAYLOAD):
        raise ValueError("Invalid frame length")
    payload = recv_exact(sock, length)
    message = json.loads(payload.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("Expected a JSON object")
    return message


def send_message(sock, message):
    if not isinstance(message, dict):
        raise ValueError("Expected a JSON object")
    payload = json.dumps(
        message,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if not (0 < len(payload) <= MAX_PAYLOAD):
        raise ValueError("Invalid frame length")
    sock.sendall(struct.pack("!I", len(payload)) + payload)
