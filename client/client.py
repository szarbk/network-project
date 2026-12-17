import json
import os
import socket
import struct
import sys
import uuid

MAX_PAYLOAD = 1_048_576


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
    payload = json.dumps(
        message,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if not (0 < len(payload) <= MAX_PAYLOAD):
        raise ValueError("Invalid frame length")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SERVER_HOST", "127.0.0.1")
    port = int(sys.argv[2]) if len(sys.argv) > 2 else int(os.environ.get("SERVER_PORT", "2525"))

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)
    try:
        sock.connect((host, port))
    except OSError as exc:
        print(f"Connection failed: {exc}")
        return

    print(f"Connected to {host}:{port}")
    print("Commands: register, login, send, list, fetch, delete, quit")
    last_failed = None
    prompt = chr(62) + " "

    try:
        while True:
            cmd = input(prompt).strip().lower()
            if not cmd:
                continue
            if cmd == "register":
                user = input("user: ").strip()
                pw = input("password: ")
                send_message(sock, {"type": "REGISTER", "user": user, "password": pw})
                print(recv_message(sock))
            elif cmd == "login":
                user = input("user: ").strip()
                pw = input("password: ")
                send_message(sock, {"type": "LOGIN", "user": user, "password": pw})
                print(recv_message(sock))
            elif cmd == "send":
                to = input("to: ").strip()
                subject = input("subject: ")
                body = input("body: ")
                if last_failed and last_failed["to"] == to and last_failed["subject"] == subject and last_failed["body"] == body:
                    msg_id = last_failed["msg_id"]
                else:
                    msg_id = str(uuid.uuid4())
                send_message(sock, {
                    "type": "SEND",
                    "msg_id": msg_id,
                    "to": to,
                    "subject": subject,
                    "body": body,
                    "attachments": [],
                })
                resp = recv_message(sock)
                print(resp)
                if resp.get("code") == 451:
                    last_failed = {"msg_id": msg_id, "to": to, "subject": subject, "body": body}
                else:
                    last_failed = None
            elif cmd == "list":
                send_message(sock, {"type": "LIST"})
                print(recv_message(sock))
            elif cmd == "fetch":
                msg_id = input("msg_id: ").strip()
                send_message(sock, {"type": "FETCH", "msg_id": msg_id})
                print(recv_message(sock))
            elif cmd == "delete":
                msg_id = input("msg_id: ").strip()
                send_message(sock, {"type": "DELETE", "msg_id": msg_id})
                print(recv_message(sock))
            elif cmd == "quit":
                send_message(sock, {"type": "QUIT"})
                print(recv_message(sock))
                break
            else:
                print("Unknown command")
    except (ConnectionError, socket.timeout, OSError) as exc:
        print(f"Error: {exc}")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
