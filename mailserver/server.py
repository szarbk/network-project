import json
import logging
import os
import socket
import threading

from dns_client import DNSClient, DNSNotFound, DNSTempError
from protocol import recv_message, send_message
from storage import Storage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

DOMAIN = os.environ.get("DOMAIN", "a.test").strip().lower()
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "2525"))
DB_PATH = os.environ.get("DB_PATH", f"data/{DOMAIN}.db")
ACCOUNTS = os.environ.get("ACCOUNTS", "")
NAME_SERVER = os.environ.get("NAME_SERVER", "10.0.0.5").strip()
DNS_PORT = int(os.environ.get("DNS_PORT", "53"))

storage = Storage(DB_PATH)
dns_client = DNSClient(NAME_SERVER, DNS_PORT)


def seed_accounts():
    if not ACCOUNTS.strip():
        return
    for pair in ACCOUNTS.split(","):
        pair = pair.strip()
        if ":" not in pair:
            continue
        user, password = pair.split(":", 1)
        user = user.strip().lower()
        if user and password:
            if storage.register_user(user, password):
                logging.info("Seeded account %s@%s", user, DOMAIN)


def is_nonempty_str(val):
    return isinstance(val, str) and len(val.strip()) > 0


def relay_to_remote(msg_id, sender_addr, to_addr, rcpt_domain, subject, body, attachments):
    try:
        dest_ip = dns_client.resolve_mail_server(rcpt_domain)
    except DNSNotFound as exc:
        return 550, str(exc)
    except DNSTempError as exc:
        return 451, str(exc)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10.0)
    try:
        sock.connect((dest_ip, 2525))
        send_message(sock, {"type": "HELLO", "domain": DOMAIN})
        hello_resp = recv_message(sock)
        if hello_resp.get("code") != 200:
            return 451, hello_resp.get("message", "Remote HELLO failed")

        send_message(sock, {
            "type": "RELAY",
            "msg_id": msg_id,
            "from": sender_addr,
            "to": to_addr,
            "subject": subject,
            "body": body,
            "attachments": attachments,
        })
        relay_resp = recv_message(sock)
        code = relay_resp.get("code")
        if code == 250:
            return 200, "Delivered"
        return code if isinstance(code, int) else 451, relay_resp.get("message", "Relay failed")
    except (ConnectionError, socket.timeout, OSError, ValueError, json.JSONDecodeError) as exc:
        return 451, f"Relay error: {exc}"
    finally:
        sock.close()


def handle_client(conn, addr):
    logging.info("Connection from %s", addr)
    user = None
    hello_domain = None
    try:
        while True:
            try:
                msg = recv_message(conn)
            except ConnectionError:
                break
            except (ValueError, json.JSONDecodeError) as exc:
                logging.warning("Bad frame from %s: %s", addr, exc)
                try:
                    send_message(conn, {"type": "ERROR", "code": 400, "message": str(exc)})
                except OSError:
                    pass
                break

            cmd = msg.get("type")
            if not isinstance(cmd, str) or cmd != cmd.upper():
                send_message(conn, {"type": "ERROR", "code": 400, "message": "Invalid type"})
                continue

            if cmd == "QUIT":
                send_message(conn, {"type": "QUIT", "code": 200})
                break

            if cmd == "HELLO":
                if user is not None or hello_domain is not None:
                    send_message(conn, {"type": "HELLO", "code": 403, "message": "Not allowed"})
                    continue
                dom = msg.get("domain")
                if not is_nonempty_str(dom):
                    send_message(conn, {"type": "HELLO", "code": 400, "message": "Invalid domain"})
                    continue
                hello_domain = dom.strip().lower()
                logging.info("HELLO from %s", hello_domain)
                send_message(conn, {"type": "HELLO", "code": 200})
                continue

            if cmd == "RELAY":
                if hello_domain is None or user is not None:
                    send_message(conn, {"type": "RELAY", "code": 403, "message": "HELLO required"})
                    continue
                msg_id = msg.get("msg_id")
                from_addr = msg.get("from")
                to_addr = msg.get("to")
                subject = msg.get("subject")
                body = msg.get("body")
                attachments = msg.get("attachments", [])
                if (
                    not is_nonempty_str(msg_id)
                    or not is_nonempty_str(from_addr)
                    or "@" not in from_addr
                    or not is_nonempty_str(to_addr)
                    or "@" not in to_addr
                    or not isinstance(subject, str)
                    or not isinstance(body, str)
                    or not isinstance(attachments, list)
                ):
                    send_message(conn, {"type": "RELAY", "code": 400, "message": "Invalid RELAY fields"})
                    continue
                _, from_domain = from_addr.strip().lower().split("@", 1)
                if from_domain != hello_domain:
                    send_message(conn, {"type": "RELAY", "code": 403, "msg_id": msg_id, "message": "Domain mismatch"})
                    continue
                rcpt_user, rcpt_domain = to_addr.strip().lower().split("@", 1)
                if rcpt_domain != DOMAIN:
                    send_message(conn, {"type": "RELAY", "code": 550, "msg_id": msg_id, "message": "Unknown domain"})
                    continue
                if not storage.user_exists(rcpt_user):
                    send_message(conn, {"type": "RELAY", "code": 550, "msg_id": msg_id, "message": "Recipient not found"})
                    continue
                status = storage.store_message(msg_id, rcpt_user, from_addr.strip().lower(), f"{rcpt_user}@{rcpt_domain}", subject, body, attachments)
                if status == "conflict":
                    send_message(conn, {"type": "RELAY", "code": 409, "msg_id": msg_id, "message": "msg_id conflict"})
                else:
                    logging.info("RELAY %s - (%s)", from_addr, to_addr, status)
                    send_message(conn, {"type": "RELAY", "code": 250, "msg_id": msg_id})
                continue

            if cmd == "REGISTER":
                if user is not None or hello_domain is not None:
                    send_message(conn, {"type": "REGISTER", "code": 403, "message": "Not allowed"})
                    continue
                u = msg.get("user")
                p = msg.get("password")
                if not is_nonempty_str(u) or not is_nonempty_str(p) or "@" in u:
                    send_message(conn, {"type": "REGISTER", "code": 400, "message": "Invalid user or password"})
                    continue
                u = u.strip().lower()
                if storage.register_user(u, p):
                    logging.info("REGISTER %s@%s ok", u, DOMAIN)
                    send_message(conn, {"type": "REGISTER", "code": 200})
                else:
                    send_message(conn, {"type": "REGISTER", "code": 409, "message": "User already exists"})
                continue

            if cmd == "LOGIN":
                if user is not None or hello_domain is not None:
                    send_message(conn, {"type": "LOGIN", "code": 403, "message": "Already logged in"})
                    continue
                u = msg.get("user")
                p = msg.get("password")
                if not is_nonempty_str(u) or not is_nonempty_str(p):
                    send_message(conn, {"type": "LOGIN", "code": 400, "message": "Invalid credentials format"})
                    continue
                u = u.strip().lower()
                if storage.verify_user(u, p):
                    user = u
                    logging.info("LOGIN %s@%s ok", u, DOMAIN)
                    send_message(conn, {"type": "LOGIN", "code": 200})
                else:
                    send_message(conn, {"type": "LOGIN", "code": 401, "message": "Invalid credentials"})
                continue

            if cmd == "SEND":
                if user is None:
                    send_message(conn, {"type": "SEND", "code": 403, "message": "Login required"})
                    continue
                msg_id = msg.get("msg_id")
                to_addr = msg.get("to")
                subject = msg.get("subject")
                body = msg.get("body")
                attachments = msg.get("attachments", [])
                if (
                    not is_nonempty_str(msg_id)
                    or not is_nonempty_str(to_addr)
                    or "@" not in to_addr
                    or not isinstance(subject, str)
                    or not isinstance(body, str)
                    or not isinstance(attachments, list)
                ):
                    send_message(conn, {"type": "SEND", "code": 400, "message": "Invalid SEND fields"})
                    continue
                rcpt_user, rcpt_domain = to_addr.strip().lower().split("@", 1)
                sender_addr = f"{user}@{DOMAIN}"
                if rcpt_domain != DOMAIN:
                    code, reason = relay_to_remote(msg_id, sender_addr, f"{rcpt_user}@{rcpt_domain}", rcpt_domain, subject, body, attachments)
                    logging.info("SEND(relay) %s - code=%d (%s)", sender_addr, to_addr, code, reason)
                    resp = {"type": "SEND", "code": code, "msg_id": msg_id}
                    if code != 200:
                        resp["message"] = reason
                    send_message(conn, resp)
                    continue
                if not storage.user_exists(rcpt_user):
                    send_message(conn, {"type": "SEND", "code": 550, "msg_id": msg_id, "message": "Recipient not found"})
                    continue
                status = storage.store_message(msg_id, rcpt_user, sender_addr, f"{rcpt_user}@{rcpt_domain}", subject, body, attachments)
                if status == "conflict":
                    send_message(conn, {"type": "SEND", "code": 409, "msg_id": msg_id, "message": "msg_id conflict"})
                else:
                    logging.info("SEND %s - (%s)", sender_addr, to_addr, status)
                    send_message(conn, {"type": "SEND", "code": 200, "msg_id": msg_id})
                continue

            if cmd == "LIST":
                if user is None:
                    send_message(conn, {"type": "LIST", "code": 403, "message": "Login required"})
                    continue
                msgs = storage.list_messages(user)
                send_message(conn, {"type": "LIST", "code": 200, "messages": msgs})
                continue

            if cmd == "FETCH":
                if user is None:
                    send_message(conn, {"type": "FETCH", "code": 403, "message": "Login required"})
                    continue
                msg_id = msg.get("msg_id")
                if not is_nonempty_str(msg_id):
                    send_message(conn, {"type": "FETCH", "code": 400, "message": "Invalid msg_id"})
                    continue
                mail = storage.fetch_message(user, msg_id)
                if mail is None:
                    send_message(conn, {"type": "FETCH", "code": 404, "message": "Message not found"})
                else:
                    send_message(conn, {"type": "FETCH", "code": 200, "mail": mail})
                continue

            if cmd == "DELETE":
                if user is None:
                    send_message(conn, {"type": "DELETE", "code": 403, "message": "Login required"})
                    continue
                msg_id = msg.get("msg_id")
                if not is_nonempty_str(msg_id):
                    send_message(conn, {"type": "DELETE", "code": 400, "message": "Invalid msg_id"})
                    continue
                if storage.delete_message(user, msg_id):
                    send_message(conn, {"type": "DELETE", "code": 200})
                else:
                    send_message(conn, {"type": "DELETE", "code": 404, "message": "Message not found"})
                continue

            send_message(conn, {"type": "ERROR", "code": 400, "message": "Unknown command"})
    except OSError as exc:
        logging.warning("Socket error with %s: %s", addr, exc)
    finally:
        conn.close()
        logging.info("Disconnected %s", addr)


def main():
    seed_accounts()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(32)
    logging.info("Mailserver for %s listening on %s:%d (DNS=%s:%d)", DOMAIN, HOST, PORT, NAME_SERVER, DNS_PORT)
    try:
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        logging.info("Shutting down")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
