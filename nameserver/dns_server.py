import logging
import os
import socket
import struct

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "53"))
ZONE_FILE = os.environ.get("ZONE_FILE", "zones.txt")

TYPE_A = 1
TYPE_MX = 15
CLASS_IN = 1

TYPE_NAMES = {TYPE_A: "A", TYPE_MX: "MX"}


def load_zone(path):
    records = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            name, kind, ttl, *value = line.split()
            key = (name.rstrip(".").lower(), kind.upper())
            records.setdefault(key, []).append({
                "ttl": int(ttl),
                "value": value,
            })
    return records


def encode_name(name):
    name = name.strip(".")
    if not name:
        return b"\x00"
    parts = name.split(".")
    out = bytearray()
    for part in parts:
        b = part.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def decode_name(data, offset):
    labels = []
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return ".".join(labels), offset + 1
        if (length & 0xC0) == 0xC0:
            ptr = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            suffix, _ = decode_name(data, ptr)
            labels.append(suffix)
            return ".".join(labels), offset + 2
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="ignore"))
        offset += length
    raise ValueError("Truncated DNS name")


def build_response(query, records):
    if len(query) < 12:
        return None
    tid, flags, qdcount = struct.unpack("!HHH", query[:6])
    if qdcount < 1:
        return None

    try:
        qname, next_off = decode_name(query, 12)
    except ValueError:
        return None
    if next_off + 4 > len(query):
        return None

    qtype, qclass = struct.unpack("!HH", query[next_off:next_off + 4])
    question = query[12:next_off + 4]

    lookup_name = qname.rstrip(".").lower()
    type_str = TYPE_NAMES.get(qtype)

    answers = b""
    ancount = 0
    domain_exists = any(name == lookup_name for (name, _) in records.keys())

    if qclass == CLASS_IN and type_str:
        matched = records.get((lookup_name, type_str), [])
        for rec in matched:
            ttl = rec["ttl"]
            val = rec["value"]
            if qtype == TYPE_A and len(val) == 1:
                rdata = socket.inet_aton(val[0])
                answers += encode_name(lookup_name) + struct.pack("!HHIH", TYPE_A, CLASS_IN, ttl, len(rdata)) + rdata
                ancount += 1
            elif qtype == TYPE_MX and len(val) == 2:
                pref = int(val[0])
                exchange = val[1].rstrip(".").lower()
                rdata = struct.pack("!H", pref) + encode_name(exchange)
                answers += encode_name(lookup_name) + struct.pack("!HHIH", TYPE_MX, CLASS_IN, ttl, len(rdata)) + rdata
                ancount += 1

    rd = flags & 0x0100
    rcode = 0 if domain_exists else 3  # 0=NOERROR, 3=NXDOMAIN
    resp_flags = 0x8000 | 0x0400 | rd | rcode  # QR=1, AA=1
    header = struct.pack("!HHHHHH", tid, resp_flags, 1, ancount, 0, 0)
    return header + question + answers


def main():
    records = load_zone(ZONE_FILE)
    logging.info("Loaded %d zone keys from %s", len(records), ZONE_FILE)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, PORT))
    logging.info("Name server listening on %s:%d/udp", HOST, PORT)
    try:
        while True:
            data, addr = sock.recvfrom(512)
            resp = build_response(data, records)
            if resp:
                sock.sendto(resp, addr)
    except KeyboardInterrupt:
        logging.info("Shutting down")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
