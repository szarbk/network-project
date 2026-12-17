import random
import socket
import struct
import threading
import time

TYPE_A = 1
TYPE_MX = 15
CLASS_IN = 1


class DNSError(Exception):
    pass


class DNSNotFound(DNSError):
    pass


class DNSTempError(DNSError):
    pass


def encode_name(name):
    name = name.strip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    for part in name.split("."):
        b = part.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def decode_name(data, offset):
    labels = []
    jumped = False
    orig_next = offset
    while offset < len(data):
        length = data[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            return ".".join(labels), orig_next
        if (length & 0xC0) == 0xC0:
            if not jumped:
                orig_next = offset + 2
            ptr = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            offset = ptr
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="ignore"))
        offset += length
    raise ValueError("Truncated DNS name")


class DNSClient:
    def __init__(self, server_ip, port=53):
        self.server_ip = server_ip
        self.port = port
        self.cache = {}
        self.lock = threading.Lock()

    def _query(self, domain, qtype):
        key = (domain.rstrip(".").lower(), qtype)
        now = time.monotonic()
        with self.lock:
            entry = self.cache.get(key)
            if entry and entry[1] > now:
                return entry[0]

        tid = random.randint(0, 65535)
        header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
        question = encode_name(key[0]) + struct.pack("!HH", qtype, CLASS_IN)
        packet = header + question

        resp = None
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(1.0)
        try:
            for _ in range(4):  # 1 initial + 3 retries
                try:
                    sock.sendto(packet, (self.server_ip, self.port))
                    data, _ = sock.recvfrom(512)
                    if len(data) >= 12 and struct.unpack("!H", data[:2])[0] == tid:
                        resp = data
                        break
                except (socket.timeout, OSError):
                    continue
        finally:
            sock.close()

        if resp is None:
            raise DNSTempError("Name server did not respond")

        flags, qdcount, ancount = struct.unpack("!HHH", resp[2:8])
        rcode = flags & 0x000F
        if rcode == 3:
            raise DNSNotFound(f"Domain {key[0]} not found")
        if rcode != 0:
            raise DNSTempError(f"DNS error rcode={rcode}")

        offset = 12
        for _ in range(qdcount):
            _, offset = decode_name(resp, offset)
            offset += 4

        results = []
        min_ttl = None
        for _ in range(ancount):
            _, offset = decode_name(resp, offset)
            rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", resp[offset:offset + 10])
            offset += 10
            rdata = resp[offset:offset + rdlength]
            offset += rdlength
            if rclass != CLASS_IN or rtype != qtype:
                continue
            if rtype == TYPE_A and rdlength == 4:
                results.append(socket.inet_ntoa(rdata))
                min_ttl = ttl if min_ttl is None else min(min_ttl, ttl)
            elif rtype == TYPE_MX and rdlength >= 3:
                pref = struct.unpack("!H", rdata[:2])[0]
                exchange, _ = decode_name(resp, offset - rdlength + 2)
                results.append((pref, exchange.rstrip(".").lower()))
                min_ttl = ttl if min_ttl is None else min(min_ttl, ttl)

        if not results:
            raise DNSNotFound(f"No matching DNS records for {key[0]}")

        if min_ttl and min_ttl > 0:
            with self.lock:
                self.cache[key] = (results, time.monotonic() + min_ttl)
        return results

    def resolve_mail_server(self, domain):
        mx_records = self._query(domain, TYPE_MX)
        mx_records.sort(key=lambda x: x[0])
        host = mx_records[0][1]
        a_records = self._query(host, TYPE_A)
        return a_records[0]
