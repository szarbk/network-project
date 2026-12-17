# MiniMail

TCP/UDP Mail System with custom DNS Name Server, SQLite persistence, and Docker Compose.

## Services
- `nameserver`: `10.0.0.5:53/udp` (RFC 1035 A/MX records from `zones.txt`)
- `mail-a` (`a.test`): `10.0.0.2:2525` (host port `2525`)
- `mail-b` (`b.test`): `10.0.0.3:2525` (host port `2526`)
- `reference` (`c.test`): `10.0.0.4:2525` (host port `2527`)

## Run
```cmd
docker compose up --build -d
docker compose ps
```

## CLI Client
```cmd
python client/client.py 127.0.0.1 2525
python client/client.py 127.0.0.1 2526
```
