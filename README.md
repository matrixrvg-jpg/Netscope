# Netscope

A lightweight, real-time network traffic monitor built with **Scapy**, **FastAPI**, **WebSockets**, and **Pydantic**.

Netscope captures live IPv4/IPv6 packets on your network interfaces, extracts human-readable metadata (IPs, ports, protocols, inferred services, packet sizes, and DNS queries), aggregates traffic statistics in a thread-safe bounded memory store, and streams everything to a live dark-mode web dashboard.

## Features

- **Background Packet Capture:** Non-blocking Scapy `AsyncSniffer` with automatic fallback when `libpcap` is unavailable for the default IP filter.
- **Protocol & Service Dissection:** Classifies `TCP`, `UDP`, `ICMP`, `ICMPv6`, infers common services (`HTTP`, `HTTPS`, `DNS`, `SSH`, `PostgreSQL`, `MySQL`, `Redis`, etc.), extracts queried domain names from DNS requests (`qr == 0`), and parses plaintext **TLS SNI** hostnames from HTTPS `ClientHello` handshakes (including segmented first TCP frames).
- **Bounded Thread-Safe Store:** Fixed-capacity ring buffers (`deque`) keep memory bounded while lifetime counters track packets/sec, total bytes, top talkers, and top queried domains.
- **FastAPI + WebSocket Backend:** REST endpoints for stats, packet queries, interface discovery (`psutil`), and capture controls, plus a `WS /ws` live feed.
- **Zero-Build Live Dashboard:** Responsive HTML/CSS/JS UI featuring a real-time 60-second throughput canvas chart, interactive top-talker/domain filters, UI pause toggle, and packet inspector.

## Architecture

```text
[Network Interface]
        │  raw L2 frames (Scapy AsyncSniffer)
        ▼
netscope/sniffer.py    ──► Background capture & lifecycle management
        │
        ▼
netscope/dissector.py  ──► IPv4/IPv6, TCP/UDP/ICMP, service & DNS parsing
        │  PacketRecord (netscope/models.py)
        ▼
netscope/store.py      ──► Thread-safe ring buffers & lifetime counters
        │
        ▼
netscope/api.py        ──► FastAPI REST + WebSocket server + static dashboard
```

## Project Structure

```text
Netscope/
├── netscope/
│   ├── api.py              # FastAPI app, REST endpoints, WebSocket stream
│   ├── dissector.py        # Scapy packet -> PacketRecord parser
│   ├── models.py           # Pydantic data models
│   ├── sniffer.py          # Background AsyncSniffer wrapper
│   ├── store.py            # Thread-safe TrafficStore
│   └── static/
│       ├── index.html      # Live dashboard UI
│       ├── styles.css      # Dashboard styling
│       └── app.js          # WebSocket client, canvas chart, filters
├── tests/
│   ├── test_dissector_and_store.py
│   └── test_sniffer_and_api.py
├── .github/workflows/tests.yml
├── requirements.txt
└── README.md
```

## Quickstart

### 1. Create a virtual environment and install dependencies

```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

### 2. Run the server

Raw packet capture on Linux requires elevated privileges (`sudo` or `CAP_NET_RAW`):

```bash
sudo ./venv/bin/uvicorn netscope.api:app --host 127.0.0.1 --port 8000
```

Then open **http://127.0.0.1:8000** for the live dashboard, or **http://127.0.0.1:8000/docs** for the interactive OpenAPI docs.

> **Note on BPF filters:** Netscope captures without needing `libpcap` by falling back to Python-level IP filtering if `libpcap` is missing. To enable custom kernel BPF filters (such as `tcp port 443`), install `libpcap-dev` (`sudo apt install libpcap-dev` on Ubuntu/Debian).

## API Reference

| Method & Path | Description |
| :--- | :--- |
| `GET /` | Live web dashboard |
| `GET /status` | Current sniffer state (`is_running`, `iface`, `bpf_filter`, `last_error`) |
| `GET /interfaces` | Available network interfaces with link state and IP addresses |
| `GET /stats` | Aggregated traffic statistics (`top_n` query parameter) |
| `GET /packets` | Recent captured packets (`limit`, `protocol`, `ip` filters) |
| `GET /dns` | Recent DNS queries (`limit` query parameter) |
| `GET /tls` | Recent TLS `ClientHello` packets with extracted SNI (`limit` query parameter) |
| `POST /capture/start` | Start or reconfigure capture (`iface`, `bpf_filter`) |
| `POST /capture/stop` | Stop background packet capture |
| `POST /reset` | Clear buffered packets and reset counters |
| `WS /ws` | Live JSON stream (`status`, `stats`, `recent_packets`) |

## Running Tests

The test suite mocks `AsyncSniffer` and runs FastAPI over ASGI in-process, so all tests run without `sudo` or live network traffic:

```bash
./venv/bin/python -m unittest discover -s tests -v
```
