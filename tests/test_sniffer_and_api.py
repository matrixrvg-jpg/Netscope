"""Unit and ASGI integration tests for PacketSniffer and the FastAPI server."""

import asyncio
import json
from typing import Any
import unittest
from unittest.mock import patch

from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from netscope.api import create_app
from netscope.dissector import dissect_packet
from netscope.sniffer import PacketSniffer
from netscope.store import TrafficStore


class _MockAsyncSniffer:
    """In-memory replacement for scapy.sendrecv.AsyncSniffer in unit tests."""

    def __init__(self, *, fail_with: Exception | None = None, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.fail_with = fail_with
        self.running = False
        self.thread = None
        self.exception: Exception | None = None
        self.stop_called_with: bool | None = None

    def start(self) -> None:
        if self.fail_with is not None:
            self.exception = self.fail_with
            # Scapy's AsyncSniffer._run sets running=True before failing.
            self.running = True
            return
        self.running = True
        cb = self.kwargs.get("started_callback")
        if cb:
            cb()

    def stop(self, join: bool = True) -> None:
        if self.exception is not None:
            raise self.exception
        self.stop_called_with = join
        self.running = False


class _FakePacketSniffer:
    """Test double for PacketSniffer used in API tests."""

    def __init__(
        self,
        store: TrafficStore,
        iface: str | None = None,
        bpf_filter: str | None = "ip or ip6",
    ) -> None:
        self.store = store
        self.iface = iface
        self.bpf_filter = bpf_filter
        self.is_running = False
        self.last_error: str | None = None

    def start(self, wait_timeout: float = 1.0) -> bool:
        self.is_running = True
        self.last_error = None
        return True

    def stop(self) -> None:
        self.is_running = False


async def _asgi_http_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: str = "",
    body: dict[str, Any] | None = None,
    parse_json: bool = True,
) -> tuple[int, Any]:
    """Invoke a FastAPI ASGI app with a single HTTP request in-process."""
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    headers = []
    if body is not None:
        headers.append((b"content-type", b"application/json"))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": headers,
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }

    request_sent = False
    response_done = asyncio.Event()
    status_code = 500
    response_chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal request_sent
        if not request_sent:
            request_sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        await response_done.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
        elif message["type"] == "http.response.body":
            response_chunks.append(message.get("body", b""))
            if not message.get("more_body", False):
                response_done.set()

    await app(scope, receive, send)
    payload = b"".join(response_chunks)
    if not payload:
        return status_code, None
    text = payload.decode("utf-8")
    return status_code, json.loads(text) if parse_json else text


async def _asgi_ws_read_one(app: Any, path: str = "/ws") -> dict[str, Any]:
    """Connect to the ASGI WebSocket endpoint, read one JSON frame, and disconnect."""
    scope = {
        "type": "websocket",
        "asgi": {"version": "3.0"},
        "scheme": "ws",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"interval=0.2",
        "headers": [],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }

    messages_to_app: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    await messages_to_app.put({"type": "websocket.connect"})
    received_payload: dict[str, Any] | None = None

    async def receive() -> dict[str, Any]:
        return await messages_to_app.get()

    async def send(message: dict[str, Any]) -> None:
        nonlocal received_payload
        if message["type"] == "websocket.send" and received_payload is None:
            received_payload = json.loads(message["text"])
            await messages_to_app.put({"type": "websocket.disconnect", "code": 1000})

    await app(scope, receive, send)
    assert received_payload is not None
    return received_payload


class TestPacketSniffer(unittest.TestCase):
    def test_start_stop_and_packet_handling(self) -> None:
        store = TrafficStore(max_recent=10)
        created: list[_MockAsyncSniffer] = []

        def factory(**kwargs: Any) -> _MockAsyncSniffer:
            inst = _MockAsyncSniffer(**kwargs)
            created.append(inst)
            return inst

        with patch("netscope.sniffer.AsyncSniffer", side_effect=factory):
            sniffer = PacketSniffer(store, iface="eth0", bpf_filter="ip or ip6")
            self.assertTrue(sniffer.start(wait_timeout=0.1))
            self.assertTrue(sniffer.is_running)
            self.assertIsNone(sniffer.last_error)
            self.assertEqual(created[0].kwargs["iface"], "eth0")
            self.assertEqual(created[0].kwargs["filter"], "ip or ip6")

            # Feed a valid IP packet and an ARP packet through the prn callback.
            prn = created[0].kwargs["prn"]
            prn(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=443))
            prn(Ether() / ARP())

            stats = store.get_stats()
            self.assertEqual(stats.total_packets, 1)
            self.assertEqual(stats.service_counts, {"HTTPS": 1})

            sniffer.stop()
            self.assertFalse(sniffer.is_running)
            self.assertTrue(created[0].stop_called_with)

    def test_start_captures_permission_error(self) -> None:
        store = TrafficStore(max_recent=10)

        def failing_factory(**kwargs: Any) -> _MockAsyncSniffer:
            return _MockAsyncSniffer(
                fail_with=PermissionError("Operation not permitted"),
                **kwargs,
            )

        with patch("netscope.sniffer.AsyncSniffer", side_effect=failing_factory):
            sniffer = PacketSniffer(store)
            self.assertFalse(sniffer.start(wait_timeout=0.05))
            self.assertFalse(sniffer.is_running)
            self.assertIn("PermissionError", sniffer.last_error or "")
            sniffer.stop()
            self.assertFalse(sniffer.is_running)

    def test_default_filter_falls_back_when_libpcap_missing(self) -> None:
        store = TrafficStore(max_recent=10)
        calls: list[dict[str, Any]] = []

        def factory(**kwargs: Any) -> _MockAsyncSniffer:
            calls.append(kwargs)
            if "filter" in kwargs:
                return _MockAsyncSniffer(
                    fail_with=Scapy_Exception(
                        "Cannot set filter: libpcap is not available. Cannot compile filter !"
                    ),
                    **kwargs,
                )
            return _MockAsyncSniffer(**kwargs)

        with patch("netscope.sniffer.AsyncSniffer", side_effect=factory):
            sniffer = PacketSniffer(store)
            self.assertTrue(sniffer.start(wait_timeout=0.05))
            self.assertTrue(sniffer.is_running)
            self.assertIsNone(sniffer.last_error)
            self.assertIsNone(sniffer.bpf_filter)
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0].get("filter"), "ip or ip6")
            self.assertNotIn("filter", calls[1])
            sniffer.stop()


class TestAPI(unittest.TestCase):
    def _seed_packets(self, store: TrafficStore) -> None:
        sni_host = b"docs.example.org"
        sni_entry = b"\x00" + len(sni_host).to_bytes(2, "big") + sni_host
        sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
        sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
        hello_body = (
            b"\x03\x03"
            + b"\x00" * 32
            + b"\x00"
            + b"\x00\x02\x13\x01"
            + b"\x01\x00"
            + len(sni_ext).to_bytes(2, "big")
            + sni_ext
        )
        handshake = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
        tls_payload = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake

        tcp_pkt = dissect_packet(
            IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=50000, dport=443)
            / Raw(tls_payload)
        )
        dns_pkt = dissect_packet(
            IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=51000, dport=53)
            / DNS(qr=0, qd=DNSQR(qname="example.com."))
        )
        assert tcp_pkt is not None and dns_pkt is not None
        store.record(tcp_pkt)
        store.record(dns_pkt)

    def test_rest_endpoints_and_capture_controls(self) -> None:
        app = create_app(auto_start=False, sniffer_cls=_FakePacketSniffer)
        self._seed_packets(app.state.manager.store)

        status_code, status = asyncio.run(_asgi_http_request(app, "GET", "/status"))
        self.assertEqual(status_code, 200)
        self.assertFalse(status["is_running"])

        status_code, ifaces = asyncio.run(_asgi_http_request(app, "GET", "/interfaces"))
        self.assertEqual(status_code, 200)
        self.assertIsInstance(ifaces, list)
        self.assertGreater(len(ifaces), 0)

        status_code, stats = asyncio.run(_asgi_http_request(app, "GET", "/stats"))
        self.assertEqual(status_code, 200)
        self.assertEqual(stats["total_packets"], 2)
        self.assertEqual(stats["service_counts"]["HTTPS"], 1)
        self.assertEqual(stats["service_counts"]["DNS"], 1)

        status_code, tcp_only = asyncio.run(
            _asgi_http_request(app, "GET", "/packets", query="protocol=TCP")
        )
        self.assertEqual(status_code, 200)
        self.assertEqual(len(tcp_only), 1)
        self.assertEqual(tcp_only[0]["protocol"], "TCP")

        status_code, dns_only = asyncio.run(_asgi_http_request(app, "GET", "/dns"))
        self.assertEqual(status_code, 200)
        self.assertEqual(len(dns_only), 1)
        self.assertEqual(dns_only[0]["dns_query"], "example.com")

        status_code, tls_only = asyncio.run(_asgi_http_request(app, "GET", "/tls"))
        self.assertEqual(status_code, 200)
        self.assertEqual(len(tls_only), 1)
        self.assertEqual(tls_only[0]["tls_sni"], "docs.example.org")

        domain_names = {d["domain"] for d in stats["top_domains"]}
        self.assertEqual(domain_names, {"example.com", "docs.example.org"})

        status_code, started = asyncio.run(
            _asgi_http_request(
                app,
                "POST",
                "/capture/start",
                body={"iface": "lo", "bpf_filter": None},
            )
        )
        self.assertEqual(status_code, 200)
        self.assertTrue(started["is_running"])
        self.assertEqual(started["iface"], "lo")
        self.assertIsNone(started["bpf_filter"])

        status_code, stopped = asyncio.run(_asgi_http_request(app, "POST", "/capture/stop"))
        self.assertEqual(status_code, 200)
        self.assertFalse(stopped["is_running"])

        status_code, reset_res = asyncio.run(_asgi_http_request(app, "POST", "/reset"))
        self.assertEqual(status_code, 200)
        self.assertEqual(reset_res, {"status": "ok"})

        status_code, stats_after = asyncio.run(_asgi_http_request(app, "GET", "/stats"))
        self.assertEqual(status_code, 200)
        self.assertEqual(stats_after["total_packets"], 0)

        status_code, tls_after = asyncio.run(_asgi_http_request(app, "GET", "/tls"))
        self.assertEqual(status_code, 200)
        self.assertEqual(tls_after, [])

    def test_websocket_live_snapshot(self) -> None:
        app = create_app(auto_start=False, sniffer_cls=_FakePacketSniffer)
        self._seed_packets(app.state.manager.store)

        snapshot = asyncio.run(_asgi_ws_read_one(app))
        self.assertIn("status", snapshot)
        self.assertIn("stats", snapshot)
        self.assertIn("recent_packets", snapshot)
        self.assertEqual(snapshot["stats"]["total_packets"], 2)
        self.assertEqual(len(snapshot["recent_packets"]), 2)

    def test_dashboard_and_static_assets(self) -> None:
        app = create_app(auto_start=False, sniffer_cls=_FakePacketSniffer)

        status_code, html = asyncio.run(
            _asgi_http_request(app, "GET", "/", parse_json=False)
        )
        self.assertEqual(status_code, 200)
        self.assertIn("Netscope", html)
        self.assertIn("/static/app.js", html)

        status_code, css = asyncio.run(
            _asgi_http_request(app, "GET", "/static/styles.css", parse_json=False)
        )
        self.assertEqual(status_code, 200)
        self.assertIn("--accent", css)

        status_code, js = asyncio.run(
            _asgi_http_request(app, "GET", "/static/app.js", parse_json=False)
        )
        self.assertEqual(status_code, 200)
        self.assertIn("connectWebSocket", js)


if __name__ == "__main__":
    unittest.main()
