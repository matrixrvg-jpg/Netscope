"""FastAPI REST and WebSocket server exposing live Netscope traffic data."""

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import socket
import threading
from typing import Any

from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
import psutil

from netscope.models import (
    CaptureStartRequest,
    CaptureStatus,
    InterfaceInfo,
    PacketRecord,
    ResetResponse,
    TrafficStats,
)
from netscope.sniffer import PacketSniffer
from netscope.store import TrafficStore


def list_network_interfaces() -> list[InterfaceInfo]:
    """Return available network interfaces with link state and IPv4/IPv6 addresses."""
    addrs_by_iface = psutil.net_if_addrs()
    stats_by_iface = psutil.net_if_stats()
    interfaces: list[InterfaceInfo] = []

    for name in sorted(addrs_by_iface):
        ip_addresses = [
            addr.address
            for addr in addrs_by_iface[name]
            if addr.family in (socket.AF_INET, socket.AF_INET6)
        ]
        iface_stat = stats_by_iface.get(name)
        interfaces.append(
            InterfaceInfo(
                name=name,
                is_up=bool(iface_stat.isup) if iface_stat else False,
                addresses=ip_addresses,
            )
        )
    return interfaces


class CaptureManager:
    """Coordinates TrafficStore and PacketSniffer lifecycle safely across requests."""

    def __init__(
        self,
        store: TrafficStore,
        iface: str | None = None,
        bpf_filter: str | None = "ip or ip6",
        sniffer_cls: type[PacketSniffer] = PacketSniffer,
    ) -> None:
        self.store = store
        self._sniffer_cls = sniffer_cls
        self._lock = threading.Lock()
        self.sniffer = sniffer_cls(store=store, iface=iface, bpf_filter=bpf_filter)

    def status(self) -> CaptureStatus:
        with self._lock:
            return self._build_status(self.sniffer)

    def start(
        self,
        iface: str | None = None,
        bpf_filter: str | None = "ip or ip6",
        *,
        update_iface: bool = False,
        update_filter: bool = False,
    ) -> CaptureStatus:
        with self._lock:
            target_iface = iface if update_iface else self.sniffer.iface
            target_filter = bpf_filter if update_filter else self.sniffer.bpf_filter
            config_changed = (
                target_iface != self.sniffer.iface
                or target_filter != self.sniffer.bpf_filter
            )

            if config_changed:
                self.sniffer.stop()
                self.sniffer = self._sniffer_cls(
                    store=self.store,
                    iface=target_iface,
                    bpf_filter=target_filter,
                )

            self.sniffer.start()
            return self._build_status(self.sniffer)

    def stop(self) -> CaptureStatus:
        with self._lock:
            self.sniffer.stop()
            return self._build_status(self.sniffer)

    def live_snapshot(self, top_n: int = 10, packet_limit: int = 20) -> dict[str, Any]:
        """Build a JSON-ready payload for WebSocket subscribers."""
        return {
            "status": self.status().model_dump(mode="json"),
            "stats": self.store.get_stats(top_n=top_n).model_dump(mode="json"),
            "recent_packets": [
                pkt.model_dump(mode="json")
                for pkt in self.store.get_recent_packets(limit=packet_limit)
            ],
        }

    @staticmethod
    def _build_status(sniffer: PacketSniffer) -> CaptureStatus:
        return CaptureStatus(
            is_running=sniffer.is_running,
            iface=sniffer.iface,
            bpf_filter=sniffer.bpf_filter,
            last_error=sniffer.last_error,
        )


def create_app(
    *,
    auto_start: bool = True,
    max_recent: int = 500,
    iface: str | None = None,
    bpf_filter: str | None = "ip or ip6",
    sniffer_cls: type[PacketSniffer] = PacketSniffer,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    store = TrafficStore(max_recent=max_recent)
    manager = CaptureManager(
        store=store,
        iface=iface,
        bpf_filter=bpf_filter,
        sniffer_cls=sniffer_cls,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if auto_start:
            manager.start()
        try:
            yield
        finally:
            manager.stop()

    application = FastAPI(
        title="Netscope",
        description="Live packet capture and traffic statistics API",
        lifespan=lifespan,
    )
    application.state.manager = manager

    static_dir = Path(__file__).resolve().parent / "static"
    application.mount("/static", StaticFiles(directory=static_dir), name="static")

    @application.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(static_dir / "index.html")

    @application.get("/status", response_model=CaptureStatus)
    def get_status() -> CaptureStatus:
        return manager.status()

    @application.get("/interfaces", response_model=list[InterfaceInfo])
    def get_interfaces() -> list[InterfaceInfo]:
        return list_network_interfaces()

    @application.get("/stats", response_model=TrafficStats)
    def get_stats(
        top_n: int = Query(default=10, ge=1, le=100),
    ) -> TrafficStats:
        return manager.store.get_stats(top_n=top_n)

    @application.get("/packets", response_model=list[PacketRecord])
    def get_packets(
        limit: int = Query(default=50, ge=1, le=500),
        protocol: str | None = None,
        ip: str | None = None,
    ) -> list[PacketRecord]:
        return manager.store.get_recent_packets(limit=limit, protocol=protocol, ip=ip)

    @application.get("/dns", response_model=list[PacketRecord])
    def get_dns(
        limit: int = Query(default=50, ge=1, le=500),
    ) -> list[PacketRecord]:
        return manager.store.get_recent_dns(limit=limit)

    @application.get("/tls", response_model=list[PacketRecord])
    def get_tls(
        limit: int = Query(default=50, ge=1, le=500),
    ) -> list[PacketRecord]:
        return manager.store.get_recent_tls(limit=limit)

    @application.post("/capture/start", response_model=CaptureStatus)
    def start_capture(body: CaptureStartRequest | None = None) -> CaptureStatus:
        if body is None:
            return manager.start()
        return manager.start(
            iface=body.iface,
            bpf_filter=body.bpf_filter,
            update_iface="iface" in body.model_fields_set,
            update_filter="bpf_filter" in body.model_fields_set,
        )

    @application.post("/capture/stop", response_model=CaptureStatus)
    def stop_capture() -> CaptureStatus:
        return manager.stop()

    @application.post("/reset", response_model=ResetResponse)
    def reset_stats() -> ResetResponse:
        manager.store.reset()
        return ResetResponse()

    @application.websocket("/ws")
    async def live_stream(
        websocket: WebSocket,
        interval: float = Query(default=1.0, ge=0.2, le=10.0),
        top_n: int = Query(default=10, ge=1, le=100),
        packet_limit: int = Query(default=20, ge=1, le=200),
    ) -> None:
        await websocket.accept()
        try:
            while True:
                await websocket.send_json(
                    manager.live_snapshot(top_n=top_n, packet_limit=packet_limit)
                )
                try:
                    await asyncio.wait_for(websocket.receive_text(), timeout=interval)
                except asyncio.TimeoutError:
                    pass
        except WebSocketDisconnect:
            return

    return application


app = create_app()
