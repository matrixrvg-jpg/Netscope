"""Background Scapy packet sniffer wired to TrafficStore."""

import threading
from typing import Any

from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer

from netscope.dissector import dissect_packet
from netscope.store import TrafficStore
                                                                       

class PacketSniffer:
    """Manages a non-blocking Scapy AsyncSniffer feeding a TrafficStore."""

    def __init__(
        self,
        store: TrafficStore,
        iface: str | None = None,
        bpf_filter: str | None = "ip or ip6",
    ) -> None:
        self._store = store
        self._iface = iface
        self._bpf_filter = bpf_filter
        self._sniffer: AsyncSniffer | None = None
        self._last_error: str | None = None
        self._lock = threading.Lock()

    @property
    def iface(self) -> str | None:
        return self._iface

    @property
    def bpf_filter(self) -> str | None:
        return self._bpf_filter

    @staticmethod
    def _is_sniffer_active(sniffer: AsyncSniffer | None) -> bool:
        if sniffer is None or not sniffer.running or sniffer.exception is not None:
            return False
        if sniffer.thread is not None and not sniffer.thread.is_alive():
            return False
        return True

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._is_sniffer_active(self._sniffer)

    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error

    def _handle_packet(self, pkt: Packet) -> None:
        record = dissect_packet(pkt)
        if record is not None:
            self._store.record(record)

    def _start_async_sniffer(self, bpf_filter: str | None, wait_timeout: float) -> tuple[AsyncSniffer, bool]:
        started_event = threading.Event()
        kwargs: dict[str, Any] = {
            "prn": self._handle_packet,
            "store": False,
            "quiet": True,
            "started_callback": started_event.set,
        }
        if self._iface:
            kwargs["iface"] = self._iface
        if bpf_filter:
            kwargs["filter"] = bpf_filter

        sniffer = AsyncSniffer(**kwargs)
        with self._lock:
            self._sniffer = sniffer
        sniffer.start()

        # Wait briefly so socket permission/interface errors surface immediately.
        started_event.wait(timeout=wait_timeout)
        if sniffer.thread and not started_event.is_set():
            sniffer.thread.join(timeout=0.2)

        return sniffer, self._is_sniffer_active(sniffer)

    def start(self, wait_timeout: float = 1.0) -> bool:
        """Start background sniffing. Returns True if running, False on startup error."""
        with self._lock:
            if self._is_sniffer_active(self._sniffer):
                return True
            self._last_error = None
            target_filter = self._bpf_filter

        sniffer, active = self._start_async_sniffer(target_filter, wait_timeout)

        # If default "ip or ip6" filter fails due to missing libpcap, fall back to
        # capturing without a kernel BPF filter (dissector.py still drops non-IP frames).
        if (
            not active
            and target_filter == "ip or ip6"
            and sniffer.exception is not None
            and "libpcap" in str(sniffer.exception).lower()
        ):
            with self._lock:
                self._bpf_filter = None
            sniffer, active = self._start_async_sniffer(None, wait_timeout)

        with self._lock:
            if sniffer.exception is not None:
                self._last_error = f"{type(sniffer.exception).__name__}: {sniffer.exception}"
                return False
            return active

    def stop(self) -> None:
        """Stop background sniffing cleanly if currently active."""
        with self._lock:
            sniffer = self._sniffer
        if self._is_sniffer_active(sniffer):
            assert sniffer is not None
            sniffer.stop(join=True)
            if sniffer.exception is not None:
                with self._lock:
                    self._last_error = f"{type(sniffer.exception).__name__}: {sniffer.exception}"
