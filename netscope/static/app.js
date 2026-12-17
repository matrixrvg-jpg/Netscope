(() => {
  "use strict";

  const state = {
    paused: false,
    latestSnapshot: null,
    selectedPacket: null,
    historyBps: new Array(60).fill(0),
    prevBytes: null,
    prevTimeMs: null,
    currentBps: 0,
    ws: null,
    reconnectTimer: null,
  };

  const els = {
    captureBadge: document.getElementById("capture-badge"),
    captureBadgeText: document.getElementById("capture-badge-text"),
    wsBadge: document.getElementById("ws-badge"),
    wsBadgeText: document.getElementById("ws-badge-text"),
    ifaceSelect: document.getElementById("iface-select"),
    bpfInput: document.getElementById("bpf-input"),
    btnStart: document.getElementById("btn-start"),
    btnStop: document.getElementById("btn-stop"),
    btnPause: document.getElementById("btn-pause"),
    btnReset: document.getElementById("btn-reset"),
    errorBanner: document.getElementById("error-banner"),
    errorMsg: document.getElementById("error-msg"),
    errorHint: document.getElementById("error-hint"),
    kpiPps: document.getElementById("kpi-pps"),
    kpiBps: document.getElementById("kpi-bps"),
    kpiPackets: document.getElementById("kpi-packets"),
    kpiBuffer: document.getElementById("kpi-buffer"),
    kpiBytes: document.getElementById("kpi-bytes"),
    kpiDomainsCount: document.getElementById("kpi-domains-count"),
    kpiUptime: document.getElementById("kpi-uptime"),
    kpiIfaceActive: document.getElementById("kpi-iface-active"),
    chartPeak: document.getElementById("chart-peak"),
    canvas: document.getElementById("throughput-canvas"),
    protocolList: document.getElementById("protocol-list"),
    serviceList: document.getElementById("service-list"),
    talkersList: document.getElementById("talkers-list"),
    domainsList: document.getElementById("domains-list"),
    filterProto: document.getElementById("filter-proto"),
    filterIp: document.getElementById("filter-ip"),
    btnClearFilters: document.getElementById("btn-clear-filters"),
    packetCountMeta: document.getElementById("packet-count-meta"),
    packetTbody: document.getElementById("packet-tbody"),
    inspector: document.getElementById("inspector"),
    inspectorGrid: document.getElementById("inspector-grid"),
    btnCloseInspector: document.getElementById("btn-close-inspector"),
    btnFilterSrc: document.getElementById("btn-filter-src"),
    btnFilterDst: document.getElementById("btn-filter-dst"),
  };

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const val = bytes / Math.pow(1024, i);
    return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[i]}`;
  }

  function formatDuration(seconds) {
    const s = Math.max(0, Math.floor(seconds || 0));
    const hrs = Math.floor(s / 3600);
    const mins = Math.floor((s % 3600) / 60);
    const secs = s % 60;
    if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
    if (mins > 0) return `${mins}m ${secs}s`;
    return `${secs}s`;
  }

  function formatTime(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "-";
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function formatRelative(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    const diff = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    return `${Math.floor(diff / 3600)}h ago`;
  }

  function formatEndpoint(ip, port) {
    if (port === null || port === undefined) return ip;
    return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function renderEmpty(node, text) {
    clearNode(node);
    const div = document.createElement("div");
    div.className = "empty-state";
    div.textContent = text;
    node.appendChild(div);
  }

  function setWsState(connected) {
    els.wsBadge.className = `badge ${connected ? "ws-live" : "ws-offline"}`;
    els.wsBadgeText.textContent = connected ? "WS Live" : "Reconnecting";
  }

  function renderStatus(status) {
    if (!status) return;
    if (status.is_running) {
      els.captureBadge.className = "badge running";
      els.captureBadgeText.textContent = "Capturing";
    } else if (status.last_error) {
      els.captureBadge.className = "badge error";
      els.captureBadgeText.textContent = "Error";
    } else {
      els.captureBadge.className = "badge stopped";
      els.captureBadgeText.textContent = "Stopped";
    }

    els.btnStart.disabled = status.is_running;
    els.btnStop.disabled = !status.is_running;
    els.kpiIfaceActive.textContent = `Interface: ${status.iface || "default"}`;

    if (status.last_error) {
      els.errorBanner.classList.remove("hidden");
      els.errorMsg.textContent = status.last_error;
      const isPerm = status.last_error.includes("PermissionError");
      els.errorHint.classList.toggle("hidden", !isPerm);
    } else {
      els.errorBanner.classList.add("hidden");
    }
  }

  function updateThroughputSample(totalBytes) {
    const nowMs = Date.now();
    let bps = 0;
    if (state.prevBytes !== null && state.prevTimeMs !== null) {
      const dt = (nowMs - state.prevTimeMs) / 1000;
      const dBytes = totalBytes - state.prevBytes;
      if (dt > 0 && dBytes >= 0) {
        bps = dBytes / dt;
      }
    }
    state.prevBytes = totalBytes;
    state.prevTimeMs = nowMs;
    state.currentBps = bps;
    state.historyBps.push(bps);
    if (state.historyBps.length > 60) {
      state.historyBps.shift();
    }
  }

  function drawChart() {
    const canvas = els.canvas;
    const rect = canvas.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.floor(rect.width * dpr);
    canvas.height = Math.floor(rect.height * dpr);

    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    const padTop = 10;
    const padBottom = 10;
    const plotH = h - padTop - padBottom;

    ctx.clearRect(0, 0, w, h);

    const values = state.historyBps;
    const peak = Math.max(...values, 1024);
    els.chartPeak.textContent = `Peak: ${formatBytes(Math.max(...values))}/s`;

    // Horizontal grid lines
    ctx.strokeStyle = "rgba(36, 48, 71, 0.7)";
    ctx.lineWidth = 1;
    for (let i = 0; i <= 2; i += 1) {
      const y = padTop + (plotH * i) / 2;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const stepX = w / Math.max(values.length - 1, 1);
    const points = values.map((v, idx) => ({
      x: idx * stepX,
      y: padTop + plotH - (v / peak) * plotH,
    }));

    // Area gradient
    const grad = ctx.createLinearGradient(0, padTop, 0, h);
    grad.addColorStop(0, "rgba(56, 189, 248, 0.35)");
    grad.addColorStop(1, "rgba(56, 189, 248, 0.0)");

    ctx.beginPath();
    ctx.moveTo(points[0].x, h - padBottom);
    for (const pt of points) {
      ctx.lineTo(pt.x, pt.y);
    }
    ctx.lineTo(points[points.length - 1].x, h - padBottom);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Line
    ctx.beginPath();
    ctx.moveTo(points[0].x, points[0].y);
    for (let i = 1; i < points.length; i += 1) {
      ctx.lineTo(points[i].x, points[i].y);
    }
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2;
    ctx.stroke();
  }

  function renderBarList(container, items, fillClass, emptyText, onClick) {
    if (!items.length) {
      renderEmpty(container, emptyText);
      return;
    }
    clearNode(container);
    const maxVal = Math.max(...items.map((item) => item.value), 1);

    for (const item of items) {
      const row = document.createElement("div");
      row.className = onClick ? "bar-row clickable" : "bar-row";
      if (onClick) {
        row.addEventListener("click", () => onClick(item));
      }

      const top = document.createElement("div");
      top.className = "bar-top";

      const nameEl = document.createElement("span");
      nameEl.className = "bar-name";
      nameEl.textContent = item.label;

      const valEl = document.createElement("span");
      valEl.className = "bar-val";
      valEl.textContent = item.displayValue;

      top.appendChild(nameEl);
      top.appendChild(valEl);

      const track = document.createElement("div");
      track.className = "bar-track";

      const fill = document.createElement("div");
      fill.className = `bar-fill ${fillClass || ""}`.trim();
      fill.style.width = `${Math.max(4, Math.round((item.value / maxVal) * 100))}%`;

      track.appendChild(fill);
      row.appendChild(top);
      row.appendChild(track);
      container.appendChild(row);
    }
  }

  function renderStats(stats) {
    if (!stats) return;
    els.kpiPps.textContent = Number(stats.packets_per_second || 0).toFixed(2);
    els.kpiBps.textContent = `${formatBytes(state.currentBps)}/s live`;
    els.kpiPackets.textContent = Number(stats.total_packets || 0).toLocaleString();
    els.kpiBuffer.textContent = `Buffer ${stats.recent_buffer_size} / ${stats.recent_buffer_capacity}`;
    els.kpiBytes.textContent = formatBytes(stats.total_bytes || 0);
    els.kpiDomainsCount.textContent = `${(stats.top_domains || []).length} top domains`;
    els.kpiUptime.textContent = formatDuration(stats.uptime_seconds);

    const protoEntries = Object.entries(stats.protocol_counts || {})
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([name, count]) => ({
        label: name,
        value: count,
        displayValue: count.toLocaleString(),
        raw: name,
      }));
    renderBarList(els.protocolList, protoEntries, "", "No packets captured yet", (item) => {
      els.filterProto.value = item.raw;
      renderPacketsFromSnapshot();
    });

    const serviceEntries = Object.entries(stats.service_counts || {})
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([name, count]) => ({
        label: name,
        value: count,
        displayValue: count.toLocaleString(),
        raw: name,
      }));
    renderBarList(els.serviceList, serviceEntries, "service", "No services detected yet", (item) => {
      els.filterIp.value = item.raw;
      renderPacketsFromSnapshot();
    });

    const talkerEntries = (stats.top_talkers || []).slice(0, 8).map((t) => ({
      label: t.ip,
      value: t.byte_count,
      displayValue: `${formatBytes(t.byte_count)} (${t.packet_count})`,
      raw: t.ip,
    }));
    renderBarList(els.talkersList, talkerEntries, "", "No talkers recorded yet", (item) => {
      els.filterIp.value = item.raw;
      renderPacketsFromSnapshot();
    });

    const domainEntries = (stats.top_domains || []).slice(0, 8).map((d) => ({
      label: d.domain,
      value: d.query_count,
      displayValue: `${d.query_count} (${formatRelative(d.last_seen)})`,
      raw: d.domain,
    }));
    renderBarList(els.domainsList, domainEntries, "domain", "No DNS queries recorded yet", (item) => {
      els.filterIp.value = item.raw;
      renderPacketsFromSnapshot();
    });
  }

  function showInspector(pkt) {
    state.selectedPacket = pkt;
    if (!pkt) {
      els.inspector.classList.add("hidden");
      return;
    }

    els.inspector.classList.remove("hidden");
    clearNode(els.inspectorGrid);

    const fields = [
      ["Timestamp", new Date(pkt.timestamp).toLocaleString()],
      ["IP Version", `IPv${pkt.ip_version}`],
      ["Source", formatEndpoint(pkt.src_ip, pkt.src_port)],
      ["Destination", formatEndpoint(pkt.dst_ip, pkt.dst_port)],
      ["Protocol", pkt.protocol],
      ["Service", pkt.service || "-"],
      ["Packet Size", `${pkt.length} bytes`],
      ["DNS Query", pkt.dns_query || "-"],
    ];

    for (const [k, v] of fields) {
      const box = document.createElement("div");
      const lbl = document.createElement("div");
      lbl.className = "kv-label";
      lbl.textContent = k;
      const val = document.createElement("div");
      val.className = "kv-val";
      val.textContent = String(v);
      box.appendChild(lbl);
      box.appendChild(val);
      els.inspectorGrid.appendChild(box);
    }
  }

  function renderPackets(packets) {
    const protoFilter = els.filterProto.value.trim().toUpperCase();
    const searchFilter = els.filterIp.value.trim().toLowerCase();

    const filtered = (packets || []).filter((p) => {
      if (protoFilter && p.protocol.toUpperCase() !== protoFilter) {
        return false;
      }
      if (searchFilter) {
        const hay = [
          p.src_ip,
          p.dst_ip,
          p.service || "",
          p.dns_query || "",
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(searchFilter)) {
          return false;
        }
      }
      return true;
    });

    els.packetCountMeta.textContent = `${filtered.length} shown`;
    clearNode(els.packetTbody);

    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "empty-state";
      td.textContent = packets && packets.length ? "No packets match current filters" : "Waiting for packets...";
      tr.appendChild(td);
      els.packetTbody.appendChild(tr);
      return;
    }

    for (const pkt of filtered) {
      const tr = document.createElement("tr");
      if (
        state.selectedPacket &&
        state.selectedPacket.timestamp === pkt.timestamp &&
        state.selectedPacket.src_ip === pkt.src_ip &&
        state.selectedPacket.dst_ip === pkt.dst_ip
      ) {
        tr.classList.add("selected");
      }
      tr.addEventListener("click", () => {
        showInspector(pkt);
        renderPacketsFromSnapshot();
      });

      const tdTime = document.createElement("td");
      tdTime.textContent = formatTime(pkt.timestamp);

      const tdSrc = document.createElement("td");
      tdSrc.textContent = formatEndpoint(pkt.src_ip, pkt.src_port);

      const tdDst = document.createElement("td");
      tdDst.textContent = formatEndpoint(pkt.dst_ip, pkt.dst_port);

      const tdProto = document.createElement("td");
      const protoPill = document.createElement("span");
      protoPill.className = `pill pill-${pkt.protocol}`;
      protoPill.textContent = pkt.protocol;
      tdProto.appendChild(protoPill);

      const tdService = document.createElement("td");
      if (pkt.service) {
        const svcPill = document.createElement("span");
        svcPill.className = "pill pill-service";
        svcPill.textContent = pkt.service;
        tdService.appendChild(svcPill);
      } else {
        tdService.textContent = "-";
      }

      const tdSize = document.createElement("td");
      tdSize.textContent = `${pkt.length} B`;

      const tdDns = document.createElement("td");
      tdDns.className = "td-domain";
      tdDns.textContent = pkt.dns_query || "-";

      tr.appendChild(tdTime);
      tr.appendChild(tdSrc);
      tr.appendChild(tdDst);
      tr.appendChild(tdProto);
      tr.appendChild(tdService);
      tr.appendChild(tdSize);
      tr.appendChild(tdDns);
      els.packetTbody.appendChild(tr);
    }
  }

  function renderPacketsFromSnapshot() {
    if (!state.latestSnapshot) return;
    renderPackets(state.latestSnapshot.recent_packets || []);
  }

  function applySnapshot(snapshot) {
    state.latestSnapshot = snapshot;
    if (snapshot.stats) {
      updateThroughputSample(snapshot.stats.total_bytes || 0);
      drawChart();
    }
    if (state.paused) return;
    renderStatus(snapshot.status);
    renderStats(snapshot.stats);
    renderPackets(snapshot.recent_packets || []);
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return res.json();
  }

  async function loadInterfaces() {
    try {
      const ifaces = await apiJson("/interfaces");
      const current = els.ifaceSelect.value;
      clearNode(els.ifaceSelect);

      const defOpt = document.createElement("option");
      defOpt.value = "";
      defOpt.textContent = "Default";
      els.ifaceSelect.appendChild(defOpt);

      for (const iface of ifaces) {
        const opt = document.createElement("option");
        opt.value = iface.name;
        const ip = iface.addresses && iface.addresses.length ? ` (${iface.addresses[0]})` : "";
        const link = iface.is_up ? "" : " [DOWN]";
        opt.textContent = `${iface.name}${ip}${link}`;
        els.ifaceSelect.appendChild(opt);
      }
      els.ifaceSelect.value = current;
    } catch (_err) {
      // Keep default option if interfaces query fails
    }
  }

  async function loadInitialSnapshot() {
    try {
      const [status, stats, packets] = await Promise.all([
        apiJson("/status"),
        apiJson("/stats"),
        apiJson("/packets?limit=80"),
      ]);
      if (status.iface) {
        els.ifaceSelect.value = status.iface;
      }
      els.bpfInput.value = status.bpf_filter || "";
      applySnapshot({ status, stats, recent_packets: packets });
    } catch (_err) {
      // WebSocket will populate once available
    }
  }

  function connectWebSocket() {
    if (state.reconnectTimer) {
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${proto}//${window.location.host}/ws?interval=1.0&packet_limit=80`;
    const ws = new WebSocket(wsUrl);
    state.ws = ws;

    ws.addEventListener("open", () => {
      setWsState(true);
    });

    ws.addEventListener("message", (event) => {
      try {
        const snapshot = JSON.parse(event.data);
        applySnapshot(snapshot);
      } catch (_err) {
        // Ignore malformed frame
      }
    });

    ws.addEventListener("close", () => {
      setWsState(false);
      state.reconnectTimer = setTimeout(connectWebSocket, 1500);
    });

    ws.addEventListener("error", () => {
      ws.close();
    });
  }

  els.btnStart.addEventListener("click", async () => {
    const ifaceVal = els.ifaceSelect.value || null;
    const filterText = els.bpfInput.value.trim();
    const bpfVal = filterText.length ? filterText : null;
    const status = await apiJson("/capture/start", {
      method: "POST",
      body: JSON.stringify({ iface: ifaceVal, bpf_filter: bpfVal }),
    });
    renderStatus(status);
  });

  els.btnStop.addEventListener("click", async () => {
    const status = await apiJson("/capture/stop", { method: "POST" });
    renderStatus(status);
  });

  els.btnPause.addEventListener("click", () => {
    state.paused = !state.paused;
    els.btnPause.textContent = state.paused ? "Resume UI" : "Pause UI";
    els.btnPause.classList.toggle("btn-active", state.paused);
    if (!state.paused && state.latestSnapshot) {
      applySnapshot(state.latestSnapshot);
    }
  });

  els.btnReset.addEventListener("click", async () => {
    await apiJson("/reset", { method: "POST" });
    state.prevBytes = 0;
    state.prevTimeMs = Date.now();
    state.historyBps = new Array(60).fill(0);
    state.currentBps = 0;
    showInspector(null);
    await loadInitialSnapshot();
  });

  els.filterProto.addEventListener("change", renderPacketsFromSnapshot);
  els.filterIp.addEventListener("input", renderPacketsFromSnapshot);
  els.btnClearFilters.addEventListener("click", () => {
    els.filterProto.value = "";
    els.filterIp.value = "";
    renderPacketsFromSnapshot();
  });

  els.btnCloseInspector.addEventListener("click", () => {
    showInspector(null);
    renderPacketsFromSnapshot();
  });

  els.btnFilterSrc.addEventListener("click", () => {
    if (!state.selectedPacket) return;
    els.filterIp.value = state.selectedPacket.src_ip;
    renderPacketsFromSnapshot();
  });

  els.btnFilterDst.addEventListener("click", () => {
    if (!state.selectedPacket) return;
    els.filterIp.value = state.selectedPacket.dst_ip;
    renderPacketsFromSnapshot();
  });

  window.addEventListener("resize", drawChart);

  loadInterfaces().then(loadInitialSnapshot);
  connectWebSocket();
})();
