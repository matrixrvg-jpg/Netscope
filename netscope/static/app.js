(() => {
  "use strict";

  const SERVICE_LABELS = {
    HTTPS: "Secure Web (HTTPS)",
    "HTTPS-Alt": "Secure Web (HTTPS)",
    TLS: "Encrypted Connection (TLS)",
    HTTP: "Unencrypted Web (HTTP)",
    "HTTP-Alt": "Local / Web App (HTTP)",
    DNS: "Website Lookup (DNS)",
    DoT: "Private Lookup (DoT)",
    mDNS: "Local Device Discovery",
    SSH: "Remote Terminal (SSH)",
    DHCP: "Network Setup (DHCP)",
    NTP: "Clock Sync (NTP)",
    SMTP: "Email Sending (SMTP)",
    SMTPS: "Secure Email (SMTPS)",
    IMAPS: "Email Inbox (IMAPS)",
    POP3S: "Email Inbox (POP3S)",
    MySQL: "Database (MySQL)",
    PostgreSQL: "Database (Postgres)",
    Redis: "Cache / Store (Redis)",
  };

  const PROTO_LABELS = {
    TCP: "App Connection",
    UDP: "Quick Message",
    ICMP: "Network Ping",
    ICMPv6: "Network Ping",
  };

  const state = {
    techMode: false,
    paused: false,
    latestSnapshot: null,
    pendingSnapshot: null,
    selectedPacket: null,
    localIps: new Set(["127.0.0.1", "::1"]),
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
    modeSimple: document.getElementById("mode-simple"),
    modeTech: document.getElementById("mode-tech"),
    advancedBar: document.getElementById("advanced-bar"),
    bpfInput: document.getElementById("bpf-input"),
    btnStart: document.getElementById("btn-start"),
    btnStop: document.getElementById("btn-stop"),
    btnPause: document.getElementById("btn-pause"),
    btnReset: document.getElementById("btn-reset"),
    errorBanner: document.getElementById("error-banner"),
    errorTitle: document.getElementById("error-title"),
    errorMsg: document.getElementById("error-msg"),
    errorHint: document.getElementById("error-hint"),
    sudoCmd: document.getElementById("sudo-cmd"),
    btnCopyCmd: document.getElementById("btn-copy-cmd"),
    summaryText: document.getElementById("summary-text"),
    summaryMeta: document.getElementById("summary-meta"),
    kpiSpeed: document.getElementById("kpi-speed"),
    kpiPps: document.getElementById("kpi-pps"),
    kpiBytes: document.getElementById("kpi-bytes"),
    kpiPackets: document.getElementById("kpi-packets"),
    kpiDomainsCount: document.getElementById("kpi-domains-count"),
    kpiBuffer: document.getElementById("kpi-buffer"),
    kpiUptime: document.getElementById("kpi-uptime"),
    kpiIfaceActive: document.getElementById("kpi-iface-active"),
    chartPeak: document.getElementById("chart-peak"),
    canvas: document.getElementById("throughput-canvas"),
    serviceList: document.getElementById("service-list"),
    domainsList: document.getElementById("domains-list"),
    talkersList: document.getElementById("talkers-list"),
    filterProto: document.getElementById("filter-proto"),
    filterIp: document.getElementById("filter-ip"),
    btnClearFilters: document.getElementById("btn-clear-filters"),
    packetCountMeta: document.getElementById("packet-count-meta"),
    packetTbody: document.getElementById("packet-tbody"),
    inspector: document.getElementById("inspector"),
    inspectorStory: document.getElementById("inspector-story"),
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
    return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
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
    if (diff < 5) return "just now";
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    return `${Math.floor(diff / 3600)}h ago`;
  }

  function friendlyService(service, protocol) {
    if (service) {
      return state.techMode ? service : (SERVICE_LABELS[service] || service);
    }
    return state.techMode ? protocol : (PROTO_LABELS[protocol] || protocol);
  }

  function activityTagClass(pkt) {
    if (pkt.service === "DNS" || pkt.service === "DoT" || pkt.service === "mDNS") return "badge-dns";
    if (
      pkt.service === "HTTPS" ||
      pkt.service === "HTTP" ||
      pkt.service === "HTTP-Alt" ||
      pkt.service === "HTTPS-Alt" ||
      pkt.service === "TLS"
    ) {
      return "badge-web";
    }
    if (pkt.protocol === "ICMP" || pkt.protocol === "ICMPv6") return "badge-net";
    return "badge-other";
  }

  function packetDomain(pkt) {
    return pkt.tls_sni || pkt.dns_query || null;
  }

  function isLocalAddress(ip) {
    if (state.localIps.has(ip)) return true;
    return ip.startsWith("fe80:");
  }

  function formatEndpoint(ip, port) {
    if (!state.techMode) {
      return isLocalAddress(ip) ? `This Device (${ip})` : ip;
    }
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
    div.className = "empty-box";
    div.textContent = text;
    node.appendChild(div);
  }

  function setWsState(connected) {
    els.wsBadge.className = `status-pill ${connected ? "ws-ok" : "ws-warn"}`;
    els.wsBadgeText.textContent = connected ? "Live Feed" : "Reconnecting...";
  }

  function renderStatus(status) {
    if (!status) return;
    if (status.is_running) {
      els.captureBadge.className = "status-pill live";
      els.captureBadgeText.textContent = "Watching Live";
    } else if (status.last_error) {
      els.captureBadge.className = "status-pill error";
      els.captureBadgeText.textContent = "Needs Setup";
    } else {
      els.captureBadge.className = "status-pill";
      els.captureBadgeText.textContent = "Stopped";
    }

    els.btnStart.disabled = status.is_running;
    els.btnStop.disabled = !status.is_running;
    els.kpiIfaceActive.textContent = `Connection: ${status.iface || "Auto (Default)"}`;

    if (status.last_error) {
      els.errorBanner.classList.remove("hidden");
      const isPerm = status.last_error.includes("PermissionError");
      els.errorTitle.textContent = isPerm
        ? "Needs Administrator Permission to Watch Your Network"
        : "Capture Could Not Start";
      els.errorMsg.textContent = isPerm
        ? "Ubuntu blocks apps from watching live network traffic unless launched with sudo."
        : status.last_error;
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
    const padTop = 14;
    const padBottom = 10;
    const plotH = h - padTop - padBottom;

    ctx.clearRect(0, 0, w, h);

    const values = state.historyBps;
    const rawMax = Math.max(...values);
    const scaleMax = Math.max(rawMax * 1.15, 1024);
    els.chartPeak.textContent = `Peak: ${formatBytes(rawMax)}/s`;

    // Soft grid lines
    ctx.strokeStyle = "rgba(255, 255, 255, 0.06)";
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
      y: padTop + plotH - (v / scaleMax) * plotH,
    }));

    // Smooth curve helper (midpoint quadratic curves)
    function traceCurve() {
      ctx.moveTo(points[0].x, points[0].y);
      for (let i = 1; i < points.length - 1; i += 1) {
        const midX = (points[i].x + points[i + 1].x) / 2;
        const midY = (points[i].y + points[i + 1].y) / 2;
        ctx.quadraticCurveTo(points[i].x, points[i].y, midX, midY);
      }
      const last = points[points.length - 1];
      ctx.lineTo(last.x, last.y);
    }

    // Area fill
    const grad = ctx.createLinearGradient(0, padTop, 0, h);
    grad.addColorStop(0, "rgba(56, 189, 248, 0.32)");
    grad.addColorStop(1, "rgba(56, 189, 248, 0.0)");

    ctx.beginPath();
    ctx.moveTo(points[0].x, h - padBottom);
    ctx.lineTo(points[0].x, points[0].y);
    for (let i = 1; i < points.length - 1; i += 1) {
      const midX = (points[i].x + points[i + 1].x) / 2;
      const midY = (points[i].y + points[i + 1].y) / 2;
      ctx.quadraticCurveTo(points[i].x, points[i].y, midX, midY);
    }
    const lastPt = points[points.length - 1];
    ctx.lineTo(lastPt.x, lastPt.y);
    ctx.lineTo(lastPt.x, h - padBottom);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Line stroke
    ctx.beginPath();
    traceCurve();
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2.25;
    ctx.stroke();

    // Live endpoint dot
    ctx.beginPath();
    ctx.arc(lastPt.x - 2, lastPt.y, 3.5, 0, Math.PI * 2);
    ctx.fillStyle = "#38bdf8";
    ctx.fill();
  }

  function renderSummary(status, stats) {
    clearNode(els.summaryText);
    if (!status || !stats || stats.total_packets === 0) {
      els.summaryText.textContent = status && status.is_running
        ? "Watching your connection — browse a website or run a command to see live traffic appear."
        : "Capture is stopped. Click Start Watching when ready.";
      els.summaryMeta.textContent = state.paused ? "Screen frozen" : "Live";
      return;
    }

    const topSvc = Object.entries(stats.service_counts || {}).sort((a, b) => b[1] - a[1])[0];
    const topDomain = (stats.top_domains || [])[0];

    const addText = (t) => els.summaryText.appendChild(document.createTextNode(t));
    const addStrong = (t) => {
      const s = document.createElement("strong");
      s.textContent = t;
      els.summaryText.appendChild(s);
    };

    addText("Right now your connection is moving at ");
    addStrong(`${formatBytes(state.currentBps)}/s`);
    if (topSvc) {
      addText(", mostly ");
      addStrong(friendlyService(topSvc[0], topSvc[0]));
    }
    if (topDomain) {
      addText(" with top lookup ");
      addStrong(topDomain.domain);
    }
    addText(".");
    els.summaryMeta.textContent = state.paused ? "Screen frozen" : "Live • 1s updates";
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
      row.className = "bar-item";
      row.addEventListener("click", () => onClick(item));

      const head = document.createElement("div");
      head.className = "bar-head";

      const nameEl = document.createElement("span");
      nameEl.className = "bar-name";
      nameEl.textContent = item.label;

      const valEl = document.createElement("span");
      valEl.className = "bar-sub";
      valEl.textContent = item.displayValue;

      head.appendChild(nameEl);
      head.appendChild(valEl);

      const track = document.createElement("div");
      track.className = "bar-track";

      const fill = document.createElement("div");
      fill.className = `bar-fill ${fillClass || ""}`.trim();
      fill.style.width = `${Math.max(5, Math.round((item.value / maxVal) * 100))}%`;

      track.appendChild(fill);
      row.appendChild(head);
      row.appendChild(track);
      container.appendChild(row);
    }
  }

  function renderStats(stats) {
    if (!stats) return;
    els.kpiSpeed.textContent = `${formatBytes(state.currentBps)}/s`;
    els.kpiPps.textContent = `${Number(stats.packets_per_second || 0).toFixed(1)} messages/sec average`;
    els.kpiBytes.textContent = formatBytes(stats.total_bytes || 0);
    els.kpiPackets.textContent = `${Number(stats.total_packets || 0).toLocaleString()} messages seen`;
    els.kpiDomainsCount.textContent = `${(stats.top_domains || []).length}`;
    els.kpiBuffer.textContent = `Keeping latest ${stats.recent_buffer_size} of ${stats.recent_buffer_capacity}`;
    els.kpiUptime.textContent = formatDuration(stats.uptime_seconds);

    // Combine named services + fallback protocols cleanly
    const serviceMap = new Map();
    for (const [svc, count] of Object.entries(stats.service_counts || {})) {
      const label = friendlyService(svc, svc);
      serviceMap.set(label, { label, value: (serviceMap.get(label)?.value || 0) + count, raw: svc });
    }
    if (serviceMap.size === 0) {
      for (const [proto, count] of Object.entries(stats.protocol_counts || {})) {
        const label = friendlyService(null, proto);
        serviceMap.set(label, { label, value: count, raw: proto });
      }
    }

    const totalSvc = Math.max(
      Array.from(serviceMap.values()).reduce((sum, x) => sum + x.value, 0),
      1
    );
    const serviceItems = Array.from(serviceMap.values())
      .sort((a, b) => b.value - a.value)
      .slice(0, 6)
      .map((entry) => ({
        ...entry,
        displayValue: `${Math.round((entry.value / totalSvc) * 100)}% (${entry.value.toLocaleString()})`,
      }));

    renderBarList(els.serviceList, serviceItems, "teal", "No activity detected yet", (item) => {
      els.filterIp.value = item.raw;
      renderPacketsFromSnapshot();
    });

    const domainItems = (stats.top_domains || []).slice(0, 6).map((d) => ({
      label: d.domain,
      value: d.query_count,
      displayValue: `${d.query_count}x • ${formatRelative(d.last_seen)}`,
      raw: d.domain,
    }));
    renderBarList(els.domainsList, domainItems, "purple", "No websites looked up yet", (item) => {
      els.filterIp.value = item.raw;
      renderPacketsFromSnapshot();
    });

    const talkerItems = (stats.top_talkers || []).slice(0, 6).map((t) => ({
      label: isLocalAddress(t.ip) ? `This Device (${t.ip})` : t.ip,
      value: t.byte_count,
      displayValue: `${formatBytes(t.byte_count)} • ${t.packet_count} msgs`,
      raw: t.ip,
    }));
    renderBarList(els.talkersList, talkerItems, "", "No active devices yet", (item) => {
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
    const fromLabel = isLocalAddress(pkt.src_ip) ? "Your device" : pkt.src_ip;
    const toLabel = isLocalAddress(pkt.dst_ip) ? "your device" : pkt.dst_ip;
    const what = friendlyService(pkt.service, pkt.protocol);
    const domain = packetDomain(pkt);
    let websitePart = "";
    if (pkt.dns_query) {
      websitePart = ` asking for "${pkt.dns_query}"`;
    } else if (pkt.tls_sni) {
      websitePart = ` connecting to "${pkt.tls_sni}"`;
    }
    els.inspectorStory.textContent = `${fromLabel} sent ${formatBytes(pkt.length)} to ${toLabel} (${what}${websitePart}).`;

    let domainSource = "-";
    if (pkt.tls_sni) {
      domainSource = "HTTPS Handshake (TLS SNI)";
    } else if (pkt.dns_query) {
      domainSource = "DNS Lookup";
    }

    clearNode(els.inspectorGrid);
    const fields = [
      ["Time", new Date(pkt.timestamp).toLocaleTimeString()],
      ["From", `${pkt.src_ip}${pkt.src_port ? `:${pkt.src_port}` : ""}`],
      ["To", `${pkt.dst_ip}${pkt.dst_port ? `:${pkt.dst_port}` : ""}`],
      ["Activity", what],
      ["Protocol", `${pkt.protocol} (IPv${pkt.ip_version})`],
      ["Size", `${pkt.length} bytes`],
      ["Website", domain || "-"],
      ["Found Via", domainSource],
    ];

    for (const [k, v] of fields) {
      const box = document.createElement("div");
      const lbl = document.createElement("div");
      lbl.className = "kv-k";
      lbl.textContent = k;
      const val = document.createElement("div");
      val.className = "kv-v";
      val.textContent = String(v);
      box.appendChild(lbl);
      box.appendChild(val);
      els.inspectorGrid.appendChild(box);
    }
  }

  function applyModeVisibility() {
    els.modeSimple.classList.toggle("active", !state.techMode);
    els.modeTech.classList.toggle("active", state.techMode);
    els.advancedBar.classList.toggle("hidden", !state.techMode);
    document.querySelectorAll(".col-tech").forEach((el) => {
      el.classList.toggle("hidden", !state.techMode);
    });
    if (state.latestSnapshot) {
      renderSummary(state.latestSnapshot.status, state.latestSnapshot.stats);
      renderStats(state.latestSnapshot.stats);
      renderPackets(state.latestSnapshot.recent_packets || []);
      if (state.selectedPacket) {
        showInspector(state.selectedPacket);
      }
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
          friendlyService(p.service, p.protocol),
          p.dns_query || "",
          p.tls_sni || "",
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
      td.colSpan = state.techMode ? 7 : 6;
      td.className = "empty-box";
      td.textContent = packets && packets.length
        ? "Nothing matches that filter — try clearing the search box."
        : "Waiting for network activity...";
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
      tdTime.className = "muted-cell mono";
      tdTime.textContent = formatTime(pkt.timestamp);

      const tdSrc = document.createElement("td");
      tdSrc.className = state.techMode ? "mono" : "";
      tdSrc.textContent = formatEndpoint(pkt.src_ip, pkt.src_port);

      const tdDst = document.createElement("td");
      tdDst.className = state.techMode ? "mono" : "";
      tdDst.textContent = formatEndpoint(pkt.dst_ip, pkt.dst_port);

      const tdActivity = document.createElement("td");
      const actBadge = document.createElement("span");
      actBadge.className = `badge-tag ${activityTagClass(pkt)}`;
      actBadge.textContent = friendlyService(pkt.service, pkt.protocol);
      tdActivity.appendChild(actBadge);

      const tdProto = document.createElement("td");
      tdProto.className = `col-tech mono ${state.techMode ? "" : "hidden"}`.trim();
      tdProto.textContent = pkt.protocol;

      const tdSize = document.createElement("td");
      tdSize.className = "muted-cell";
      tdSize.textContent = formatBytes(pkt.length);

      const tdDns = document.createElement("td");
      tdDns.className = "domain-cell";
      const domain = packetDomain(pkt);
      tdDns.textContent = domain || "-";
      if (pkt.tls_sni) {
        tdDns.title = "Detected via HTTPS handshake (TLS SNI)";
      } else if (pkt.dns_query) {
        tdDns.title = "Detected via DNS lookup";
      }

      tr.appendChild(tdTime);
      tr.appendChild(tdSrc);
      tr.appendChild(tdDst);
      tr.appendChild(tdActivity);
      tr.appendChild(tdProto);
      tr.appendChild(tdSize);
      tr.appendChild(tdDns);
      els.packetTbody.appendChild(tr);
    }
  }

  function renderPacketsFromSnapshot() {
    if (!state.latestSnapshot) return;
    renderPackets(state.latestSnapshot.recent_packets || []);
  }

  function renderSnapshot(snapshot) {
    state.latestSnapshot = snapshot;
    state.pendingSnapshot = null;
    if (snapshot.stats) {
      drawChart();
    }
    renderStatus(snapshot.status);
    renderSummary(snapshot.status, snapshot.stats);
    renderStats(snapshot.stats);
    renderPackets(snapshot.recent_packets || []);
  }

  function applySnapshot(snapshot) {
    if (snapshot.stats) {
      updateThroughputSample(snapshot.stats.total_bytes || 0);
    }
    if (state.paused) {
      state.pendingSnapshot = snapshot;
      return;
    }
    renderSnapshot(snapshot);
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
      defOpt.textContent = "Auto (Default)";
      els.ifaceSelect.appendChild(defOpt);

      state.localIps = new Set(["127.0.0.1", "::1"]);
      for (const iface of ifaces) {
        for (const addr of iface.addresses || []) {
          state.localIps.add(addr.split("%")[0]);
        }
        const opt = document.createElement("option");
        opt.value = iface.name;
        const friendlyName = iface.name === "lo" ? "Loopback (Local)" : iface.name;
        const ip = iface.addresses && iface.addresses.length ? ` — ${iface.addresses[0]}` : "";
        const link = iface.is_up ? "" : " [Offline]";
        opt.textContent = `${friendlyName}${ip}${link}`;
        els.ifaceSelect.appendChild(opt);
      }
      els.ifaceSelect.value = current;
    } catch (_err) {
      // Keep default option if interface lookup fails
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
      // WebSocket will populate once connected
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

  els.modeSimple.addEventListener("click", () => {
    state.techMode = false;
    applyModeVisibility();
  });

  els.modeTech.addEventListener("click", () => {
    state.techMode = true;
    applyModeVisibility();
  });

  els.btnCopyCmd.addEventListener("click", async () => {
    const cmd = els.sudoCmd.textContent || "";
    try {
      await navigator.clipboard.writeText(cmd);
      els.btnCopyCmd.textContent = "Copied!";
      setTimeout(() => {
        els.btnCopyCmd.textContent = "Copy Command";
      }, 1500);
    } catch (_err) {
      els.btnCopyCmd.textContent = "Select & Copy";
    }
  });

  els.btnStart.addEventListener("click", async () => {
    const ifaceVal = els.ifaceSelect.value || null;
    const filterText = els.bpfInput.value.trim();
    const bpfVal = filterText.length ? filterText : null;
    const status = await apiJson("/capture/start", {
      method: "POST",
      body: JSON.stringify({ iface: ifaceVal, bpf_filter: bpfVal }),
    });
    renderStatus(status);
    if (state.latestSnapshot) {
      renderSummary(status, state.latestSnapshot.stats);
    }
  });

  els.btnStop.addEventListener("click", async () => {
    const status = await apiJson("/capture/stop", { method: "POST" });
    renderStatus(status);
    if (state.latestSnapshot) {
      renderSummary(status, state.latestSnapshot.stats);
    }
  });

  els.btnPause.addEventListener("click", () => {
    state.paused = !state.paused;
    els.btnPause.textContent = state.paused ? "Resume Screen" : "Freeze Screen";
    els.btnPause.classList.toggle("btn-active", state.paused);
    if (!state.paused) {
      const toRender = state.pendingSnapshot || state.latestSnapshot;
      if (toRender) {
        renderSnapshot(toRender);
      }
    } else if (state.latestSnapshot) {
      renderSummary(state.latestSnapshot.status, state.latestSnapshot.stats);
    }
  });

  els.btnReset.addEventListener("click", async () => {
    await apiJson("/reset", { method: "POST" });
    state.prevBytes = 0;
    state.prevTimeMs = Date.now();
    state.historyBps = new Array(60).fill(0);
    state.currentBps = 0;
    state.pendingSnapshot = null;
    showInspector(null);
    const [status, stats, packets] = await Promise.all([
      apiJson("/status"),
      apiJson("/stats"),
      apiJson("/packets?limit=80"),
    ]);
    renderSnapshot({ status, stats, recent_packets: packets });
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
