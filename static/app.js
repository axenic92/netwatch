// NetWatch Frontend Logic

let isPaused = false;
let showLoopback = false;
let searchQuery = "";
let activeTab = "apps";
let sortMode = "total"; // 'total' (stable), 'name' (A-Z locked), 'speed'
let refreshIntervalMs = 5000;
let pollTimerId = null;
let latestSnapshot = null;
let latestHistory = null;
let latestLan = null;
let selectedConnKey = null;
let selectedAppName = null;
let selectedLanMac = null;
let speedtestPollTimer = null;
let lanPollTimer = null;
let unlockedPin = "";
let activeLanFilter = "all";

async function postParentalAction(payload) {
  let bodyObj = { ...payload, pin: unlockedPin };
  let res = await fetch("/api/parental/block", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(bodyObj),
  });
  if (res.status === 403) {
    const entered = prompt("🔒 Enter Parental Control PIN to make changes:");
    if (entered === null) return null;
    unlockedPin = entered.trim();
    bodyObj.pin = unlockedPin;
    res = await fetch("/api/parental/block", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bodyObj),
    });
    if (res.status === 403) {
      unlockedPin = "";
      alert("Incorrect Parental Control PIN.");
      return null;
    }
  }
  return res.ok ? await res.json() : null;
}

function formatPauseRemaining(untilEpoch) {
  if (!untilEpoch) return "";
  const remSec = Math.max(0, untilEpoch - Date.now() / 1000);
  if (remSec <= 0) return "";
  if (remSec > 86400 * 30) return "Paused until resumed";
  const mins = Math.ceil(remSec / 60);
  if (mins >= 60) {
    const h = Math.floor(mins / 60);
    const m = mins % 60;
    return `Paused (${h}h ${m}m left)`;
  }
  return `Paused (${mins}m left)`;
}

function formatBlockRemaining(untilEpoch) {
  if (!untilEpoch) return "";
  const remSec = Math.max(0, Math.floor(untilEpoch - Date.now() / 1000));
  if (remSec <= 0) return "";
  const h = Math.floor(remSec / 3600);
  const m = Math.floor((remSec % 3600) / 60);
  const s = remSec % 60;
  if (h > 0) {
    return `${h}h ${String(m).padStart(2, "0")}m ${String(s).padStart(2, "0")}s left`;
  }
  return `${m}m ${String(s).padStart(2, "0")}s left`;
}

// Live 1-second ticker for any visible countdown badges with data-countdown-until
setInterval(() => {
  if (document.hidden) return;
  document.querySelectorAll("[data-countdown-until]").forEach((el) => {
    if (el.dataset.countdownPaused === "1") return;
    const exp = parseFloat(el.dataset.countdownUntil || "0");
    if (!exp) return;
    const txt = formatBlockRemaining(exp);
    const prefix = el.dataset.countdownPrefix || "";
    const suffix = el.dataset.countdownSuffix || "";
    if (txt) {
      el.textContent = `${prefix}${txt}${suffix}`;
    } else {
      el.textContent = `${prefix}Expired${suffix}`;
    }
  });
}, 1000);

function resolveRuleActionSelection(selectEl) {
  if (!selectEl) return { mode: "block", minutes: 0 };
  const raw = String(selectEl.value || "block:0");
  const [modePart, valPart] = raw.includes(":") ? raw.split(":") : ["block", raw];
  const mode = modePart === "allow" ? "allow" : "block";
  if (valPart === "custom") {
    const promptMsg =
      mode === "allow"
        ? "⏳ Enter how many minutes to ALLOW this website/app before automatically blocking it:"
        : "🚫 Enter how many minutes to BLOCK this website/app for (0 = Forever):";
    const customStr = prompt(promptMsg, "30");
    if (customStr === null) return null;
    const parsed = parseInt(customStr.trim(), 10);
    if (isNaN(parsed) || parsed < 0) return null;
    return { mode, minutes: mode === "allow" ? Math.max(1, parsed) : parsed };
  }
  const mins = parseInt(valPart, 10) || 0;
  return { mode, minutes: mode === "allow" ? Math.max(1, mins) : mins };
}

const DEVICE_TYPE_ICONS = {
  router: "🛜",
  this_pc: "💻",
  iot: "🔌",
  phone: "📱",
  tv: "📺",
  console: "🎮",
  device: "📡",
};

const CATEGORY_ICONS = {
  browser: "🌐",
  game: "🎮",
  chat: "💬",
  media: "🎵",
  dev: "⚡",
  tool: "🛠️",
  system: "⚙️",
  app: "📦",
};

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 ? val.toFixed(0) : val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function formatSpeed(bps) {
  if (!bps || bps < 1) return "0 B/s";
  return `${formatBytes(bps)}/s`;
}

function formatTimeAgo(tsSeconds) {
  if (!tsSeconds) return "—";
  const diff = Math.max(0, Date.now() / 1000 - tsSeconds);
  if (diff < 5) return "Just now";
  if (diff < 60) return `${Math.floor(diff)}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  return `${Math.floor(diff / 3600)}h ago`;
}

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

let _cachedSearchLower = "";
let _cachedBrowserSitesText = "";

function matchesSearch(item) {
  if (!_cachedSearchLower) return true;
  const isBrowser = item.category === "browser" || (item.app_name || "").toLowerCase().includes("firefox");
  const hay = [
    item.app_name,
    item.raw_proc,
    item.remote_ip,
    item.remote_port,
    item.service,
    item.proto,
    item.org,
    item.hostname,
    item.country,
    item.ip_info?.org,
    item.ip_info?.hostname,
    item.ip_info?.country,
    item.ip_info?.city,
    ...(item.top_destinations || []),
    ...(item.apps || []),
    isBrowser ? _cachedBrowserSitesText : "",
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(_cachedSearchLower);
}

// Initialize UI listeners
document.addEventListener("DOMContentLoaded", () => {
  const searchInput = document.getElementById("searchInput");
  const clearBtn = document.getElementById("clearSearchBtn");
  const loopbackToggle = document.getElementById("loopbackToggle");
  const pauseBtn = document.getElementById("pauseBtn");
  const closeInspectorBtn = document.getElementById("closeInspectorBtn");
  const sortSelect = document.getElementById("sortSelect");
  const refreshSelect = document.getElementById("refreshSelect");
  const brandRefreshBtn = document.getElementById("brandRefreshBtn");

  if (brandRefreshBtn) {
    brandRefreshBtn.addEventListener("click", () => {
      window.location.reload();
    });
  }

  // Theme Switcher (persisted in localStorage)
  const applyTheme = (themeName) => {
    const valid = ["obsidian", "emerald", "daylight"].includes(themeName) ? themeName : "obsidian";
    document.documentElement.setAttribute("data-theme", valid);
    try {
      localStorage.setItem("netwatch_theme", valid);
    } catch (e) {}
    document.querySelectorAll(".theme-chip").forEach((chip) => {
      chip.classList.toggle("active", chip.dataset.setTheme === valid);
    });
    if (latestSnapshot?.timeline) {
      drawTrafficChart(latestSnapshot.timeline);
    }
  };
  try {
    applyTheme(localStorage.getItem("netwatch_theme") || "obsidian");
  } catch (e) {
    applyTheme("obsidian");
  }
  document.querySelectorAll(".theme-chip").forEach((chip) => {
    chip.addEventListener("click", () => applyTheme(chip.dataset.setTheme));
  });

  // LAN Quick Filter Toolbar
  document.querySelectorAll("#lanFilterPills .lan-filter-btn").forEach((fbtn) => {
    fbtn.addEventListener("click", () => {
      activeLanFilter = fbtn.dataset.lanFilter || "all";
      document.querySelectorAll("#lanFilterPills .lan-filter-btn").forEach((b) => {
        b.classList.toggle("active", b === fbtn);
      });
      renderLanStatus();
    });
  });

  sortSelect.addEventListener("change", (e) => {
    sortMode = e.target.value;
    renderAll();
  });

  refreshSelect.addEventListener("change", (e) => {
    refreshIntervalMs = parseInt(e.target.value, 10) || 5000;
    startPollingTimer();
  });

  searchInput.addEventListener("input", (e) => {
    searchQuery = e.target.value.trim();
    clearBtn.classList.toggle("hidden", !searchQuery);
    renderAll();
  });

  clearBtn.addEventListener("click", () => {
    searchInput.value = "";
    searchQuery = "";
    clearBtn.classList.add("hidden");
    renderAll();
  });

  loopbackToggle.addEventListener("change", (e) => {
    showLoopback = e.target.checked;
    fetchSnapshot();
  });

  const threatToggle = document.getElementById("threatShieldToggle");
  if (threatToggle) {
    threatToggle.addEventListener("change", async (e) => {
      await fetch("/api/firewall/threat_shield", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: e.target.checked }),
      });
      fetchSnapshot();
    });
  }

  const addCountryBtn = document.getElementById("addBlockCountryBtn");
  const countryIn = document.getElementById("blockCountryInput");
  if (addCountryBtn && countryIn) {
    const doAddCountry = async () => {
      const cc = countryIn.value.trim().toUpperCase();
      if (!cc) return;
      countryIn.value = "";
      await fetch("/api/firewall/country", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ country_code: cc, blocked: true }),
      });
      fetchSnapshot();
    };
    addCountryBtn.addEventListener("click", doAddCountry);
    countryIn.addEventListener("keydown", (e) => {
      if (e.key === "Enter") doAddCountry();
    });
  }

  pauseBtn.addEventListener("click", () => {
    isPaused = !isPaused;
    pauseBtn.textContent = isPaused ? "▶ Resume" : "⏸ Pause";
    document.getElementById("liveDot")?.classList.toggle("paused", isPaused);
    const chip = document.getElementById("liveStatusChip");
    if (chip) {
      chip.textContent = isPaused ? "⏸ PAUSED" : "● LIVE";
      chip.classList.toggle("paused", isPaused);
    }
    if (!isPaused) fetchSnapshot();
  });

  function closeInspector() {
    selectedConnKey = null;
    selectedAppName = null;
    selectedLanMac = null;
    document.getElementById("inspectorDrawer")?.classList.add("hidden");
  }

  closeInspectorBtn.addEventListener("click", closeInspector);

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeInspector();
      document.querySelectorAll("details.settings-popover[open]").forEach((d) => d.removeAttribute("open"));
    } else if (
      (e.key === "/" || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k")) &&
      !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName || "")
    ) {
      e.preventDefault();
      searchInput?.focus();
    }
  });

  document.addEventListener("click", (e) => {
    if (!e.target || !e.target.isConnected) return;
    document.querySelectorAll("details.settings-popover[open]").forEach((d) => {
      if (!d.contains(e.target)) d.removeAttribute("open");
    });
    const drawer = document.getElementById("inspectorDrawer");
    if (
      drawer &&
      !drawer.classList.contains("hidden") &&
      !drawer.contains(e.target) &&
      !e.target.closest(".app-card, .data-table tbody tr, .inspect-lan-btn")
    ) {
      closeInspector();
    }
  });

  function activateView(tabName) {
    activeTab = tabName;
    const isLiveView = ["apps", "connections", "destinations", "history"].includes(tabName);
    const isToolsView = ["speedtest", "toolkit"].includes(tabName);

    const liveOverview = document.getElementById("liveOverviewSection");
    if (liveOverview) {
      liveOverview.classList.toggle("hidden", !isLiveView);
    }

    const toolsSubtabs = document.getElementById("toolsSubtabsBar");
    if (toolsSubtabs) {
      toolsSubtabs.classList.toggle("hidden", !isToolsView);
    }

    const viewTitles = {
      apps: "Live Traffic Monitor",
      connections: "Active Socket Connections",
      destinations: "Geo-IP Firewall & Remote Servers",
      history: "Historical Connection Log",
      lan: "Wi-Fi Devices & Router Topology",
      parental: "Family DNS & Parental Control",
      usage: "Bandwidth Usage & Data Caps",
      speedtest: "Internet Bandwidth Speedtest",
      toolkit: "Network Diagnostics & Open Ports",
    };
    const titleEl = document.getElementById("activeViewTitle");
    if (titleEl) {
      titleEl.textContent = viewTitles[tabName] || "NetWatch Command Center";
    }

    const sectionMap = {
      apps: "monitor",
      connections: "monitor",
      destinations: "monitor",
      history: "monitor",
      lan: "lan",
      parental: "parental",
      usage: "usage",
      speedtest: "speedtest",
      toolkit: "toolkit",
    };
    const activeSection = sectionMap[tabName] || "monitor";
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.section === activeSection);
    });

    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabName);
    });

    document.querySelectorAll(".tab-view").forEach((v) => v.classList.remove("active"));
    const targetSection = document.getElementById(`tab-${tabName}`);
    if (targetSection) targetSection.classList.add("active");

    if (tabName === "history") {
      fetchHistory();
    } else if (tabName === "lan" || tabName === "parental") {
      fetchLanStatus();
    } else if (tabName === "usage") {
      fetchUsageLedger();
    } else if (tabName === "toolkit") {
      fetchToolkitStatus();
    } else if (tabName === "speedtest") {
      fetchSpeedtestStatus();
    } else {
      renderAll();
    }
  }

  window.activateNetWatchView = activateView;

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sec = btn.dataset.section;
      if (sec === "monitor") activateView(["apps", "connections", "destinations", "history"].includes(activeTab) ? activeTab : "apps");
      else if (sec === "tools") activateView(["speedtest", "toolkit"].includes(activeTab) ? activeTab : "speedtest");
      else activateView(btn.dataset.targetTab || sec);
    });
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activateView(btn.dataset.tab);
    });
  });

  // Parental Control 4-Section Sub-Tabs
  document.querySelectorAll("#parentalSubtabsBar .subtab-btn").forEach((pbtn) => {
    pbtn.addEventListener("click", async () => {
      const targetId = pbtn.dataset.ptab;
      if (!targetId) return;
      document.querySelectorAll("#parentalSubtabsBar .subtab-btn").forEach((b) => {
        b.classList.toggle("active", b === pbtn);
      });
      document.querySelectorAll(".psec-panel").forEach((p) => {
        p.classList.toggle("active", p.id === targetId);
      });
      if (targetId === "psec-reports") {
        const panel = document.getElementById("familyReportCardPanel");
        if (panel) {
          panel.classList.remove("hidden");
          panel.innerHTML = `<div class="cell-secondary">Loading 7-Day Family Activity Report Card &amp; 24-Hour Heatmap...</div>`;
          const r = await fetch("/api/parental/report");
          if (r.ok) renderFamilyReportCard(await r.json());
        }
      }
    });
  });

  const startSpeedtestBtn = document.getElementById("startSpeedtestBtn");
  if (startSpeedtestBtn) {
    startSpeedtestBtn.addEventListener("click", startSpeedtest);
  }

  const scanLanBtn = document.getElementById("scanLanBtn");
  if (scanLanBtn) {
    scanLanBtn.addEventListener("click", triggerLanScan);
  }

  const toggleRouterSetupBtn = document.getElementById("toggleRouterSetupBtn");
  if (toggleRouterSetupBtn) {
    toggleRouterSetupBtn.addEventListener("click", () => {
      const panel = document.getElementById("routerSetupPanel");
      if (panel) {
        panel.classList.toggle("hidden");
        if (!panel.classList.contains("hidden")) {
          renderRouterSetupPanel(true);
        }
      }
    });
  }

  initParentalControls();
  initToolkitListeners();
  fetchLanStatus();

  // Pause polling automatically when browser tab is in background
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !isPaused) {
      fetchSnapshot();
      if (activeTab === "history") fetchHistory();
      else if (activeTab === "lan" || activeTab === "parental") fetchLanStatus();
      else if (activeTab === "usage") fetchUsageLedger();
      else if (activeTab === "toolkit") fetchToolkitStatus();
    }
  });

  fetchSnapshot();
  startPollingTimer();
});

function startPollingTimer() {
  if (pollTimerId) clearInterval(pollTimerId);
  pollTimerId = setInterval(() => {
    if (!isPaused && !document.hidden) {
      fetchSnapshot();
      if (activeTab === "history") fetchHistory();
      else if (activeTab === "lan" || activeTab === "parental") fetchLanStatus();
      else if (activeTab === "usage") fetchUsageLedger();
      else if (activeTab === "toolkit") fetchToolkitStatus();
    }
  }, refreshIntervalMs);
}

const FRONTEND_VERSION = 35;

async function fetchSnapshot() {
  try {
    const res = await fetch(`/api/snapshot?loopback=${showLoopback ? "1" : "0"}`);
    if (!res.ok) return;
    latestSnapshot = await res.json();
    if (latestSnapshot.frontend_version && latestSnapshot.frontend_version > FRONTEND_VERSION) {
      window.location.reload();
      return;
    }
    renderAll();
  } catch (err) {
    console.error("Failed to fetch snapshot:", err);
  }
}

async function fetchHistory() {
  try {
    const res = await fetch("/api/history");
    if (!res.ok) return;
    latestHistory = await res.json();
    renderHistory();
  } catch (err) {
    console.error("Failed to fetch history:", err);
  }
}

function sortItems(list, nameKey) {
  const copy = [...list];
  if (sortMode === "name") {
    copy.sort((a, b) => String(a[nameKey] || "").localeCompare(String(b[nameKey] || "")));
  } else if (sortMode === "speed") {
    copy.sort(
      (a, b) =>
        b.up_bps + b.down_bps - (a.up_bps + a.down_bps) ||
        b.bytes_sent + b.bytes_received - (a.bytes_sent + a.bytes_received)
    );
  } else {
    // 'total' — stable sort by total bytes transferred, with name tie-breaker
    copy.sort(
      (a, b) =>
        b.bytes_sent + b.bytes_received - (a.bytes_sent + a.bytes_received) ||
        String(a[nameKey] || "").localeCompare(String(b[nameKey] || ""))
    );
  }
  return copy;
}

function renderAll() {
  if (!latestSnapshot) return;
  const s = latestSnapshot.summary;

  // Update KPIs
  document.getElementById("kpiUpSpeed").textContent = formatSpeed(s.up_bps);
  document.getElementById("kpiDownSpeed").textContent = formatSpeed(s.down_bps);
  const topMiniDown = document.getElementById("topMiniDown");
  const topMiniUp = document.getElementById("topMiniUp");
  if (topMiniDown) topMiniDown.textContent = `↓ ${formatSpeed(s.down_bps)}`;
  if (topMiniUp) topMiniUp.textContent = `↑ ${formatSpeed(s.up_bps)}`;
  document.getElementById("kpiTotalSent").textContent = formatBytes(s.total_sent);
  document.getElementById("kpiTotalRecv").textContent = formatBytes(s.total_recv);
  document.getElementById("kpiAppsCount").textContent = `${s.active_apps} Active App${s.active_apps === 1 ? "" : "s"}`;
  document.getElementById("kpiConnsCount").textContent = s.active_connections;
  document.getElementById("kpiDestsCount").textContent = s.unique_destinations;
  const threatToggle = document.getElementById("threatShieldToggle");
  if (threatToggle && s.threat_shield_enabled !== undefined) {
    threatToggle.checked = Boolean(s.threat_shield_enabled);
  }
  const sbShield = document.getElementById("sidebarShieldBadge");
  if (sbShield && s.threat_shield_enabled !== undefined) {
    sbShield.textContent = s.threat_shield_enabled ? "Protected" : "Disabled";
    sbShield.style.color = s.threat_shield_enabled ? "var(--down-color)" : "var(--warning)";
  }
  const bestRtt = s.min_rtt_ms !== undefined && s.min_rtt_ms !== null ? s.min_rtt_ms : s.avg_rtt_ms;
  document.getElementById("kpiAvgRtt").textContent = bestRtt !== null ? `${bestRtt} ms` : "—";
  const rttSub = document.getElementById("kpiRttSub");
  if (rttSub) {
    rttSub.textContent =
      s.avg_rtt_ms !== null ? `Best local ping (All-server avg: ${s.avg_rtt_ms} ms)` : "Best local round-trip time";
  }

  // Plain-English Summary Banner
  renderPlainBanner(latestSnapshot);

  // Precompute lowercase search query and browser domains string once per render pass
  _cachedSearchLower = searchQuery ? searchQuery.toLowerCase() : "";
  _cachedBrowserSitesText = _cachedSearchLower
    ? (latestSnapshot?.browser_websites?.unique_websites || [])
        .map((w) => `${w.domain} ${w.title || ""}`)
        .join(" ")
    : "";

  // Badges & Sorted Lists
  const filteredApps = _cachedSearchLower
    ? sortItems(latestSnapshot.apps.filter(matchesSearch), "app_name")
    : sortItems(latestSnapshot.apps, "app_name");
  const filteredConns = _cachedSearchLower
    ? sortItems(latestSnapshot.connections.filter(matchesSearch), "key")
    : sortItems(latestSnapshot.connections, "key");
  const filteredDests = _cachedSearchLower
    ? sortItems(latestSnapshot.destinations.filter(matchesSearch), "remote_ip")
    : sortItems(latestSnapshot.destinations, "remote_ip");

  document.getElementById("badgeApps").textContent = filteredApps.length;
  const badgeAppsSub = document.getElementById("badgeAppsSub");
  if (badgeAppsSub) badgeAppsSub.textContent = filteredApps.length;
  document.getElementById("badgeConns").textContent = filteredConns.length;
  document.getElementById("badgeDests").textContent = filteredDests.length;

  // Chart
  drawTrafficChart(latestSnapshot.timeline);

  // Only render the active tab to save browser DOM work!
  if (activeTab === "apps") {
    renderApps(filteredApps);
  } else if (activeTab === "connections") {
    renderConnections(filteredConns);
  } else if (activeTab === "destinations") {
    renderDestinations(filteredDests);
  }

  // Avoid clobbering active user input/select focus inside the inspector drawer during background polls
  const activeEl = document.activeElement;
  const inspectorBody = document.getElementById("inspectorBody");
  const isEditingInInspector =
    activeEl &&
    inspectorBody &&
    inspectorBody.contains(activeEl) &&
    (activeEl.tagName === "INPUT" || activeEl.tagName === "SELECT" || activeEl.tagName === "TEXTAREA");

  if (!isEditingInInspector) {
    if (selectedConnKey) {
      const found = latestSnapshot.connections.find((c) => c.key === selectedConnKey);
      if (found) renderInspector(found);
    } else if (selectedAppName) {
      const foundApp = latestSnapshot.apps.find((a) => a.app_name === selectedAppName);
      if (foundApp) renderAppInspector(foundApp);
    }
  }
}

function renderPlainBanner(snap) {
  const banner = document.getElementById("plainBanner");
  const activeApps = snap.apps.filter((a) => a.active_connections > 0);
  if (activeApps.length === 0) {
    banner.innerHTML = "Quiet right now — no active external connections.";
    return;
  }

  const topApp = activeApps[0];
  const topSpeed = topApp.up_bps + topApp.down_bps;
  const topDests = topApp.top_destinations.slice(0, 2).join(" & ");

  if (topSpeed > 1024) {
    banner.innerHTML = `<strong>${escapeHtml(topApp.app_name)}</strong> is active (↓ ${formatSpeed(topApp.down_bps)} • ↑ ${formatSpeed(topApp.up_bps)}) → <strong>${escapeHtml(topDests || "remote servers")}</strong>`;
  } else {
    const names = activeApps.slice(0, 3).map((a) => `<strong>${escapeHtml(a.app_name)}</strong>`).join(", ");
    banner.innerHTML = `<strong>${snap.summary.active_connections} connections</strong> across ${names}${activeApps.length > 3 ? ` +${activeApps.length - 3} more` : ""}`;
  }
}

function renderApps(apps) {
  const container = document.getElementById("appsContainer");
  if (apps.length === 0) {
    container.innerHTML = `<div class="kpi-card">No matching applications found.</div>`;
    return;
  }

  container.innerHTML = apps
    .map((app) => {
      const icon = CATEGORY_ICONS[app.category] || "📦";
      const isTransferring = app.up_bps + app.down_bps > 0;
      const bw = latestSnapshot?.browser_websites || {};
      const isBrowser = app.category === "browser" || app.app_name.toLowerCase().includes("firefox");
      let destItems = app.top_destinations || [];
      if (isBrowser && (bw.open_tabs?.length || bw.unique_websites?.length)) {
        const siteDomains = (bw.open_tabs?.length ? bw.open_tabs : bw.unique_websites)
          .slice(0, 3)
          .map((s) => `🌐 ${s.domain}`);
        destItems = [...new Set([...siteDomains, ...destItems])].slice(0, 4);
      } else {
        destItems = destItems.slice(0, 3);
      }
      const pills = destItems
        .map((d) => `<span class="dest-pill">${escapeHtml(d)}</span>`)
        .join("");
      const throttleBadge =
        app.throttle_pct && app.throttle_pct > 0
          ? `<span class="blocked-tag" style="margin-left:5px;background:rgba(245,158,11,0.16);border-color:#f59e0b;color:#fde68a">🐢 ${app.throttle_pct}%</span>`
          : "";
      const fwBadge = app.is_blocked
        ? `<span class="blocked-tag" style="margin-left:5px">🚫 Blocked</span>`
        : "";

      return `
        <div class="app-card ${isTransferring ? "active-traffic" : ""}" data-app="${escapeHtml(app.app_name)}">
          <div class="app-card-header">
            <div class="app-title-group">
              <div class="app-icon">${icon}</div>
              <div style="min-width:0">
                <div class="app-name">${escapeHtml(app.app_name)}${fwBadge}${throttleBadge}</div>
                <div class="app-meta">${app.active_connections} conn${app.active_connections === 1 ? "" : "s"} • ${formatBytes(app.bytes_sent + app.bytes_received)} total</div>
              </div>
            </div>
            <div style="display:flex;gap:4px;flex-shrink:0">
              <button class="btn-mini toggle-app-fw-btn" data-app="${escapeHtml(app.app_name)}" data-blocked="${app.is_blocked ? "1" : "0"}" title="Block or allow internet access" style="${app.is_blocked ? "border-color:#ef4444;color:#fca5a5" : ""}">
                ${app.is_blocked ? "Unblock" : "Block"}
              </button>
              <button class="btn-mini filter-app-conns-btn" data-app="${escapeHtml(app.app_name)}" title="View connections for this app">
                ↗
              </button>
            </div>
          </div>
          <div class="app-stats-strip">
            <span class="down-color">↓ ${formatSpeed(app.down_bps)} <span class="cell-secondary">(${formatBytes(app.bytes_received)})</span></span>
            <span class="up-color">↑ ${formatSpeed(app.up_bps)} <span class="cell-secondary">(${formatBytes(app.bytes_sent)})</span></span>
          </div>
          <div class="dest-pills">${pills || '<span class="dest-pill">Idle</span>'}</div>
        </div>
      `;
    })
    .join("");

  container.querySelectorAll(".app-card").forEach((card) => {
    card.addEventListener("click", () => {
      const appName = card.dataset.app;
      selectedConnKey = null;
      selectedLanMac = null;
      selectedAppName = appName;
      const foundApp = latestSnapshot.apps.find((a) => a.app_name === appName);
      if (foundApp) renderAppInspector(foundApp);
    });
  });

  container.querySelectorAll(".toggle-app-fw-btn").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const appName = btn.dataset.app;
      const isBlocked = btn.dataset.blocked === "1";
      await fetch("/api/firewall/app", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ app_name: appName, blocked: !isBlocked }),
      });
      fetchSnapshot();
    });
  });

  container.querySelectorAll(".filter-app-conns-btn").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const appName = btn.dataset.app;
      selectedConnKey = null;
      selectedLanMac = null;
      selectedAppName = appName;
      const foundApp = latestSnapshot.apps.find((a) => a.app_name === appName);
      if (foundApp) renderAppInspector(foundApp);
      const input = document.getElementById("searchInput");
      input.value = appName;
      searchQuery = appName;
      document.getElementById("clearSearchBtn").classList.remove("hidden");
      if (window.activateNetWatchView) window.activateNetWatchView("connections");
    });
  });
}

function renderConnections(conns) {
  const tbody = document.getElementById("connectionsTableBody");
  if (conns.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;padding:24px;color:var(--text-muted)">No matching connections right now.</td></tr>`;
    return;
  }

  tbody.innerHTML = conns
    .map((c) => {
      const icon = CATEGORY_ICONS[c.category] || "📦";
      const info = c.ip_info || {};
      const org = info.org || "External Server";
      const host = info.hostname && info.hostname !== "Resolving..." ? info.hostname : c.remote_ip;
      const location = [info.city, info.country].filter(Boolean).join(", ") || (c.scope === "lan" ? "Local Network" : "—");

      let rttClass = "rtt-good";
      if (c.rtt_ms > 120) rttClass = "rtt-bad";
      else if (c.rtt_ms > 50) rttClass = "rtt-warn";

      const badgeClass = c.scope === "lan" ? "lan" : c.category === "game" ? "game" : "";

      return `
        <tr data-key="${escapeHtml(c.key)}">
          <td>
            <div class="cell-primary">${icon} ${escapeHtml(c.app_name)}</div>
            <div class="cell-secondary">${escapeHtml(c.raw_proc)} ${c.pid ? `(PID ${c.pid})` : ""}</div>
          </td>
          <td>
            <span class="proto-badge ${badgeClass}">${escapeHtml(c.service)}</span>
            <div class="cell-secondary">${escapeHtml(c.proto)} :${c.remote_port}</div>
          </td>
          <td>
            <div class="cell-primary">${escapeHtml(org)}</div>
            <div class="cell-secondary">${escapeHtml(host)} (${escapeHtml(c.remote_ip)})</div>
          </td>
          <td>
            <div>${escapeHtml(location)}</div>
            <div class="cell-secondary">${escapeHtml(c.state)}</div>
          </td>
          <td class="num ${c.up_bps > 0 ? "up-color" : ""}">${c.up_bps > 0 ? "↑ " + formatSpeed(c.up_bps) : "—"}</td>
          <td class="num ${c.down_bps > 0 ? "down-color" : ""}">${c.down_bps > 0 ? "↓ " + formatSpeed(c.down_bps) : "—"}</td>
          <td class="num">
            <div>↑ ${formatBytes(c.bytes_sent)}</div>
            <div class="cell-secondary">↓ ${formatBytes(c.bytes_received)}</div>
          </td>
          <td class="num ${rttClass}">${c.rtt_ms !== null ? c.rtt_ms + " ms" : "—"}</td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-key]").forEach((row) => {
    row.addEventListener("click", () => {
      selectedAppName = null;
      selectedLanMac = null;
      selectedConnKey = row.dataset.key;
      const conn = latestSnapshot.connections.find((x) => x.key === selectedConnKey);
      if (conn) renderInspector(conn);
    });
  });
}

function buildBrowserWebsitesSectionHtml(bw) {
  const openTabs = bw?.open_tabs || [];
  const accessedPages = bw?.accessed_pages || [];
  if (openTabs.length === 0 && accessedPages.length === 0) {
    return "";
  }

  const openTabsHtml =
    openTabs.length > 0
      ? `
        <div style="margin-top:14px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
            <strong style="color:#34d399;font-size:13px">🟢 Currently Open Firefox Tabs (${openTabs.length})</strong>
          </div>
          <div class="site-feed-list" style="max-height:220px">
            ${openTabs
              .map(
                (t) => `
              <div class="site-feed-item" style="border-color:rgba(16,185,129,0.35)">
                <div style="min-width:0;flex:1">
                  <div class="cell-primary" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${escapeHtml(t.title)}">
                    🟢 ${escapeHtml(t.domain)}
                  </div>
                  <div class="cell-secondary" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${escapeHtml(t.url)}">
                    ${escapeHtml(t.title && t.title !== t.domain ? t.title : t.url)}
                  </div>
                </div>
                <span class="proto-badge" style="flex-shrink:0">OPEN TAB</span>
              </div>
            `
              )
              .join("")}
          </div>
        </div>
      `
      : "";

  const historyHtml =
    accessedPages.length > 0
      ? `
        <div style="margin-top:14px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
            <strong style="color:#34d399;font-size:13px">🌐 Every Accessed Website (${accessedPages.length})</strong>
          </div>
          <div class="site-feed-list" style="max-height:340px">
            ${accessedPages
              .map(
                (s) => `
              <div class="site-feed-item">
                <div style="min-width:0;flex:1">
                  <div class="cell-primary" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${escapeHtml(s.url)}">
                    ${s.is_open_tab ? "🟢 " : "🌐 "}${escapeHtml(s.domain)}
                  </div>
                  <div class="cell-secondary" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${escapeHtml(s.title)}">
                    ${escapeHtml(s.title && s.title !== s.domain ? s.title : s.url)}
                  </div>
                  <div class="cell-secondary" style="font-size:10.5px;opacity:0.8">
                    ${s.browser ? `[${escapeHtml(s.browser)}] • ` : ""}${formatTimeAgo(s.timestamp)}${s.visit_count > 1 ? ` • ${s.visit_count} visits` : ""}
                  </div>
                </div>
              </div>
            `
              )
              .join("")}
          </div>
        </div>
      `
      : "";

  return openTabsHtml + historyHtml;
}

function renderAppInspector(app) {
  const drawer = document.getElementById("inspectorDrawer");
  const body = document.getElementById("inspectorBody");
  drawer.classList.remove("hidden");

  const icon = CATEGORY_ICONS[app.category] || "📦";
  const isBrowser = app.category === "browser" || app.app_name.toLowerCase().includes("firefox");
  const bw = latestSnapshot?.browser_websites || {};
  const appConns = (latestSnapshot?.connections || []).filter((c) => c.app_name === app.app_name);

  const browserSitesHtml = isBrowser ? buildBrowserWebsitesSectionHtml(bw) : "";

  const connsListHtml =
    appConns.length > 0
      ? `
        <div style="margin-top:14px">
          <strong style="color:#34d399;font-size:13px">🔌 Active Server Connections (${appConns.length})</strong>
          <div class="site-feed-list" style="max-height:240px">
            ${appConns
              .map((c) => {
                const info = c.ip_info || {};
                const host = info.hostname && info.hostname !== "Resolving..." ? info.hostname : c.remote_ip;
                const org = info.org || c.service;
                return `
                  <div class="site-feed-item inspect-subconn-row" data-key="${escapeHtml(c.key)}" style="cursor:pointer">
                    <div style="min-width:0;flex:1">
                      <div class="cell-primary" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escapeHtml(org)}</div>
                      <div class="cell-secondary" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escapeHtml(host)} (${escapeHtml(c.remote_ip)}:${c.remote_port})</div>
                    </div>
                    <div class="num cell-secondary" style="flex-shrink:0">
                      ↓ ${formatBytes(c.bytes_received)}
                    </div>
                  </div>
                `;
              })
              .join("")}
          </div>
        </div>
      `
      : "";

  const primaryPid = (app.pids || [])[0] || 0;
  const curThrottle = app.throttle_pct || 0;
  const qosHtml =
    primaryPid > 1
      ? `
        <div class="schedule-box" style="margin-top:12px">
          <div style="font-weight:700;color:#34d399;font-size:12.5px;margin-bottom:6px">🐢 QoS Speed Limiter (PID ${primaryPid})</div>
          <div style="display:flex;gap:5px;flex-wrap:wrap">
            <button class="btn-mini app-qos-btn ${curThrottle === 0 ? "active" : ""}" data-pid="${primaryPid}" data-pct="0" style="${curThrottle === 0 ? "border-color:#10b981;color:#34d399" : ""}">100% (Full Speed)</button>
            <button class="btn-mini app-qos-btn" data-pid="${primaryPid}" data-pct="60" style="${curThrottle === 60 ? "border-color:#f59e0b;color:#fde68a" : ""}">60% Limit</button>
            <button class="btn-mini app-qos-btn" data-pid="${primaryPid}" data-pct="35" style="${curThrottle === 35 ? "border-color:#f59e0b;color:#fde68a" : ""}">35% Limit</button>
            <button class="btn-mini app-qos-btn" data-pid="${primaryPid}" data-pct="15" style="${curThrottle === 15 ? "border-color:#ef4444;color:#fca5a5" : ""}">15% (Strict Throttle)</button>
          </div>
        </div>
      `
      : "";

  body.innerHTML = `
    <div class="inspector-story">
      <div style="font-size:15px;font-weight:700;margin-bottom:4px">${icon} ${escapeHtml(app.app_name)}</div>
      <div class="cell-secondary">Process: <code>${escapeHtml(app.raw_proc)}</code> • ${app.active_connections} active connection${app.active_connections === 1 ? "" : "s"}</div>
      <div style="margin-top:8px">
        Total Sent: <strong class="up-color">↑ ${formatBytes(app.bytes_sent)}</strong> •
        Total Received: <strong class="down-color">↓ ${formatBytes(app.bytes_received)}</strong>
      </div>
    </div>
    ${qosHtml}
    ${browserSitesHtml}
    ${connsListHtml}
  `;

  body.querySelectorAll(".app-qos-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pid = parseInt(btn.dataset.pid, 10);
      const duty_pct = parseInt(btn.dataset.pct, 10);
      await fetch("/api/process/throttle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pid, duty_pct }),
      });
      fetchSnapshot();
    });
  });

  body.querySelectorAll(".inspect-subconn-row").forEach((row) => {
    row.addEventListener("click", () => {
      selectedAppName = null;
      selectedConnKey = row.dataset.key;
      const found = latestSnapshot.connections.find((x) => x.key === selectedConnKey);
      if (found) renderInspector(found);
    });
  });
}

function renderDestinations(dests) {
  const geoBar = document.getElementById("geoCountriesBar");
  if (geoBar && latestSnapshot) {
    const countries = latestSnapshot.geo_countries || [];
    const blockedSet = new Set(latestSnapshot.summary?.blocked_countries || []);
    const allCodes = new Set([...countries.map((c) => c.countryCode), ...blockedSet]);
    if (allCodes.size === 0) {
      geoBar.innerHTML = `<span class="cell-secondary">No external country connections yet.</span>`;
    } else {
      geoBar.innerHTML = Array.from(allCodes)
        .map((cc) => {
          const cObj = countries.find((x) => x.countryCode === cc);
          const isBlk = blockedSet.has(cc);
          const label = cObj ? `${cObj.country} (${cc}) • ${formatBytes(cObj.bytes)}` : `${cc} (Blocked)`;
          return `<button class="preset-chip geo-country-chip ${isBlk ? "blocked" : ""}" data-cc="${escapeHtml(cc)}" title="Click to ${isBlk ? "Unblock" : "Block"} all traffic to ${escapeHtml(cc)}">${isBlk ? "🚫 " : "🌍 "}${escapeHtml(label)}</button>`;
        })
        .join(" ");
      geoBar.querySelectorAll(".geo-country-chip").forEach((b) => {
        b.addEventListener("click", async () => {
          const cc = b.dataset.cc;
          const isBlk = b.classList.contains("blocked");
          await fetch("/api/firewall/country", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ country_code: cc, blocked: !isBlk }),
          });
          fetchSnapshot();
        });
      });
    }
  }

  const thBanner = document.getElementById("threatAlertsBanner");
  if (thBanner && latestSnapshot) {
    const thList = latestSnapshot.threat_alerts || [];
    if (thList.length === 0) {
      thBanner.classList.add("hidden");
    } else {
      thBanner.classList.remove("hidden");
      thBanner.innerHTML =
        `<div style="font-size:12px;color:#fca5a5;margin-bottom:4px"><strong>🛡️ Threat Shield &amp; Firewall Blocks (${thList.length}):</strong></div>` +
        `<div style="display:flex;flex-wrap:wrap;gap:5px">` +
        thList
          .slice(0, 8)
          .map(
            (t) =>
              `<span class="blocked-tag">🛑 ${escapeHtml(t.app_name)} → ${escapeHtml(t.target)} [${escapeHtml(t.threat_type)} • ${formatTimeAgo(t.timestamp)}]</span>`
          )
          .join(" ") +
        `</div>`;
    }
  }

  const tbody = document.getElementById("destinationsTableBody");
  if (dests.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;padding:24px;color:var(--text-muted)">No destinations found.</td></tr>`;
    return;
  }

  tbody.innerHTML = dests
    .map((d) => {
      const location = [d.city, d.country].filter(Boolean).join(", ") || "—";
      const totalSpeed = d.up_bps + d.down_bps;
      return `
        <tr data-ip="${escapeHtml(d.remote_ip)}">
          <td>
            <div class="cell-primary">${escapeHtml(d.org || "Unknown Provider")}</div>
            <div class="cell-secondary">${escapeHtml(d.asName || "")}</div>
          </td>
          <td>
            <div class="cell-primary">${escapeHtml(d.hostname || d.remote_ip)}</div>
            <div class="cell-secondary">${escapeHtml(d.remote_ip)}</div>
          </td>
          <td>${escapeHtml(location)}</td>
          <td>${escapeHtml(d.apps.join(", "))}</td>
          <td><span class="proto-badge">${escapeHtml(d.ports.join(", "))}</span></td>
          <td class="num">${totalSpeed > 0 ? formatSpeed(totalSpeed) : "Idle"}</td>
          <td class="num up-color">↑ ${formatBytes(d.bytes_sent)}</td>
          <td class="num down-color">↓ ${formatBytes(d.bytes_received)}</td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-ip]").forEach((row) => {
    row.addEventListener("click", () => {
      const ip = row.dataset.ip;
      const input = document.getElementById("searchInput");
      input.value = ip;
      searchQuery = ip;
      document.getElementById("clearSearchBtn").classList.remove("hidden");
      if (window.activateNetWatchView) window.activateNetWatchView("connections");
    });
  });
}

function renderHistory() {
  if (!latestHistory || !latestHistory.history) return;
  const tbody = document.getElementById("historyTableBody");
  const rows = latestHistory.history.filter(matchesSearch);
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;padding:24px;color:var(--text-muted)">No logged connections matching filter.</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .map((r) => {
      const info = r.ip_info || {};
      const location = [info.city, info.country].filter(Boolean).join(", ") || "—";
      return `
        <tr>
          <td class="cell-secondary">${formatTimeAgo(r.last_seen)}</td>
          <td>
            <div class="cell-primary">${escapeHtml(r.app_name)}</div>
            <div class="cell-secondary">${escapeHtml(r.raw_proc)}</div>
          </td>
          <td><span class="proto-badge">${escapeHtml(r.service)} (${r.remote_port})</span></td>
          <td>
            <div class="cell-primary">${escapeHtml(info.org || r.remote_ip)}</div>
            <div class="cell-secondary">${escapeHtml(info.hostname || "")} (${escapeHtml(r.remote_ip)})</div>
          </td>
          <td>${escapeHtml(location)}</td>
          <td class="num up-color">↑ ${formatBytes(r.bytes_sent)}</td>
          <td class="num down-color">↓ ${formatBytes(r.bytes_received)}</td>
          <td><span class="cell-secondary">${escapeHtml(r.state)}</span></td>
        </tr>
      `;
    })
    .join("");
}

function renderInspector(c) {
  const drawer = document.getElementById("inspectorDrawer");
  const body = document.getElementById("inspectorBody");
  drawer.classList.remove("hidden");

  const info = c.ip_info || {};
  const org = info.org || "an external server";
  const host = info.hostname && info.hostname !== "Resolving..." ? info.hostname : c.remote_ip;
  const loc = [info.city, info.country].filter(Boolean).join(", ") || "an unknown location";

  const encryptedNote =
    c.remote_port === 443 || c.service.includes("TLS") || c.service.includes("HTTPS")
      ? "The connection uses <strong>encrypted HTTPS/TLS</strong>, meaning the contents of what you are sending cannot be snooped on by third parties on your network."
      : `This connection uses <strong>${escapeHtml(c.service)} (${escapeHtml(c.proto)} port ${c.remote_port})</strong>.`;

  const isBrowser = c.category === "browser" || (c.app_name || "").toLowerCase().includes("firefox");
  const browserSitesHtml = isBrowser ? buildBrowserWebsitesSectionHtml(latestSnapshot?.browser_websites || {}) : "";

  body.innerHTML = `
    <div class="inspector-story">
      <strong>Plain-English Summary:</strong><br/>
      <strong>${escapeHtml(c.app_name)}</strong> (process <code>${escapeHtml(c.raw_proc)}</code>) is connected to
      <strong>${escapeHtml(org)}</strong> (<code>${escapeHtml(host)}</code>) located in <strong>${escapeHtml(loc)}</strong>.<br/><br/>
      ${encryptedNote}<br/><br/>
      So far over this connection, your computer has sent <strong>${formatBytes(c.bytes_sent)}</strong> and received <strong>${formatBytes(c.bytes_received)}</strong>.
    </div>

    ${browserSitesHtml}

    <div class="kv-list" style="margin-top:14px">
      <div class="kv-row"><span class="kv-key">Application</span><span class="kv-val">${escapeHtml(c.app_name)}</span></div>
      <div class="kv-row"><span class="kv-key">Process / PID</span><span class="kv-val">${escapeHtml(c.raw_proc)} (${c.pid || "—"})</span></div>
      <div class="kv-row"><span class="kv-key">Command</span><span class="kv-val">${escapeHtml(c.cmdline || c.raw_proc)}</span></div>
      <div class="kv-row"><span class="kv-key">Protocol / Service</span><span class="kv-val">${escapeHtml(c.proto)} / ${escapeHtml(c.service)}</span></div>
      <div class="kv-row"><span class="kv-key">Local Socket</span><span class="kv-val">${escapeHtml(c.local_ip)}:${c.local_port}</span></div>
      <div class="kv-row"><span class="kv-key">Remote IP &amp; Port</span><span class="kv-val">${escapeHtml(c.remote_ip)}:${c.remote_port}</span></div>
      <div class="kv-row"><span class="kv-key">Remote Hostname</span><span class="kv-val">${escapeHtml(info.hostname || "—")}</span></div>
      <div class="kv-row"><span class="kv-key">Organization / ISP</span><span class="kv-val">${escapeHtml(info.org || "—")}</span></div>
      <div class="kv-row"><span class="kv-key">Network (ASN)</span><span class="kv-val">${escapeHtml(info.asName || "—")}</span></div>
      <div class="kv-row"><span class="kv-key">Geo Location</span><span class="kv-val">${escapeHtml(loc)}</span></div>
      <div class="kv-row"><span class="kv-key">Live Upload</span><span class="kv-val up-color">${formatSpeed(c.up_bps)}</span></div>
      <div class="kv-row"><span class="kv-key">Live Download</span><span class="kv-val down-color">${formatSpeed(c.down_bps)}</span></div>
      <div class="kv-row"><span class="kv-key">Total Sent</span><span class="kv-val">${formatBytes(c.bytes_sent)}</span></div>
      <div class="kv-row"><span class="kv-key">Total Received</span><span class="kv-val">${formatBytes(c.bytes_received)}</span></div>
      <div class="kv-row"><span class="kv-key">Ping (RTT)</span><span class="kv-val">${c.rtt_ms !== null ? c.rtt_ms + " ms" : "—"}</span></div>
      <div class="kv-row"><span class="kv-key">Socket State</span><span class="kv-val">${escapeHtml(c.state)}</span></div>
    </div>
    ${
      c.pid && c.pid > 1
        ? `<div class="schedule-box" style="margin-top:12px">
             <div style="font-weight:700;color:#34d399;font-size:12.5px;margin-bottom:6px">🐢 QoS Process Bandwidth Limiter (PID ${c.pid})</div>
             <div style="display:flex;gap:5px;flex-wrap:wrap;margin-bottom:10px">
               <button class="btn-mini conn-qos-btn" data-pid="${c.pid}" data-pct="0" style="${!c.throttle_pct ? "border-color:#10b981;color:#34d399" : ""}">100% Full</button>
               <button class="btn-mini conn-qos-btn" data-pid="${c.pid}" data-pct="60" style="${c.throttle_pct === 60 ? "border-color:#f59e0b;color:#fde68a" : ""}">60%</button>
               <button class="btn-mini conn-qos-btn" data-pid="${c.pid}" data-pct="35" style="${c.throttle_pct === 35 ? "border-color:#f59e0b;color:#fde68a" : ""}">35%</button>
               <button class="btn-mini conn-qos-btn" data-pid="${c.pid}" data-pct="15" style="${c.throttle_pct === 15 ? "border-color:#ef4444;color:#fca5a5" : ""}">15% Strict</button>
             </div>
             <button id="killInspectorPidBtn" data-pid="${c.pid}" data-app="${escapeHtml(c.app_name)}" class="btn-mini" style="width:100%;border-color:rgba(239,68,68,0.45);color:#fca5a5;padding:8px">
               🛑 Terminate Process (${escapeHtml(c.raw_proc)} • PID ${c.pid})
             </button>
           </div>`
        : ""
    }
  `;

  body.querySelectorAll(".conn-qos-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pid = parseInt(btn.dataset.pid, 10);
      const duty_pct = parseInt(btn.dataset.pct, 10);
      await fetch("/api/process/throttle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pid, duty_pct }),
      });
      fetchSnapshot();
    });
  });

  const killBtn = document.getElementById("killInspectorPidBtn");
  if (killBtn) {
    killBtn.addEventListener("click", async () => {
      const pid = parseInt(killBtn.dataset.pid, 10);
      const appName = killBtn.dataset.app;
      if (!confirm(`Are you sure you want to terminate ${appName} (PID ${pid})?`)) return;
      const res = await fetch("/api/process/kill", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pid }),
      });
      const data = await res.json();
      alert(data.message || "Signal sent.");
      fetchSnapshot();
    });
  }
}

function drawTrafficChart(timeline) {
  const canvas = document.getElementById("trafficCanvas");
  if (!canvas || !timeline || timeline.length === 0) return;
  const ctx = canvas.getContext("2d");
  const w = canvas.width;
  const h = canvas.height;

  ctx.clearRect(0, 0, w, h);

  let maxVal = 10240; // min scale 10 KB/s
  for (const pt of timeline) {
    if (pt.down_bps > maxVal) maxVal = pt.down_bps;
    if (pt.up_bps > maxVal) maxVal = pt.up_bps;
  }
  maxVal *= 1.15;

  const cs = getComputedStyle(document.documentElement);
  const downHex = (cs.getPropertyValue("--down-color") || "#10b981").trim();
  const upHex = (cs.getPropertyValue("--up-color") || "#818cf8").trim();
  const mutedHex = (cs.getPropertyValue("--text-muted") || "#7c8ea6").trim();
  const borderCol = (cs.getPropertyValue("--border") || "rgba(148, 163, 184, 0.14)").trim();

  // Grid lines
  ctx.strokeStyle = borderCol;
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const y = (h / 4) * i;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  const drawSeries = (key, strokeColor, fillColor) => {
    ctx.beginPath();
    const step = w / Math.max(1, 59);
    const startIdx = 60 - timeline.length;

    timeline.forEach((pt, idx) => {
      const x = (startIdx + idx) * step;
      const y = h - (pt[key] / maxVal) * (h - 14) - 4;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2;
    ctx.stroke();

    // Fill area
    const lastX = (startIdx + timeline.length - 1) * step;
    const firstX = startIdx * step;
    ctx.lineTo(lastX, h);
    ctx.lineTo(firstX, h);
    ctx.closePath();
    ctx.fillStyle = fillColor;
    ctx.fill();
  };

  drawSeries("down_bps", downHex, "rgba(16, 185, 129, 0.18)");
  drawSeries("up_bps", upHex, "rgba(129, 140, 248, 0.14)");

  // Scale label
  ctx.fillStyle = mutedHex;
  ctx.font = "10px monospace";
  ctx.fillText(`Peak: ${formatSpeed(maxVal)}`, 4, 11);
}

// Router & LAN Devices functions
async function fetchLanStatus() {
  try {
    const res = await fetch("/api/lan/status");
    if (!res.ok) return;
    latestLan = await res.json();
    renderLanStatus();
    const hasPendingWork =
      Boolean(latestLan.scanning) || (latestLan.devices || []).some((d) => Boolean(d.force_huawei_pending));
    if (hasPendingWork && !lanPollTimer) {
      lanPollTimer = setInterval(fetchLanStatus, 1000);
    } else if (!hasPendingWork && lanPollTimer) {
      clearInterval(lanPollTimer);
      lanPollTimer = null;
    }
  } catch (err) {
    console.error("Failed to fetch LAN status:", err);
  }
}

async function triggerLanScan() {
  const btn = document.getElementById("scanLanBtn");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Scanning Wi-Fi / LAN...";
  }
  try {
    const res = await fetch("/api/lan/scan", { method: "POST" });
    if (res.ok) {
      latestLan = await res.json();
      renderLanStatus();
      if (!lanPollTimer) {
        lanPollTimer = setInterval(fetchLanStatus, 1000);
      }
    }
  } catch (err) {
    console.error("Failed to start LAN scan:", err);
  }
}

function renderLanStatus() {
  if (!latestLan) return;
  const badge = document.getElementById("badgeLan");
  if (badge) badge.textContent = latestLan.online_count || 0;

  const btn = document.getElementById("scanLanBtn");
  if (btn) {
    btn.disabled = latestLan.scanning;
    btn.textContent = latestLan.scanning ? "Scanning Wi-Fi..." : "↻ Scan Wi-Fi";
  }

  const titleEl = document.getElementById("lanRouterTitle");
  if (titleEl) {
    titleEl.textContent = `${latestLan.router_name} • Subnet ${latestLan.subnet} (Gateway ${latestLan.gateway_ip})`;
  }
  const sbGw = document.getElementById("sidebarGatewayIp");
  if (sbGw && latestLan.gateway_ip) {
    sbGw.textContent = latestLan.gateway_ip;
  }

  const metaEl = document.getElementById("lanScanMeta");
  if (metaEl) {
    const scanText = latestLan.last_scan ? `Last scanned ${formatTimeAgo(latestLan.last_scan)}` : "Initial scan running...";
    metaEl.textContent = `${latestLan.online_count} device${latestLan.online_count === 1 ? "" : "s"} online right now (${latestLan.total_devices} total known) • ${scanText} • Click any device row to inspect live websites & services`;
  }

  if (latestLan.parental) {
    renderParentalBar(latestLan.parental);
  }

  renderRoutersTopologyBar();
  renderRouterSetupPanel(false);

  const arpBanner = document.getElementById("arpSpoofBanner");
  if (arpBanner) {
    if (latestLan.arp_spoof_alert) {
      arpBanner.classList.remove("hidden");
      arpBanner.textContent = `🚨 ${latestLan.arp_spoof_alert}`;
    } else {
      arpBanner.classList.add("hidden");
      arpBanner.textContent = "";
    }
  }

  const presSec = document.getElementById("devicePresenceSection");
  if (presSec) {
    const pLog = latestLan.presence_log || [];
    if (pLog.length === 0) {
      presSec.classList.add("hidden");
    } else {
      presSec.classList.remove("hidden");
      const pills = pLog
        .slice(0, 8)
        .map((ev) => {
          const icon = ev.event_type === "went_offline" ? "⚪" : "🟢";
          const verb =
            ev.event_type === "joined_new"
              ? "joined Wi-Fi"
              : ev.event_type === "arrived_online"
              ? "arrived online"
              : "went offline";
          return `<span class="dest-pill">${icon} <strong>${escapeHtml(ev.device_name)}</strong> ${verb} (${formatTimeAgo(ev.timestamp)})</span>`;
        })
        .join(" ");
      presSec.innerHTML = `
        <div style="display:flex;align-items:center;flex-wrap:wrap;gap:6px">
          <span class="preset-label"><strong style="color:#6ee7b7">🕒 Device Presence Timeline:</strong></span>
          ${pills}
        </div>
      `;
    }
  }

  const tbody = document.getElementById("lanTableBody");
  if (!tbody) return;

  const allLanDevs = latestLan.devices || [];
  const matchesLanCategory = (d, cat) => {
    if (cat === "online") return Boolean(d.online);
    if (cat === "static") return !["router", "phone"].includes(d.device_type);
    if (cat === "huawei") return (d.connected_router || "").toLowerCase().includes("huawei");
    if (cat === "forced_huawei") return Boolean(d.force_huawei);
    if (cat === "gateway") {
      const rLow = (d.connected_router || "").toLowerCase();
      return !rLow.includes("huawei") && !rLow.includes("re505") && !rLow.includes("(ap)");
    }
    if (cat === "mobile") return d.device_type === "phone";
    return true;
  };

  // Update live counts on the Quick Filter Toolbar pills
  const filterLabels = {
    all: "All Devices",
    online: "● Online Only",
    static: "📺 Static (TV / PC / IoT)",
    huawei: "🛜 On Huawei BE3",
    forced_huawei: "🔒 Pinned to Huawei",
    gateway: "🏠 On FiberGateway",
    mobile: "📱 Phones",
  };
  document.querySelectorAll("#lanFilterPills .lan-filter-btn").forEach((b) => {
    const fKey = b.dataset.lanFilter || "all";
    const cnt = allLanDevs.filter((d) => matchesLanCategory(d, fKey)).length;
    const baseLbl = filterLabels[fKey] || b.textContent;
    b.innerHTML = `${baseLbl} <span class="badge" style="margin-left:4px">${cnt}</span>`;
  });

  const devices = allLanDevs.filter((d) => {
    if (!matchesLanCategory(d, activeLanFilter)) return false;
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    return [d.ip, d.mac, d.hostname, d.vendor, d.custom_name, d.device_type, d.connected_router, d.connected_interface]
      .filter(Boolean)
      .join(" ")
      .toLowerCase()
      .includes(q);
  });

  if (devices.length === 0) {
    tbody.innerHTML = `<tr><td colspan="9" style="text-align:center;padding:24px;color:var(--text-muted)">No LAN devices found. Click "Scan Wi-Fi / Router Now".</td></tr>`;
    return;
  }

  tbody.innerHTML = devices
    .map((d) => {
      const icon = DEVICE_TYPE_ICONS[d.device_type] || "📡";
      const roleLabels = {
        router: d.ip === latestLan.gateway_ip ? "Main Gateway Router" : "Bridged Router / Access Point",
        this_pc: "This Computer",
        iot: "Smart Home / IoT Device",
        phone: "Phone / Tablet / Mobile",
        tv: "Smart TV / Media",
        console: "Gaming Console",
        device: "Network Device",
      };
      const roleLabel = roleLabels[d.device_type] || "Network Device";
      const displayName = d.custom_name || d.hostname || roleLabel;
      const subName = d.custom_name && d.hostname ? `${d.hostname} • ${roleLabel}` : roleLabel;
      const devRuleCount = (latestLan.parental?.per_device_counts || {})[d.ip] || 0;
      const devPausedUntil = (latestLan.parental?.per_device_paused || {})[d.ip] || 0;
      const isDevPaused = devPausedUntil > Date.now() / 1000;
      const isUntrusted = d.trusted === false;
      const untrustedBadge = isUntrusted
        ? ` <span class="blocked-tag" style="margin-left:6px;background:rgba(245,158,11,0.2);border-color:#f59e0b;color:#fde68a">🚨 NEW / UNTRUSTED</span>`
        : "";
      const pauseBadge = isDevPaused
        ? ` <span class="blocked-tag" style="margin-left:6px">⏸️ ${escapeHtml(formatPauseRemaining(devPausedUntil))}</span>`
        : "";
      const devProfile = (latestLan.parental?.per_device_profiles || {})[d.ip] || "";
      const profileBadge = devProfile
        ? ` <span class="proto-badge" style="margin-left:6px">👤 ${escapeHtml(devProfile)}</span>`
        : "";
      const ruleBadge =
        devRuleCount > 0 ? ` <span class="blocked-tag" style="margin-left:6px">🛡️ ${devRuleCount} rules</span>` : "";

      const routerLabel = d.connected_router || latestLan.router_name || "Main Router";
      const ifaceLabel = d.connected_interface || (d.device_type === "this_pc" ? "Ethernet" : "Wi-Fi / LAN");
      const isBridgedRouter =
        routerLabel.toLowerCase().includes("huawei") ||
        routerLabel.toLowerCase().includes("(ap)") ||
        routerLabel.toLowerCase().includes("re505") ||
        (routerLabel !== (latestLan.router_name || "GEN8") && routerLabel !== "Main Gateway");
      const routerBadgeStyle = isBridgedRouter
        ? "background:rgba(59,130,246,0.16);border-color:rgba(96,165,250,0.45);color:#93c5fd"
        : "background:rgba(16,185,129,0.14);border-color:rgba(16,185,129,0.35);color:#34d399";
      const manualPin = d.router_manual ? ' <span title="Manually pinned router">📌</span>' : "";
      const forcedHuaweiBadge = d.force_huawei_pending
        ? ` <span class="proto-badge" style="margin-left:4px;background:rgba(245,158,11,0.2);border-color:#f59e0b;color:#fde68a" title="Applying Wi-Fi MAC deny rule on FiberGateway (~25s)...">⏳ Steering...</span>`
        : d.force_huawei
          ? ` <span class="proto-badge" style="margin-left:4px;background:rgba(139,92,246,0.22);border-color:#a78bfa;color:#ddd6fe" title="Hardware-forced to HUAWEI WiFi BE3 (blocked on FiberGateway Wi-Fi)">🔒 Forced Huawei</span>`
          : "";
      const isEthernetCabled =
        ifaceLabel.toLowerCase().includes("ethernet") && !ifaceLabel.toLowerCase().includes("bridged");
      const canForceHuawei =
        d.device_type !== "router" && d.device_type !== "this_pc" && (!isEthernetCabled || Boolean(d.force_huawei));

      return `
        <tr class="lan-device-row" data-ip="${escapeHtml(d.ip)}" data-mac="${escapeHtml(d.mac)}">
          <td>
            <span class="status-pill ${isDevPaused ? "paused" : d.online ? "online" : "offline"}">
              ${isDevPaused ? "⏸ PAUSED" : d.online ? "● ONLINE" : "○ OFFLINE"}
            </span>
          </td>
          <td>
            <div class="cell-primary">${icon} ${escapeHtml(displayName)}${profileBadge}${untrustedBadge}${pauseBadge}${ruleBadge}</div>
            <div class="cell-secondary">${escapeHtml(subName)}</div>
          </td>
          <td>
            <span class="proto-badge quick-switch-router-btn" data-mac="${escapeHtml(d.mac)}" data-router="${escapeHtml(routerLabel)}" title="Click to switch or inspect router assignment" style="${routerBadgeStyle}">
              🛜 ${escapeHtml(routerLabel)}${manualPin}
            </span>${forcedHuaweiBadge}
            <div class="cell-secondary" style="margin-top:2px">${escapeHtml(ifaceLabel)}</div>
          </td>
          <td style="font-family:var(--mono);font-weight:600">${escapeHtml(d.ip)}</td>
          <td>${escapeHtml(d.vendor)}</td>
          <td class="cell-secondary">${escapeHtml(d.mac)}</td>
          <td class="num ${d.ping_ms !== null ? "rtt-good" : "cell-secondary"}">${d.ping_ms !== null ? d.ping_ms + " ms" : "—"}</td>
          <td class="cell-secondary">${formatTimeAgo(d.last_seen)}</td>
          <td class="num">
            ${
              isUntrusted
                ? `<button class="btn-mini trust-lan-btn" data-mac="${escapeHtml(d.mac)}" data-trusted="1" style="margin-right:4px;border-color:#f59e0b;color:#fde68a">✓ Trust</button>`
                : ""
            }
            ${
              canForceHuawei
                ? `<button class="btn-mini force-huawei-lan-btn" data-mac="${escapeHtml(d.mac)}" data-forced="${d.force_huawei ? "1" : "0"}" title="${d.force_huawei ? "Hardware-pinned to HUAWEI WiFi BE3 (denied on FiberGateway Wi-Fi). Click to unpin." : "Force this stationary device onto HUAWEI WiFi BE3 by denying it on FiberGateway Wi-Fi"}" style="margin-right:4px;${d.force_huawei ? "background:rgba(139,92,246,0.22);border-color:#a78bfa;color:#ddd6fe" : "border-color:rgba(96,165,250,0.45);color:#93c5fd"}">${d.force_huawei_pending ? "⏳ Applying..." : d.force_huawei ? "🔒 Huawei Pinned" : "📌 Force Huawei"}</button>`
                : ""
            }
            <button class="btn-mini pause-lan-btn" data-ip="${escapeHtml(d.ip)}" data-paused="${isDevPaused ? "1" : "0"}" style="margin-right:4px">
              ${isDevPaused ? "▶ Resume" : "⏸ Pause"}
            </button>
            <button class="btn-mini inspect-lan-btn" data-ip="${escapeHtml(d.ip)}" data-mac="${escapeHtml(d.mac)}">
              ⚙️ Manage
            </button>
          </td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll(".lan-device-row").forEach((row) => {
    row.addEventListener("click", () => {
      inspectLanDevice(row.dataset.ip, row.dataset.mac);
    });
  });

  tbody.querySelectorAll(".trust-lan-btn").forEach((b) => {
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      await fetch("/api/lan/trust", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mac: b.dataset.mac, trusted: b.dataset.trusted === "1" }),
      });
      fetchLanStatus();
    });
  });

  tbody.querySelectorAll(".force-huawei-lan-btn").forEach((b) => {
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      const mac = b.dataset.mac;
      const nextForced = b.dataset.forced !== "1";
      b.textContent = "⏳ Applying...";
      b.disabled = true;
      try {
        const res = await fetch("/api/lan/force_huawei", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mac, forced: nextForced }),
        });
        const data = await res.json();
        if (!data.ok && data.error) {
          alert(data.error);
        }
      } catch (err) {
        console.error(err);
      }
      fetchLanStatus();
    });
  });

  tbody.querySelectorAll(".wol-lan-btn").forEach((b) => {
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      const mac = b.dataset.mac;
      b.textContent = "⚡ Sent!";
      await fetch("/api/lan/wol", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mac }),
      });
      setTimeout(() => {
        b.textContent = "⚡ Wake";
      }, 1500);
    });
  });

  tbody.querySelectorAll(".pause-lan-btn").forEach((b) => {
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      const ip = b.dataset.ip;
      const isPaused = b.dataset.paused === "1";
      await postParentalAction({ action: "pause", minutes: isPaused ? 0 : 99999, target_ip: ip });
      fetchLanStatus();
    });
  });

  tbody.querySelectorAll(".inspect-lan-btn").forEach((b) => {
    b.addEventListener("click", (e) => {
      e.stopPropagation();
      inspectLanDevice(b.dataset.ip, b.dataset.mac);
    });
  });

  tbody.querySelectorAll(".rename-lan-btn").forEach((b) => {
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      const mac = b.dataset.mac;
      const current = b.dataset.name;
      const newName = prompt(`Enter a friendly name for device (${mac}):`, current);
      if (newName === null) return;
      await fetch("/api/lan/rename", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mac, name: newName }),
      });
      fetchLanStatus();
    });
  });

  tbody.querySelectorAll(".quick-switch-router-btn").forEach((badge) => {
    badge.addEventListener("click", async (e) => {
      e.stopPropagation();
      const mac = badge.dataset.mac;
      const currentRouter = badge.dataset.router || "";
      const routerNames = (latestLan.routers || []).map((r) => r.name).filter(Boolean);
      if (routerNames.length >= 2) {
        // Cycle quickly between the available routers on click, or open inspector
        const idx = routerNames.indexOf(currentRouter);
        const nextRouter = routerNames[(idx + 1) % routerNames.length];
        await fetch("/api/lan/set_router", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mac, router_name: nextRouter, manual: true }),
        });
        fetchLanStatus();
      }
    });
  });
}

function renderRoutersTopologyBar() {
  const bar = document.getElementById("routersTopologyBar");
  if (!bar || !latestLan) return;
  const routers = latestLan.routers || [];
  if (routers.length === 0) {
    bar.classList.add("hidden");
    return;
  }
  bar.classList.remove("hidden");

  const pillsHtml = routers
    .map((r) => {
      const isBridged = r.role === "bridged_ap";
      const roleTag = isBridged ? "Bridged AP" : "Main Gateway";
      const badgeStyle = isBridged
        ? "background:rgba(59,130,246,0.16);border-color:rgba(96,165,250,0.45);color:#93c5fd"
        : "background:rgba(16,185,129,0.14);border-color:rgba(16,185,129,0.35);color:#34d399";
      const syncStatus = r.has_password
        ? r.last_status && r.last_status.startsWith("Synced")
          ? `✓ ${r.last_status}`
          : `⚠️ ${r.last_status || "Check login"}`
        : "🔒 Click to enter admin password & sync live clients";
      const countBadge = r.has_password && r.last_status && r.last_status.startsWith("Synced")
        ? `<span class="badge" style="background:rgba(0,0,0,0.35);color:#fff">${r.client_count || 0} connected</span>`
        : `<span class="badge" style="background:rgba(245,158,11,0.25);color:#fde68a">Login needed</span>`;
      return `
        <div class="dest-pill open-router-setup-pill" style="cursor:pointer;display:inline-flex;align-items:center;gap:8px;padding:6px 11px;border-radius:8px;${badgeStyle}" title="Click to configure ${escapeHtml(r.name)} login">
          <span>🛜 <strong>${escapeHtml(r.name)}</strong> <span style="opacity:0.8">(${escapeHtml(r.ip)} • ${roleTag})</span></span>
          ${countBadge}
          <span style="font-size:11px;opacity:0.85">${escapeHtml(syncStatus)}</span>
        </div>
      `;
    })
    .join(" ");

  bar.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
      <div style="display:flex;align-items:center;flex-wrap:wrap;gap:8px">
        <span class="preset-label"><strong style="color:var(--accent)">🛜 Active Routers (${routers.length}):</strong></span>
        ${pillsHtml}
      </div>
      <span class="cell-secondary" style="font-family:var(--font)">Tip: Click a router above (or <strong>🛜 Routers Setup</strong>) to enter your router password for live Wi-Fi client detection</span>
    </div>
  `;

  bar.querySelectorAll(".open-router-setup-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      const panel = document.getElementById("routerSetupPanel");
      if (panel) {
        panel.classList.remove("hidden");
        renderRouterSetupPanel(true);
      }
    });
  });
}

function renderRouterSetupPanel(forceRender = false) {
  const panel = document.getElementById("routerSetupPanel");
  if (!panel || !latestLan) return;
  if (panel.classList.contains("hidden") && !forceRender) return;

  // Don't overwrite if user is typing inside an input in routerSetupPanel
  const activeEl = document.activeElement;
  if (!forceRender && activeEl && panel.contains(activeEl) && (activeEl.tagName === "INPUT" || activeEl.tagName === "SELECT")) {
    return;
  }

  const routers = latestLan.routers || [];
  const cardsHtml = routers
    .map((r) => {
      const isBridged = r.role === "bridged_ap";
      const statusColor =
        r.last_status && r.last_status.startsWith("Synced")
          ? "#34d399"
          : r.last_status && r.last_status.startsWith("Auth error")
          ? "#fca5a5"
          : "var(--text-muted)";
      return `
        <div class="schedule-box router-config-card" data-ip="${escapeHtml(r.ip)}" style="padding:12px;gap:8px">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
            <div>
              <strong style="color:var(--text-main);font-size:13.5px">🛜 ${escapeHtml(r.name)} (${escapeHtml(r.ip)})</strong>
              <div class="cell-secondary">${isBridged ? "Bridged Router / Access Point" : "Main Gateway Router"} • MAC: ${escapeHtml(r.mac || "—")}</div>
            </div>
            <span class="proto-badge">${escapeHtml((r.router_type || "auto").toUpperCase())}</span>
          </div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:8px;margin-top:4px">
            <label style="font-size:11.5px;color:var(--text-muted);display:flex;flex-direction:column;gap:3px">
              Router Label
              <input type="text" class="time-input rcfg-name" value="${escapeHtml(r.name)}" placeholder="e.g. HUAWEI WiFi BE3 (AP)" />
            </label>
            <label style="font-size:11.5px;color:var(--text-muted);display:flex;flex-direction:column;gap:3px">
              Role
              <select class="time-input rcfg-role">
                <option value="gateway" ${r.role === "gateway" ? "selected" : ""}>Main Gateway Router</option>
                <option value="bridged_ap" ${r.role === "bridged_ap" ? "selected" : ""}>Bridged Router / AP</option>
              </select>
            </label>
            <label style="font-size:11.5px;color:var(--text-muted);display:flex;flex-direction:column;gap:3px">
              API Protocol
              <select class="time-input rcfg-type">
                <option value="huawei" ${r.router_type === "huawei" ? "selected" : ""}>Huawei HiLink / BE3</option>
                <option value="sagemcom" ${r.router_type === "sagemcom" ? "selected" : ""}>Sagemcom / Fiber Gateway</option>
                <option value="other" ${r.router_type === "other" ? "selected" : ""}>Standard / Manual AP</option>
              </select>
            </label>
            <label style="font-size:11.5px;color:var(--text-muted);display:flex;flex-direction:column;gap:3px">
              Admin Username
              <input type="text" class="time-input rcfg-user" value="${escapeHtml(r.username || (r.router_type === "sagemcom" ? "meo" : "admin"))}" />
            </label>
            <label style="font-size:11.5px;color:var(--text-muted);display:flex;flex-direction:column;gap:3px">
              Admin Password
              <input type="password" class="time-input rcfg-pass" value="${r.has_password ? "********" : ""}" placeholder="Enter router admin password" />
            </label>
          </div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:4px;flex-wrap:wrap">
            <span style="font-size:12px;color:${statusColor}" class="rcfg-status">${escapeHtml(r.last_status || "Enter admin password to auto-detect which devices are connected to this router")}</span>
            <button class="btn-mini rcfg-save-btn" style="border-color:#10b981;color:#34d399;padding:5px 12px">💾 Save &amp; Sync Clients</button>
          </div>
        </div>
      `;
    })
    .join("");

  panel.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
      <div>
        <div class="lan-title" style="font-size:14px">🛜 Multi-Router &amp; Bridged AP Client Detection</div>
        <div class="lan-subtitle">Enter the router admin password so NetWatch can query its live Wi-Fi client table and automatically tag which router each device is connected to.</div>
      </div>
      <button id="closeRouterSetupBtn" class="btn-mini">✕ Close</button>
    </div>
    <div style="display:flex;flex-direction:column;gap:10px">
      ${cardsHtml}
    </div>
  `;

  document.getElementById("closeRouterSetupBtn")?.addEventListener("click", () => {
    panel.classList.add("hidden");
  });

  panel.querySelectorAll(".router-config-card").forEach((card) => {
    const saveBtn = card.querySelector(".rcfg-save-btn");
    const statusSpan = card.querySelector(".rcfg-status");
    saveBtn?.addEventListener("click", async () => {
      const ip = card.dataset.ip;
      const name = card.querySelector(".rcfg-name")?.value || "";
      const role = card.querySelector(".rcfg-role")?.value || "";
      const router_type = card.querySelector(".rcfg-type")?.value || "";
      const username = card.querySelector(".rcfg-user")?.value || "";
      const password = card.querySelector(".rcfg-pass")?.value ?? "";
      saveBtn.disabled = true;
      saveBtn.textContent = "Syncing...";
      if (statusSpan) statusSpan.textContent = "Connecting to router API...";
      try {
        const res = await fetch("/api/lan/router_config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ip, name, role, router_type, username, password }),
        });
        const data = await res.json();
        if (data.status) {
          latestLan = data.status;
          renderLanStatus();
        }
        renderRouterSetupPanel(true);
      } catch (err) {
        if (statusSpan) statusSpan.textContent = "Error: " + err.message;
      } finally {
        saveBtn.disabled = false;
        saveBtn.textContent = "💾 Save & Sync Clients";
      }
    });
  });
}

const ALL_PRESET_CHIPS = [
  ["tiktok", "TikTok"],
  ["youtube", "YouTube"],
  ["instagram", "Instagram"],
  ["snapchat", "Snapchat"],
  ["discord", "Discord"],
  ["facebook", "Facebook"],
  ["twitter", "X / Twitter"],
  ["reddit", "Reddit"],
  ["whatsapp", "WhatsApp"],
  ["telegram", "Telegram"],
  ["twitch", "Twitch"],
  ["roblox", "Roblox"],
  ["fortnite", "Fortnite / Epic"],
  ["minecraft", "Minecraft"],
  ["steam", "Steam"],
  ["riot", "Riot / LoL / Valorant"],
  ["netflix", "Netflix"],
  ["disney", "Disney+"],
  ["jellyfin", "Jellyfin / Plex (LAN)"],
  ["chatgpt", "AI / ChatGPT"],
  ["gambling", "Gambling"],
];

function initParentalControls() {
  const familyToggle = document.getElementById("familySafeToggle");
  if (familyToggle) {
    familyToggle.addEventListener("change", async (e) => {
      const res = await postParentalAction({ action: "family_safe", enabled: e.target.checked });
      if (!res) e.target.checked = !e.target.checked;
      fetchLanStatus();
    });
  }

  const safeSearchToggle = document.getElementById("safeSearchToggle");
  if (safeSearchToggle) {
    safeSearchToggle.addEventListener("change", async (e) => {
      const res = await postParentalAction({ action: "safesearch", enabled: e.target.checked });
      if (!res) e.target.checked = !e.target.checked;
      fetchLanStatus();
    });
  }

  const adblockToggle = document.getElementById("adblockToggle");
  if (adblockToggle) {
    adblockToggle.addEventListener("change", async (e) => {
      const res = await postParentalAction({ action: "adblock", enabled: e.target.checked });
      if (!res) e.target.checked = !e.target.checked;
      fetchLanStatus();
    });
  }

  const vpnDohToggle = document.getElementById("vpnDohToggle");
  if (vpnDohToggle) {
    vpnDohToggle.addEventListener("change", async (e) => {
      const res = await postParentalAction({ action: "vpn_doh", enabled: e.target.checked });
      if (!res) e.target.checked = !e.target.checked;
      fetchLanStatus();
    });
  }

  const studyModeToggle = document.getElementById("studyModeToggle");
  if (studyModeToggle) {
    studyModeToggle.addEventListener("change", async (e) => {
      const res = await postParentalAction({ action: "study_mode", enabled: e.target.checked });
      if (!res) e.target.checked = !e.target.checked;
      fetchLanStatus();
    });
  }

  const screenLimitSelect = document.getElementById("globalScreenLimitSelect");
  if (screenLimitSelect) {
    screenLimitSelect.addEventListener("change", async (e) => {
      await postParentalAction({ action: "screen_limit", limit_mins: parseInt(e.target.value, 10) || 0 });
      fetchLanStatus();
    });
  }

  const globalPauseStBtn = document.getElementById("globalPauseScreenTimeBtn");
  if (globalPauseStBtn) {
    globalPauseStBtn.addEventListener("click", async () => {
      const isPausedNow = globalPauseStBtn.dataset.paused === "1";
      await postParentalAction({ action: "pause_screen_time", paused: !isPausedNow });
      fetchLanStatus();
    });
  }

  document.querySelectorAll(".bonus-time-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const add_mins = parseInt(btn.dataset.mins, 10) || 15;
      await postParentalAction({ action: "bonus_time", add_mins });
      fetchLanStatus();
    });
  });

  const addProfileBtn = document.getElementById("addFamilyProfileBtn");
  if (addProfileBtn) {
    addProfileBtn.addEventListener("click", async () => {
      const pName = prompt("👨‍👩‍👧‍👦 Enter a Family / Child Profile name (e.g. Leo's Devices, Kids):");
      if (!pName || !pName.trim()) return;
      const limitStr = prompt(`Daily Screen-Time Limit in minutes for "${pName.trim()}" (0 = Unlimited):`, "60");
      await postParentalAction({
        action: "profile_update",
        profile_name: pName.trim(),
        sub_action: "limit",
        limit_mins: parseInt(limitStr || "60", 10) || 0,
      });
      fetchLanStatus();
    });
  }

  const wlBtn = document.getElementById("addWhitelistBtn");
  const wlInput = document.getElementById("whitelistDomainInput");
  if (wlBtn && wlInput) {
    const doAddWl = async () => {
      const val = wlInput.value.trim();
      if (!val) return;
      wlInput.value = "";
      await postParentalAction({ action: "whitelist_add", domain: val });
      fetchLanStatus();
    };
    wlBtn.addEventListener("click", doAddWl);
    wlInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") doAddWl();
    });
  }

  const kwBtn = document.getElementById("addWatchKeywordBtn");
  const kwInput = document.getElementById("watchKeywordInput");
  if (kwBtn && kwInput) {
    const doAddKw = async () => {
      const val = kwInput.value.trim();
      if (!val) return;
      kwInput.value = "";
      await postParentalAction({ action: "watch_keyword_add", keyword: val });
      fetchLanStatus();
    };
    kwBtn.addEventListener("click", doAddKw);
    kwInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") doAddKw();
    });
  }

  const saveCapsBtn = document.getElementById("saveDataCapsBtn");
  if (saveCapsBtn) {
    saveCapsBtn.addEventListener("click", async () => {
      const daily_cap_mb = parseInt(document.getElementById("dailyCapInput")?.value || "0", 10) || 0;
      const monthly_cap_mb = parseInt(document.getElementById("monthlyCapInput")?.value || "0", 10) || 0;
      const r = await fetch("/api/usage/caps", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ daily_cap_mb, monthly_cap_mb }),
      });
      if (r.ok) renderUsageLedger(await r.json());
    });
  }

  const whBtn = document.getElementById("saveWebhookBtn");
  const whIn = document.getElementById("webhookUrlInput");
  if (whBtn && whIn) {
    whBtn.addEventListener("click", async () => {
      await postParentalAction({ action: "set_webhook", webhook_url: whIn.value.trim() });
      alert(whIn.value.trim() ? "✓ Phone Webhook saved and test notification sent!" : "Webhook removed.");
      fetchLanStatus();
    });
  }

  const genRewardBtn = document.getElementById("generateRewardCodeBtn");
  if (genRewardBtn) {
    genRewardBtn.addEventListener("click", async () => {
      const minsStr = prompt("🎁 Generate a 1-time Chore/Study Reward Code!\nHow many minutes of Bonus Screen Time should this code grant?", "30");
      if (!minsStr) return;
      const res = await postParentalAction({
        action: "generate_reward",
        reward_type: "bonus_time",
        minutes: parseInt(minsStr, 10) || 30,
      });
      if (res && res.reward_codes && res.reward_codes[0]) {
        const c = res.reward_codes[0];
        alert(`🎁 Reward Code Created: ${c.code}\n\nGive this code to your child — they can enter it on the Blocked Website page (/blocked) for +${c.minutes} mins of screen time!`);
      }
      fetchLanStatus();
    });
  }

  const backupBtn = document.getElementById("backupConfigBtn");
  if (backupBtn) {
    backupBtn.addEventListener("click", async () => {
      const choice = prompt(
        "💾 NetWatch Config Backup & Restore:\nType 'export' to download a backup JSON file, or paste a backup JSON string here to restore:",
        "export"
      );
      if (!choice) return;
      if (choice.trim().toLowerCase() === "export") {
        const r = await fetch("/api/parental/backup");
        if (!r.ok) return;
        const data = await r.json();
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `netwatch-backup-${new Date().toISOString().slice(0, 10)}.json`;
        a.click();
      } else {
        try {
          const parsed = JSON.parse(choice);
          const resData = await postParentalAction({
            action: "restore_backup",
            backup: parsed,
          });
          if (resData && resData.ok !== false) {
            alert("✓ NetWatch Parental Control backup restored!");
            fetchLanStatus();
          }
        } catch (err) {
          alert("Invalid JSON backup string.");
        }
      }
    });
  }

  const pinLockBtn = document.getElementById("pinLockBtn");
  if (pinLockBtn) {
    pinLockBtn.addEventListener("click", async () => {
      const isEnabled = Boolean(latestLan?.parental?.pin_enabled);
      if (isEnabled) {
        const cur = unlockedPin || prompt("🔒 Enter current Parental Control PIN:");
        if (cur === null) return;
        const next = prompt("Enter a new 4-digit PIN (or leave blank to remove PIN lock):", "");
        if (next === null) return;
        const res = await fetch("/api/parental/block", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "set_pin", pin: cur.trim(), new_pin: next.trim() }),
        });
        if (res.status === 403) {
          alert("Incorrect current PIN.");
          return;
        }
        unlockedPin = next.trim();
        fetchLanStatus();
      } else {
        const next = prompt("🔒 Set a 4-digit PIN to lock Parental Controls:");
        if (!next || !next.trim()) return;
        unlockedPin = next.trim();
        await fetch("/api/parental/block", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "set_pin", pin: "", new_pin: unlockedPin }),
        });
        fetchLanStatus();
      }
    });
  }

  document.querySelectorAll(".global-pause-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const mins = parseInt(btn.dataset.mins, 10) || 0;
      await postParentalAction({ action: "pause", minutes: mins });
      fetchLanStatus();
    });
  });

  const saveBedtime = async () => {
    const enabled = Boolean(document.getElementById("bedtimeToggle")?.checked);
    const start = document.getElementById("bedtimeStart")?.value || "22:00";
    const end = document.getElementById("bedtimeEnd")?.value || "07:00";
    const weekend_start = document.getElementById("bedtimeWeekendStart")?.value || "23:30";
    const weekend_end = document.getElementById("bedtimeWeekendEnd")?.value || "08:30";
    await postParentalAction({
      action: "schedule",
      schedule_type: "bedtime",
      enabled,
      start,
      end,
      weekend_start,
      weekend_end,
    });
    fetchLanStatus();
  };
  document.getElementById("bedtimeToggle")?.addEventListener("change", saveBedtime);
  document.getElementById("saveBedtimeBtn")?.addEventListener("click", saveBedtime);

  const saveHomework = async () => {
    const enabled = Boolean(document.getElementById("homeworkToggle")?.checked);
    const start = document.getElementById("homeworkStart")?.value || "15:00";
    const end = document.getElementById("homeworkEnd")?.value || "17:30";
    const weekend_enabled = Boolean(document.getElementById("homeworkWeekendToggle")?.checked);
    await postParentalAction({
      action: "schedule",
      schedule_type: "homework",
      enabled,
      start,
      end,
      weekend_enabled,
    });
    fetchLanStatus();
  };
  document.getElementById("homeworkToggle")?.addEventListener("change", saveHomework);
  document.getElementById("homeworkWeekendToggle")?.addEventListener("change", saveHomework);
  document.getElementById("saveHomeworkBtn")?.addEventListener("click", saveHomework);

  const enable53Btn = document.getElementById("enablePort53Btn");
  if (enable53Btn) {
    enable53Btn.addEventListener("click", async () => {
      enable53Btn.disabled = true;
      enable53Btn.textContent = "Unlocking Port 53...";
      await postParentalAction({ action: "enable_port53" });
      enable53Btn.disabled = false;
      fetchLanStatus();
    });
  }

  const targetDevSel = document.getElementById("blockerTargetDeviceSelect");
  if (targetDevSel) {
    targetDevSel.addEventListener("change", () => {
      if (latestLan?.parental) {
        renderParentalBar(latestLan.parental);
      }
    });
  }

  document.querySelectorAll("#psec-blocker .preset-chip").forEach((chip) => {
    if (!chip.dataset.baseLabel) {
      chip.dataset.baseLabel = chip.textContent.trim();
    }
    chip.addEventListener("click", async () => {
      const preset = chip.dataset.preset;
      if (!preset) return;
      const target_ip = document.getElementById("blockerTargetDeviceSelect")?.value || "";
      const isBlocked = chip.classList.contains("blocked");
      const isAllowedTimer = chip.dataset.allowanceActive === "1";
      const sel = resolveRuleActionSelection(document.getElementById("blockDurationSelect"));
      if (!sel) return;

      if (sel.mode === "allow" && !isAllowedTimer) {
        // Start an allowance countdown timer (Even if it was blocked or unblocked, allow for X mins then auto-block!)
        await postParentalAction({ action: "allow_for", domain: preset, minutes: sel.minutes, target_ip });
      } else if (isBlocked || isAllowedTimer) {
        await postParentalAction({ action: "remove", domain: preset, target_ip });
      } else {
        await postParentalAction({ action: "add", domain: preset, minutes: sel.minutes, target_ip });
      }
      fetchLanStatus();
    });
  });

  const addBtn = document.getElementById("addBlockDomainBtn");
  const input = document.getElementById("blockDomainInput");
  if (addBtn && input) {
    const doAdd = async () => {
      const val = input.value.trim();
      if (!val) return;
      const target_ip = document.getElementById("blockerTargetDeviceSelect")?.value || "";
      const sel = resolveRuleActionSelection(document.getElementById("blockDurationSelect"));
      if (!sel) return;
      input.value = "";
      if (sel.mode === "allow") {
        await postParentalAction({ action: "allow_for", domain: val, minutes: sel.minutes, target_ip });
      } else {
        await postParentalAction({ action: "add", domain: val, minutes: sel.minutes, target_ip });
      }
      fetchLanStatus();
    };
    addBtn.addEventListener("click", doAdd);
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") doAdd();
    });
  }
}

function renderParentalBar(p) {
  const statusEl = document.getElementById("parentalDnsStatus");
  const enable53Btn = document.getElementById("enablePort53Btn");
  const familyToggle = document.getElementById("familySafeToggle");
  const safeSearchToggle = document.getElementById("safeSearchToggle");
  const adblockToggle = document.getElementById("adblockToggle");
  const vpnDohToggle = document.getElementById("vpnDohToggle");
  const studyModeToggle = document.getElementById("studyModeToggle");
  const pinLockBtn = document.getElementById("pinLockBtn");

  if (familyToggle) familyToggle.checked = Boolean(p.family_safe_mode);
  if (safeSearchToggle) safeSearchToggle.checked = Boolean(p.safesearch_mode);
  if (adblockToggle) adblockToggle.checked = Boolean(p.adblock_mode);
  if (vpnDohToggle) vpnDohToggle.checked = Boolean(p.block_vpn_doh);
  if (studyModeToggle) studyModeToggle.checked = Boolean(p.study_mode);
  if (pinLockBtn) {
    pinLockBtn.textContent = p.pin_enabled ? "🔒 PIN Lock Active (Change/Remove)" : "🔓 Set PIN Lock";
  }

  const studyBadge = document.getElementById("studyModeActiveBadge");
  if (studyBadge) studyBadge.classList.toggle("hidden", !p.study_active_now);

  const st = p.screen_time || {};
  const stBadge = document.getElementById("screenLimitActiveBadge");
  if (stBadge) stBadge.classList.toggle("hidden", !st.exceeded);
  const stUsedEl = document.getElementById("globalScreenTimeUsed");
  if (stUsedEl) {
    const eff = st.effective_limit_mins || 0;
    const pausedTxt = st.paused ? " • ⏸ PAUSED" : "";
    stUsedEl.textContent = eff > 0
      ? `${st.used_mins || 0}m / ${eff}m (${st.bonus_mins ? `+${st.bonus_mins}m bonus` : `${st.remaining_mins}m left`}${pausedTxt})`
      : `${st.used_mins || 0}m active today${pausedTxt}`;
    stUsedEl.style.color = st.exceeded ? "#fca5a5" : st.paused ? "#fde68a" : "#34d399";
  }
  const globalPauseStBtn = document.getElementById("globalPauseScreenTimeBtn");
  if (globalPauseStBtn) {
    globalPauseStBtn.dataset.paused = st.paused ? "1" : "0";
    globalPauseStBtn.textContent = st.paused ? "▶ Resume Timer" : "⏸ Pause Timer";
    globalPauseStBtn.style.borderColor = st.paused ? "#10b981" : "";
    globalPauseStBtn.style.color = st.paused ? "#34d399" : "";
  }
  const stSelect = document.getElementById("globalScreenLimitSelect");
  if (stSelect && document.activeElement !== stSelect) {
    stSelect.value = String(st.limit_mins || 0);
  }

  // Render Family Profiles Bar
  const profBar = document.getElementById("familyProfilesBar");
  if (profBar) {
    const profiles = p.family_profiles || [];
    if (profiles.length === 0) {
      profBar.innerHTML = `<span class="cell-secondary">None yet</span>`;
    } else {
      profBar.innerHTML = profiles
        .map((fp) => {
          const cnt = (fp.member_ips || []).length;
          const usedM = fp.used_mins_today || 0;
          return `
            <span class="proto-badge" style="display:inline-flex;align-items:center;gap:6px;padding:3px 9px">
              👤 <strong>${escapeHtml(fp.profile_name)}</strong> (${cnt} dev • ${usedM}m / ${fp.daily_limit_mins || "∞"}m)
              <button class="btn-mini prof-pause-btn" data-prof="${escapeHtml(fp.profile_name)}" data-paused="${fp.is_paused ? "1" : "0"}" style="padding:1px 6px;font-size:10.5px">${fp.is_paused ? "▶ Resume" : "⏸ Pause"}</button>
              <button class="btn-mini prof-bonus-btn" data-prof="${escapeHtml(fp.profile_name)}" style="padding:1px 6px;font-size:10.5px" title="Grant +15m bonus to this child profile">+15m</button>
              <button class="btn-mini prof-del-btn" data-prof="${escapeHtml(fp.profile_name)}" style="padding:1px 5px;font-size:10.5px;color:#fca5a5" title="Delete profile">✕</button>
            </span>
          `;
        })
        .join("");

      profBar.querySelectorAll(".prof-pause-btn").forEach((b) => {
        b.addEventListener("click", async () => {
          const isP = b.dataset.paused === "1";
          await postParentalAction({
            action: "profile_update",
            profile_name: b.dataset.prof,
            sub_action: "pause",
            minutes: isP ? 0 : 99999,
          });
          fetchLanStatus();
        });
      });
      profBar.querySelectorAll(".prof-bonus-btn").forEach((b) => {
        b.addEventListener("click", async () => {
          await postParentalAction({
            action: "profile_update",
            profile_name: b.dataset.prof,
            sub_action: "bonus",
            add_mins: 15,
          });
          fetchLanStatus();
        });
      });
      profBar.querySelectorAll(".prof-del-btn").forEach((b) => {
        b.addEventListener("click", async () => {
          await postParentalAction({
            action: "profile_update",
            profile_name: b.dataset.prof,
            sub_action: "delete",
          });
          fetchLanStatus();
        });
      });
    }
  }

  // Render Live Kid Unlock Requests Banner
  const reqBanner = document.getElementById("unlockRequestsBanner");
  if (reqBanner) {
    const reqs = p.unlock_requests || [];
    if (reqs.length === 0) {
      reqBanner.classList.add("hidden");
      reqBanner.innerHTML = "";
    } else {
      reqBanner.classList.remove("hidden");
      reqBanner.innerHTML =
        `<div style="font-weight:700;color:#34d399;margin-bottom:6px">🙋 Pending Kid Unlock Requests (${reqs.length}):</div>` +
        reqs
          .map(
            (r) => `
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:4px 0;border-top:1px dashed rgba(26,41,33,0.8)">
            <div>
              <strong>${escapeHtml(r.device_name)}</strong> (${escapeHtml(r.client_ip)}) asks to unlock <code>${escapeHtml(r.domain)}</code>
              <span class="cell-secondary"> — "${escapeHtml(r.reason)}" (${formatTimeAgo(r.timestamp)})</span>
            </div>
            <div style="display:flex;gap:6px">
              <button class="btn-mini resolve-req-btn" data-id="${r.id}" data-approve="1" data-mins="30" style="border-color:#10b981;color:#34d399" title="Temporarily allow for 30 minutes, then auto-block again">⏱️ Allow 30m</button>
              <button class="btn-mini resolve-req-btn" data-id="${r.id}" data-approve="1" data-mins="0" style="border-color:#10b981;color:#34d399">✓ Always Allow</button>
              <button class="btn-mini resolve-req-btn" data-id="${r.id}" data-approve="0" data-mins="0" style="border-color:#ef4444;color:#fca5a5">✕ Deny</button>
            </div>
          </div>
        `
          )
          .join("");
      reqBanner.querySelectorAll(".resolve-req-btn").forEach((b) => {
        b.addEventListener("click", async () => {
          await postParentalAction({
            action: "resolve_request",
            request_id: parseInt(b.dataset.id, 10),
            approve: b.dataset.approve === "1",
            temp_minutes: parseInt(b.dataset.mins || "0", 10),
          });
          fetchLanStatus();
        });
      });
    }
  }

  const pauseBadge = document.getElementById("globalPauseStatusBadge");
  const resumeBtn = document.getElementById("globalResumeBtn");
  if (pauseBadge) {
    if (p.is_paused) {
      pauseBadge.className = "status-pill paused";
      pauseBadge.textContent = `⏸ ${formatPauseRemaining(p.paused_until)}`;
      if (resumeBtn) resumeBtn.classList.remove("hidden");
    } else {
      pauseBadge.className = "status-pill online";
      pauseBadge.textContent = "● Internet Allowed";
      if (resumeBtn) resumeBtn.classList.add("hidden");
    }
  }

  const bt = p.bedtime_schedule || {};
  const btToggle = document.getElementById("bedtimeToggle");
  const btStart = document.getElementById("bedtimeStart");
  const btEnd = document.getElementById("bedtimeEnd");
  const btWeStart = document.getElementById("bedtimeWeekendStart");
  const btWeEnd = document.getElementById("bedtimeWeekendEnd");
  const btBadge = document.getElementById("bedtimeActiveBadge");
  if (btToggle) btToggle.checked = Boolean(bt.enabled);
  if (btStart && document.activeElement !== btStart && bt.start) btStart.value = bt.start;
  if (btEnd && document.activeElement !== btEnd && bt.end) btEnd.value = bt.end;
  if (btWeStart && document.activeElement !== btWeStart && bt.weekend_start) btWeStart.value = bt.weekend_start;
  if (btWeEnd && document.activeElement !== btWeEnd && bt.weekend_end) btWeEnd.value = bt.weekend_end;
  if (btBadge) btBadge.classList.toggle("hidden", !p.bedtime_active_now);

  const hw = p.homework_schedule || {};
  const hwToggle = document.getElementById("homeworkToggle");
  const hwStart = document.getElementById("homeworkStart");
  const hwEnd = document.getElementById("homeworkEnd");
  const hwWeToggle = document.getElementById("homeworkWeekendToggle");
  const hwBadge = document.getElementById("homeworkActiveBadge");
  if (hwToggle) hwToggle.checked = Boolean(hw.enabled);
  if (hwStart && document.activeElement !== hwStart && hw.start) hwStart.value = hw.start;
  if (hwEnd && document.activeElement !== hwEnd && hw.end) hwEnd.value = hw.end;
  if (hwWeToggle) hwWeToggle.checked = Boolean(hw.weekend_enabled);
  if (hwBadge) hwBadge.classList.toggle("hidden", !p.homework_active_now);

  // Render Custom Whitelist & Safety Watchlist Keyword Tags
  const wlTags = document.getElementById("customWhitelistTags");
  if (wlTags) {
    const wl = p.custom_whitelist || [];
    wlTags.innerHTML = wl
      .map(
        (d) =>
          `<span class="proto-badge" style="display:inline-flex;align-items:center;gap:4px">✓ ${escapeHtml(d)} <button data-rmwl="${escapeHtml(d)}" style="background:none;border:none;color:#34d399;cursor:pointer">✕</button></span>`
      )
      .join("");
    wlTags.querySelectorAll("button[data-rmwl]").forEach((b) => {
      b.addEventListener("click", async () => {
        await postParentalAction({ action: "whitelist_remove", domain: b.dataset.rmwl });
        fetchLanStatus();
      });
    });
  }

  const kwTags = document.getElementById("customWatchKeywordTags");
  if (kwTags) {
    const kws = p.custom_watch_keywords || [];
    kwTags.innerHTML = kws
      .map(
        (k) =>
          `<span class="blocked-tag" style="background:rgba(245,158,11,0.16);border-color:#f59e0b;color:#fde68a">🔔 ${escapeHtml(k)} <button data-rmkw="${escapeHtml(k)}" style="color:#fde68a">✕</button></span>`
      )
      .join("");
    kwTags.querySelectorAll("button[data-rmkw]").forEach((b) => {
      b.addEventListener("click", async () => {
        await postParentalAction({ action: "watch_keyword_remove", keyword: b.dataset.rmkw });
        fetchLanStatus();
      });
    });
  }

  // Render Safety Watchlist Alert Hits
  const safetySec = document.getElementById("safetyAlertsSection");
  if (safetySec) {
    const alerts = p.safety_alerts || [];
    if (alerts.length === 0) {
      safetySec.classList.add("hidden");
      safetySec.innerHTML = "";
    } else {
      safetySec.classList.remove("hidden");
      const pills = alerts
        .slice(0, 8)
        .map(
          (a) =>
            `<span class="blocked-tag" style="background:rgba(245,158,11,0.18);border-color:#f59e0b;color:#fde68a">⚠️ ${escapeHtml(a.domain)} [${escapeHtml(a.category)} • ${escapeHtml(a.client_ip)} • ${formatTimeAgo(a.timestamp)}]</span>`
        )
        .join(" ");
      safetySec.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
          <span class="preset-label"><strong style="color:#fde68a">🔔 Safety Watchlist Alerts (${alerts.length}):</strong></span>
          <div style="display:flex;flex-wrap:wrap;gap:6px;flex:1">${pills}</div>
          <button id="clearSafetyAlertsBtn" class="btn-mini">Clear Alerts</button>
        </div>
      `;
      document.getElementById("clearSafetyAlertsBtn")?.addEventListener("click", async () => {
        await postParentalAction({ action: "clear_safety_alerts" });
        fetchLanStatus();
      });
    }
  }

  if (statusEl) {
    if (p.dns_active) {
      statusEl.innerHTML = `<span class="down-color">● Parental Control Active on <strong>This PC (Ethernet)</strong> &amp; Wi-Fi DNS (<strong>${escapeHtml(p.dns_server_ip)}:53</strong>)</span> — Point any phone/tablet or your Home Router LAN DNS to <strong>${escapeHtml(p.dns_server_ip)}</strong> to filter Wi-Fi devices too.`;
      if (enable53Btn) enable53Btn.classList.add("hidden");
    } else if (p.local_pc_linked) {
      statusEl.innerHTML = `<span class="down-color">● Active on <strong>This PC (Ethernet)</strong></span> — Blocks &amp; website logging are live on this computer! To also filter other phones/tablets on Wi-Fi, click <strong>Activate Port 53 for Wi-Fi</strong> and set router/phone DNS to <strong>${escapeHtml(p.dns_server_ip)}</strong>.`;
      if (enable53Btn) {
        enable53Btn.classList.remove("hidden");
        enable53Btn.textContent = "Activate Port 53 for Wi-Fi";
      }
    } else {
      statusEl.innerHTML = `To capture live websites from other phones/tablets on Wi-Fi, click <strong>Activate Port 53 DNS</strong> (or run <code>netwatch enable-dns</code>), then set the device or router DNS to <strong>${escapeHtml(p.dns_server_ip)}</strong>.`;
      if (enable53Btn) {
        enable53Btn.classList.remove("hidden");
        enable53Btn.textContent = "Activate Port 53 DNS";
      }
    }
  }

  // Populate Target Device selector in App & Website Blocker
  const targetDevSel = document.getElementById("blockerTargetDeviceSelect");
  if (targetDevSel && document.activeElement !== targetDevSel) {
    const prevVal = targetDevSel.value || "";
    const lanDevs = (latestLan?.devices || []).filter((d) => d.device_type !== "router");
    const optsHtml =
      `<option value="">🌐 All Network Devices</option>` +
      lanDevs
        .map((d) => {
          const icon = DEVICE_TYPE_ICONS[d.device_type] || "📡";
          const lbl = d.custom_name || d.hostname || d.ip;
          const onlineDot = d.online ? "● " : "";
          return `<option value="${escapeHtml(d.ip)}" ${d.ip === prevVal ? "selected" : ""}>${onlineDot}${icon} ${escapeHtml(lbl)} (${escapeHtml(d.ip)})</option>`;
        })
        .join("");
    targetDevSel.innerHTML = optsHtml;
    targetDevSel.value = prevVal;
  }

  const selectedTargetIp = targetDevSel?.value || "";
  const activePresets = new Set(
    selectedTargetIp
      ? (p.all_device_active_presets || {})[selectedTargetIp] || []
      : p.active_presets || []
  );
  const allowedPresets = selectedTargetIp
    ? (p.all_device_allowed_presets || {})[selectedTargetIp] || {}
    : p.allowed_presets || {};
  document.querySelectorAll("#psec-blocker .preset-chip").forEach((chip) => {
    const presetKey = chip.dataset.preset;
    const baseLabel = chip.dataset.baseLabel || chip.textContent.trim();
    chip.dataset.baseLabel = baseLabel;
    const allowExp = allowedPresets[presetKey] || 0;
    const allowRem = allowExp ? formatBlockRemaining(allowExp) : "";
    const blocked = activePresets.has(presetKey) && !allowRem;
    chip.classList.toggle("blocked", blocked);
    chip.dataset.allowanceActive = allowRem ? "1" : "0";
    if (allowRem) {
      chip.style.borderColor = "#10b981";
      chip.style.background = "rgba(16, 185, 129, 0.18)";
      chip.style.color = "#6ee7b7";
      chip.innerHTML = `⏳ ${escapeHtml(baseLabel)} (<span data-countdown-until="${allowExp}">${escapeHtml(allowRem)}</span>)`;
    } else {
      chip.style.borderColor = "";
      chip.style.background = "";
      chip.style.color = "";
      chip.textContent = blocked ? `🚫 ${baseLabel}` : baseLabel;
    }
  });

  const summaryBadge = document.getElementById("parentalSummaryCount");
  if (summaryBadge) {
    const ruleCnt =
      (p.blocked_domains?.length || 0) +
      (p.bedtime_schedule?.enabled ? 1 : 0) +
      (p.homework_schedule?.enabled ? 1 : 0) +
      (p.family_safe_mode ? 1 : 0) +
      (p.safesearch_mode ? 1 : 0) +
      (p.adblock_mode ? 1 : 0) +
      (p.block_vpn_doh ? 1 : 0) +
      (p.study_mode ? 1 : 0) +
      ((p.screen_time?.limit_mins || 0) > 0 ? 1 : 0);
    summaryBadge.textContent = String(ruleCnt);
  }

  const whIn = document.getElementById("webhookUrlInput");
  if (whIn && document.activeElement !== whIn && p.webhook_url !== undefined) {
    whIn.value = p.webhook_url || "";
  }

  const rcBar = document.getElementById("rewardCodesBar");
  if (rcBar) {
    const codes = p.reward_codes || [];
    if (codes.length === 0) {
      rcBar.classList.add("hidden");
    } else {
      rcBar.classList.remove("hidden");
      rcBar.innerHTML =
        `<span class="preset-label">🎁 Active Unredeemed Reward Codes:</span>` +
        codes
          .map(
            (c) =>
              `<span class="proto-badge">🎟️ <strong>${escapeHtml(c.code)}</strong> (+${c.minutes}m bonus)</span>`
          )
          .join(" ");
    }
  }

  const renderAllowanceTimersBar = (el) => {
    if (!el) return;
    const tus = (p.temp_unblocks || []).filter((t) => !selectedTargetIp || (t.client_ip || "") === selectedTargetIp);
    if (tus.length === 0) {
      el.classList.add("hidden");
      el.innerHTML = "";
    } else {
      el.classList.remove("hidden");
      el.innerHTML =
        `<span class="preset-label" style="color:#6ee7b7">⏳ Active Usage Countdown Timers (Auto-Blocks at 0m):</span>` +
        tus
          .map((t) => {
            const remTxt = formatBlockRemaining(t.expires_at);
            const devObj = t.client_ip ? (latestLan?.devices || []).find((x) => x.ip === t.client_ip) : null;
            const devLabel = devObj ? devObj.custom_name || devObj.hostname || t.client_ip : t.client_ip;
            const devSuffix = t.client_ip ? ` on ${devLabel}` : " (All Devices)";
            const pausedAttr = t.paused ? 'data-countdown-paused="1"' : "";
            const pausedLabel = t.paused ? " (⏸ PAUSED)" : "";
            return `<span class="proto-badge" style="border-color:rgba(16,185,129,0.5);color:${t.paused ? "#fde68a" : "#6ee7b7"}">⏳ <strong>${escapeHtml(t.domain)}</strong>${escapeHtml(devSuffix)} — <span data-countdown-until="${t.expires_at}" ${pausedAttr}>${escapeHtml(remTxt)}</span>${pausedLabel} before block <button data-pausetu="${escapeHtml(t.domain)}" data-ip="${escapeHtml(t.client_ip || "")}" data-paused="${t.paused ? "1" : "0"}" title="${t.paused ? "Resume countdown timer" : "Pause countdown timer"}" style="background:none;border:none;color:#fde68a;cursor:pointer;font-weight:700;margin-left:4px">${t.paused ? "▶ Resume" : "⏸ Pause"}</button><button data-extend15="${escapeHtml(t.domain)}" data-ip="${escapeHtml(t.client_ip || "")}" title="Add +15 minutes" style="background:none;border:none;color:#34d399;cursor:pointer;font-weight:700;margin-left:4px">+15m</button><button data-blocknow="${escapeHtml(t.domain)}" data-ip="${escapeHtml(t.client_ip || "")}" title="End timer & block immediately" style="background:none;border:none;color:#fca5a5;cursor:pointer;margin-left:3px">🚫 Block Now</button></span>`;
          })
          .join(" ");
      el.querySelectorAll("button[data-pausetu]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const dom = btn.dataset.pausetu;
          const cip = btn.dataset.ip || "";
          const isPausedNow = btn.dataset.paused === "1";
          await postParentalAction({ action: "pause_temp_unblock", domain: dom, paused: !isPausedNow, target_ip: cip });
          fetchLanStatus();
        });
      });
      el.querySelectorAll("button[data-extend15]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const dom = btn.dataset.extend15;
          const cip = btn.dataset.ip || "";
          const curItem = tus.find((x) => x.domain === dom && (x.client_ip || "") === cip);
          const curRemMins = curItem ? Math.max(0, Math.ceil((curItem.expires_at - Date.now() / 1000) / 60)) : 0;
          await postParentalAction({ action: "allow_for", domain: dom, minutes: curRemMins + 15, target_ip: cip });
          fetchLanStatus();
        });
      });
      el.querySelectorAll("button[data-blocknow]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await postParentalAction({ action: "add", domain: btn.dataset.blocknow, target_ip: btn.dataset.ip || "", minutes: 0 });
          fetchLanStatus();
        });
      });
    }
  };
  renderAllowanceTimersBar(document.getElementById("tempUnblocksBar"));
  renderAllowanceTimersBar(document.getElementById("activeAllowanceTimersBar"));

  const bar = document.getElementById("blockedDomainsBar");
  if (bar) {
    const rules = selectedTargetIp
      ? (p.all_device_blocked_domains || {})[selectedTargetIp] || []
      : p.blocked_domains || [];
    const timedMap = selectedTargetIp
      ? (p.all_device_timed_blocks || {})[selectedTargetIp] || {}
      : p.timed_blocks || {};
    if (rules.length === 0) {
      bar.classList.add("hidden");
      bar.innerHTML = "";
    } else {
      bar.classList.remove("hidden");
      const targetDevObj = selectedTargetIp ? (latestLan?.devices || []).find((x) => x.ip === selectedTargetIp) : null;
      const targetScopeLabel = selectedTargetIp
        ? `on ${targetDevObj?.custom_name || targetDevObj?.hostname || selectedTargetIp}`
        : "Across Network";
      bar.innerHTML =
        `<span class="preset-label">Blocked Domains ${escapeHtml(targetScopeLabel)} (${rules.length}):</span>` +
        rules
          .map((d) => {
            const expTs = timedMap[d];
            const remTxt = expTs ? formatBlockRemaining(expTs) : "";
            const timerHtml = remTxt
              ? ` <span style="color:#fde68a;font-size:10.5px;margin-left:2px" title="Timed block — will automatically unblock when timer expires">(⏱️ <span data-countdown-until="${expTs}">${escapeHtml(remTxt)}</span>)</span>`
              : "";
            return `<span class="blocked-tag">🚫 ${escapeHtml(d)}${timerHtml} <button data-temp30="${escapeHtml(d)}" title="Allow for 30 minutes then auto-block" style="color:#6ee7b7;margin-left:3px">30m</button><button data-unblock="${escapeHtml(d)}" title="Unblock now">✕</button></span>`;
          })
          .join("");
      bar.querySelectorAll("button[data-unblock]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await postParentalAction({ action: "remove", domain: btn.dataset.unblock, target_ip: selectedTargetIp });
          fetchLanStatus();
        });
      });
      bar.querySelectorAll("button[data-temp30]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await postParentalAction({ action: "temp_unblock", domain: btn.dataset.temp30, minutes: 30, target_ip: selectedTargetIp });
          fetchLanStatus();
        });
      });
    }
  }

  const actSection = document.getElementById("blockedActivitySection");
  if (actSection) {
    const bs = p.blocked_summary || {};
    const topBlk = bs.top_blocked || [];
    const recBlk = bs.recent_blocked || [];
    if (topBlk.length === 0 && recBlk.length === 0) {
      actSection.classList.add("hidden");
      actSection.innerHTML = "";
    } else {
      actSection.classList.remove("hidden");
      const topPills = topBlk
        .slice(0, 6)
        .map(
          (item) =>
            `<span class="blocked-tag">🚫 ${escapeHtml(item.domain)} (${item.count}x • ${formatTimeAgo(item.last_seen)})</span>`
        )
        .join(" ");
      actSection.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
          <span class="preset-label"><strong style="color:#fca5a5">📊 Blocked Attempts (Last 24h: ${bs.total_blocked_24h || 0}):</strong></span>
          <div style="display:flex;flex-wrap:wrap;gap:6px;flex:1">${topPills}</div>
        </div>
      `;
    }
  }
}

function build24hHeatmapHtml(buckets) {
  if (!buckets || buckets.length === 0) return "";
  const maxCnt = Math.max(1, ...buckets.map((b) => b.count || 0));
  const bars = buckets
    .map((b) => {
      const pct = Math.max(4, Math.round(((b.count || 0) / maxCnt) * 48));
      const isNight = b.hour >= 22 || b.hour <= 6;
      const color = b.count === 0 ? "var(--border)" : isNight ? "var(--warning)" : "var(--down-color)";
      return `
        <div style="display:flex;flex-direction:column;align-items:center;flex:1;gap:3px" title="${b.label} — ${b.count} queries${isNight && b.count > 0 ? " (Late Night Activity)" : ""}">
          <div style="width:100%;max-width:16px;height:48px;display:flex;align-items:flex-end;justify-content:center">
            <div style="width:100%;height:${pct}px;background:${color};border-radius:3px 3px 0 0"></div>
          </div>
          <span style="font-size:9.5px;color:var(--text-muted);font-family:var(--mono)">${String(b.hour).padStart(2, "0")}</span>
        </div>
      `;
    })
    .join("");
  return `
    <div style="margin-top:8px">
      <div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--text-muted);margin-bottom:4px">
        <span>🕒 24-Hour Time-of-Day Activity Heatmap (00:00 – 23:00)</span>
        <span><i style="color:var(--down-color)">■</i> Daytime &nbsp; <i style="color:var(--warning)">■</i> Late-Night (22:00–06:00)</span>
      </div>
      <div style="display:flex;align-items:flex-end;gap:3px;background:var(--bg-base);border:1px solid var(--border);padding:8px 10px;border-radius:8px">
        ${bars}
      </div>
    </div>
  `;
}

function renderFamilyReportCard(rep) {
  const panel = document.getElementById("familyReportCardPanel");
  if (!panel) return;
  const topVisited = (rep.top_domains_7d || [])
    .slice(0, 8)
    .map((d) => `<span class="dest-pill">🌐 ${escapeHtml(d.domain)} (${d.queries})</span>`)
    .join(" ");
  const topBlocked = (rep.top_blocked_7d || [])
    .slice(0, 8)
    .map((d) => `<span class="blocked-tag">🚫 ${escapeHtml(d.domain)} (${d.attempts}x)</span>`)
    .join(" ");
  const stDevs = (rep.screen_time_7d || [])
    .map((s) => `<span class="proto-badge">📱 ${escapeHtml(s.client_ip)}: ${s.minutes_7d} mins</span>`)
    .join(" ");
  const remoteUrl = latestLan?.parental?.remote_url || `http://${window.location.host}/remote`;

  panel.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
      <div>
        <strong style="color:#34d399;font-size:14px">📋 7-Day Family Activity Report Card &amp; Mobile Parent Remote</strong>
        <div class="cell-secondary">Safety Watchlist Hits (7d): <strong>${rep.safety_alerts_7d || 0}</strong> • Threat Shield Blocks (7d): <strong>${rep.threat_alerts_7d || 0}</strong> • Phone Remote URL: <a href="${escapeHtml(remoteUrl)}" target="_blank" style="color:#34d399">${escapeHtml(remoteUrl)}</a></div>
      </div>
      <button id="closeReportCardBtn" class="btn-mini">↻ Refresh</button>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:8px">
      <div>
        <div class="preset-label" style="margin-bottom:4px">Top Visited Websites (7 Days):</div>
        <div style="display:flex;flex-wrap:wrap;gap:4px">${topVisited || '<span class="cell-secondary">None yet</span>'}</div>
      </div>
      <div>
        <div class="preset-label" style="margin-bottom:4px">Top Blocked Attempts &amp; Screen-Time (7 Days):</div>
        <div style="display:flex;flex-wrap:wrap;gap:4px">${topBlocked} ${stDevs}</div>
      </div>
    </div>
    ${build24hHeatmapHtml(rep.hourly_heatmap_24h || [])}
  `;
  document.getElementById("closeReportCardBtn")?.addEventListener("click", async () => {
    const r = await fetch("/api/parental/report");
    if (r.ok) renderFamilyReportCard(await r.json());
  });
}

async function inspectLanDevice(ip, mac) {
  selectedConnKey = null;
  selectedAppName = null;
  selectedLanMac = mac;
  const drawer = document.getElementById("inspectorDrawer");
  const body = document.getElementById("inspectorBody");
  // Preserve <details> open state and scroll position across LAN device inspector re-renders
  const prevDetailsOpen = body.querySelector("details.clean-details")?.hasAttribute("open") || false;
  const prevScrollTop = drawer.scrollTop;
  const isAlreadyShowingDevice =
    !drawer.classList.contains("hidden") && body.dataset.inspectMac === String(mac || "");
  drawer.classList.remove("hidden");
  if (!isAlreadyShowingDevice) {
    body.innerHTML = `<div class="inspector-story">Scanning device <strong>${escapeHtml(ip)}</strong> for open services and website activity...</div>`;
  }

  try {
    const res = await fetch(`/api/lan/inspect?ip=${encodeURIComponent(ip)}&mac=${encodeURIComponent(mac)}`);
    if (!res.ok) return;
    const data = await res.json();
    body.dataset.inspectMac = String(mac || "");
    renderLanDeviceInspector(data, prevDetailsOpen);
    if (isAlreadyShowingDevice) {
      drawer.scrollTop = prevScrollTop;
    }
  } catch (err) {
    body.innerHTML = `<div class="inspector-story">Failed to inspect device: ${escapeHtml(err.message)}</div>`;
  }
}

function renderLanDeviceInspector(data, preserveDetailsOpen = false) {
  const body = document.getElementById("inspectorBody");
  const d = data.device || {};
  const icon = DEVICE_TYPE_ICONS[d.device_type] || "📡";
  const name = d.custom_name || d.hostname || d.ip;
  const services = data.open_services || [];
  const dnsSites = data.dns_websites || [];
  const browserWebsites = data.browser_websites || {};
  const liveConns = data.live_connections || [];
  const p = data.parental || {};

  const servicesHtml =
    services.length > 0
      ? services.map((s) => `<span class="proto-badge" style="margin:2px">${escapeHtml(s.service)} (:${s.port})</span>`).join(" ")
      : `<span class="cell-secondary">No open network ports exposed (Stealth / Standard Client)</span>`;

  const devActivePresets = new Set(p.device_active_presets || []);
  const devAllowedPresets = p.device_allowed_presets || {};
  const devRules = p.device_blocked_domains || [];
  const devTimedBlocks = p.device_timed_blocks || {};
  const devTempUnblocks = (p.temp_unblocks || []).filter((t) => t.client_ip === d.ip);
  const devFamilySafe = Boolean(p.device_family_safe);
  const devSafeSearch = Boolean(p.device_safesearch);
  const devStudyMode = Boolean(p.device_study_mode);
  const devProfile = p.device_profile || "";
  const devSt = p.device_screen_time || {};
  const allProfiles = p.family_profiles || [];
  const devIsPaused = Boolean(p.device_is_paused);
  const devPausedUntil = p.device_paused_until || 0;
  const devSch = p.device_schedule || {};
  const bs = p.blocked_summary || {};
  const devTopBlocked = bs.top_blocked || [];

  const devPresetChipsHtml = ALL_PRESET_CHIPS
    .map(([key, label]) => {
      const allowExp = devAllowedPresets[key] || 0;
      const allowRem = allowExp ? formatBlockRemaining(allowExp) : "";
      const isBlk = devActivePresets.has(key) && !allowRem;
      if (allowRem) {
        return `<button class="preset-chip dev-preset-chip" data-preset="${key}" data-allowance-active="1" style="border-color:#10b981;background:rgba(16,185,129,0.18);color:#6ee7b7">⏳ ${label} (<span data-countdown-until="${allowExp}">${escapeHtml(allowRem)}</span>)</button>`;
      }
      return `<button class="preset-chip dev-preset-chip ${isBlk ? "blocked" : ""}" data-preset="${key}">${isBlk ? "🚫 " : ""}${label}</button>`;
    })
    .join(" ");

  const devAllowanceTagsHtml =
    devTempUnblocks.length > 0
      ? `<div class="blocked-domains-bar" style="margin-top:8px;background:rgba(16,185,129,0.08);border-color:rgba(16,185,129,0.4)">` +
        `<span class="preset-label" style="color:#6ee7b7">⏳ Active Usage Timers:</span> ` +
        devTempUnblocks
          .map((t) => {
            const remTxt = formatBlockRemaining(t.expires_at);
            const pausedAttr = t.paused ? 'data-countdown-paused="1"' : "";
            const pausedLbl = t.paused ? " ⏸ PAUSED" : "";
            return `<span class="proto-badge" style="border-color:rgba(16,185,129,0.5);color:${t.paused ? "#fde68a" : "#6ee7b7"}">⏳ ${escapeHtml(t.domain)} (<span data-countdown-until="${t.expires_at}" ${pausedAttr}>${escapeHtml(remTxt)}</span>${pausedLbl}) <button class="dev-pause-tu-tag" data-domain="${escapeHtml(t.domain)}" data-paused="${t.paused ? "1" : "0"}" title="${t.paused ? "Resume countdown timer" : "Pause countdown timer"}" style="background:none;border:none;color:#fde68a;cursor:pointer;font-weight:700;margin-left:3px">${t.paused ? "▶ Resume" : "⏸ Pause"}</button><button class="dev-block-now-tag" data-domain="${escapeHtml(t.domain)}" title="End timer & block immediately" style="background:none;border:none;color:#fca5a5;cursor:pointer;margin-left:3px">🚫 Block Now</button></span>`;
          })
          .join(" ") +
        `</div>`
      : "";

  const devBlockedTagsHtml =
    devAllowanceTagsHtml +
    (devRules.length > 0
      ? `<div class="blocked-domains-bar" style="margin-top:8px">` +
        devRules
          .map((dom) => {
            const expTs = devTimedBlocks[dom];
            const remTxt = expTs ? formatBlockRemaining(expTs) : "";
            const timerHtml = remTxt
              ? ` <span style="color:#fde68a;font-size:10.5px;margin-left:2px" title="Timed block — will automatically unblock when timer expires">(⏱️ <span data-countdown-until="${expTs}">${escapeHtml(remTxt)}</span>)</span>`
              : "";
            return `<span class="blocked-tag">🚫 ${escapeHtml(dom)}${timerHtml} <button class="dev-unblock-tag" data-domain="${escapeHtml(dom)}" title="Unblock on this device">✕</button></span>`;
          })
          .join(" ") +
        `</div>`
      : "");

  const devBlockedLogHtml =
    devTopBlocked.length > 0
      ? `
        <div style="margin-top:10px;padding-top:8px;border-top:1px solid rgba(26,41,33,0.7)">
          <div class="preset-label" style="margin-bottom:5px;color:#fca5a5">
            <strong>📊 Blocked Attempts on ${escapeHtml(name)} (24h: ${bs.total_blocked_24h || 0}):</strong>
          </div>
          <div style="display:flex;flex-wrap:wrap;gap:5px">
            ${devTopBlocked
              .map(
                (b) =>
                  `<span class="blocked-tag">🚫 ${escapeHtml(b.domain)} (${b.count}x • ${formatTimeAgo(b.last_seen)})</span>`
              )
              .join(" ")}
          </div>
        </div>
      `
      : "";

  const browserSitesSection = buildBrowserWebsitesSectionHtml(browserWebsites);
  let websitesHtml = browserSitesSection;
  if (dnsSites.length > 0) {
    websitesHtml += `<div style="margin-top:12px"><strong style="color:#34d399;font-size:12.5px">📡 Live DNS Domain Queries (${dnsSites.length})</strong></div>` +
      `<div class="site-feed-list">` +
      dnsSites
        .map((q) => {
          return `
            <div class="site-feed-item ${q.blocked ? "is-blocked" : ""}">
              <div>
                <div class="cell-primary">${q.blocked ? "🚫 " : "🌐 "}${escapeHtml(q.domain)}</div>
                <div class="cell-secondary">${formatTimeAgo(q.timestamp)} ${q.blocked ? "• BLOCKED" : ""}</div>
              </div>
              <button class="btn-mini toggle-site-block-btn" data-domain="${escapeHtml(q.domain)}" data-blocked="${q.blocked ? "1" : "0"}">
                ${q.blocked ? "Unblock" : "Block on Device"}
              </button>
            </div>
          `;
        })
        .join("") +
      `</div>`;
  } else if (liveConns.length > 0 && !browserSitesSection) {
    websitesHtml = `<div class="site-feed-list">` +
      liveConns
        .map((c) => {
          return `
            <div class="site-feed-item">
              <div>
                <div class="cell-primary">🌐 ${escapeHtml(c.destination)}</div>
                <div class="cell-secondary">${escapeHtml(c.app_name)} • ${escapeHtml(c.org || c.service)} • ↓ ${formatBytes(c.bytes_received)}</div>
              </div>
              <button class="btn-mini toggle-site-block-btn" data-domain="${escapeHtml(c.destination)}" data-blocked="0">
                Block on Device
              </button>
            </div>
          `;
        })
        .join("") +
      `</div>`;
  } else if (!browserSitesSection) {
    websitesHtml = `
      <div class="inspector-story" style="margin-top:8px;margin-bottom:0">
        No website queries captured for <strong>${escapeHtml(name)} (${escapeHtml(d.ip)})</strong> yet.<br/><br/>
        Once this device uses <strong><code>${escapeHtml(p.dns_server_ip || latestLan?.local_ip || "192.168.1.240")}</code></strong> as its DNS server (via your ${escapeHtml(latestLan?.router_name || "Home Router")} DHCP DNS or the device's Wi-Fi DNS setting), every website it opens will appear here live!
      </div>
    `;
  }

  body.innerHTML = `
    <div class="inspector-story">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
        <div>
          <div style="font-size:15px;font-weight:700;margin-bottom:2px">${icon} ${escapeHtml(name)}</div>
          <div class="cell-secondary">${escapeHtml(d.vendor || "Network Device")} • ${escapeHtml(d.ip)}</div>
        </div>
        <div style="display:flex;gap:4px">
          ${
            d.trusted === false
              ? `<button id="devInspectorTrustBtn" class="btn-mini" style="border-color:#f59e0b;color:#fde68a">✓ Trust</button>`
              : ""
          }
          <button id="devInspectorWolBtn" class="btn-mini" title="Send Wake-on-LAN Magic Packet">⚡ Wake</button>
          <button id="devInspectorRenameBtn" class="btn-mini">✎ Rename</button>
        </div>
      </div>
      <div style="margin-top:8px">
        Status: <strong class="${devIsPaused ? "" : data.live_online ? "down-color" : ""}">
          ${devIsPaused ? `⏸️ ${escapeHtml(formatPauseRemaining(devPausedUntil))}` : data.live_online ? "● ONLINE" : "○ OFFLINE"}
        </strong>
        ${data.live_ping_ms !== null ? ` • Ping: <strong>${data.live_ping_ms} ms</strong>` : ""}
      </div>
    </div>

    <!-- STREAMLINED PER-DEVICE PARENTAL CONTROLS -->
    <div class="parental-card" style="margin-top:0;margin-bottom:14px;padding:12px">
      <div style="font-weight:700;color:#34d399;font-size:13px">🛡️ Controls for ${escapeHtml(name)}</div>

      <div class="quick-pause-bar" style="justify-content:space-between">
        <span class="preset-label">⏸️ Pause Internet:</span>
        <div style="display:flex;gap:4px;flex-wrap:wrap">
          <button class="btn-mini dev-pause-btn" data-mins="15">15m</button>
          <button class="btn-mini dev-pause-btn" data-mins="30">30m</button>
          <button class="btn-mini dev-pause-btn" data-mins="60">1h</button>
          <button class="btn-mini dev-pause-btn" data-mins="99999">Indefinite</button>
          ${devIsPaused ? `<button class="btn-mini dev-pause-btn" data-mins="0" style="border-color:var(--accent);color:#34d399">▶ Resume</button>` : ""}
        </div>
      </div>

      <!-- PROMINENT PER-DEVICE WEBSITE / APP COUNTDOWN TIMER BAR -->
      <div class="schedule-box" style="padding:9px 10px;gap:6px;background:rgba(16,185,129,0.06);border-color:rgba(16,185,129,0.35)">
        <div style="font-size:12px;font-weight:700;color:#6ee7b7">⏳ App &amp; Website Countdown Timer (on ${escapeHtml(name)})</div>
        <div style="display:flex;gap:5px;flex-wrap:wrap;align-items:center">
          <input type="text" id="devQuickTimerSiteInput" list="devQuickPresetSitesList" value="youtube" placeholder="App or site (e.g. youtube)" class="time-input" style="flex:1;min-width:110px" />
          <datalist id="devQuickPresetSitesList">
            ${ALL_PRESET_CHIPS.map(([k, lbl]) => `<option value="${k}">${escapeHtml(lbl)}</option>`).join("")}
          </datalist>
          <select id="devQuickTimerActionSelect" class="time-input" style="flex:1;min-width:135px">
            <option value="allow:15">⏳ Allow 15m (then block)</option>
            <option value="allow:30">⏳ Allow 30m (then block)</option>
            <option value="allow:60" selected>⏳ Allow 1h (then block)</option>
            <option value="allow:120">⏳ Allow 2h (then block)</option>
            <option value="allow:custom">⏳ Allow Custom Mins...</option>
            <option value="block:30">🚫 Block for 30m</option>
            <option value="block:60">🚫 Block for 1h</option>
            <option value="block:0">🚫 Block Forever</option>
          </select>
          <button id="devQuickTimerStartBtn" class="btn-primary-sm" style="padding:5px 10px">Start</button>
        </div>
      </div>

      <label class="toggle-pill" style="width:100%">
        <input type="checkbox" id="devSafeSearchToggle" ${devSafeSearch ? "checked" : ""} />
        <span>🔍 Force SafeSearch &amp; YouTube Restricted</span>
      </label>

      <label class="toggle-pill" style="width:100%">
        <input type="checkbox" id="devFamilySafeToggle" ${devFamilySafe ? "checked" : ""} />
        <span>🔞 Block 18+ Adult Sites on this device</span>
      </label>

      <label class="toggle-pill" style="width:100%">
        <input type="checkbox" id="devStudyModeToggle" ${devStudyMode ? "checked" : ""} />
        <span>🎓 Study-Only Whitelist Mode on this device</span>
      </label>

      <div class="schedule-box" style="padding:8px 10px;gap:6px">
        <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;gap:6px;flex-wrap:wrap">
          <span>⏱️ <strong>Screen-Time Today:</strong> <span style="color:${devSt.exceeded ? "#fca5a5" : devSt.paused ? "#fde68a" : "#34d399"}">${devSt.used_mins || 0}m${devSt.effective_limit_mins ? ` / ${devSt.effective_limit_mins}m (${devSt.exceeded ? "0m left — Blocked" : `${devSt.remaining_mins}m left`}${devSt.paused ? " • ⏸ PAUSED" : ""})` : `${devSt.paused ? " (⏸ PAUSED)" : ""}`}</span></span>
          <div style="display:flex;gap:4px;flex-wrap:wrap">
            <button id="devPauseScreenTimeBtn" data-paused="${devSt.paused ? "1" : "0"}" class="btn-mini" style="padding:2px 7px;font-size:11px;${devSt.paused ? "border-color:#10b981;color:#34d399" : ""}" title="${devSt.paused ? "Resume Screen-Time Today countdown" : "Pause Screen-Time Today countdown"}">${devSt.paused ? "▶ Resume" : "⏸ Pause"}</button>
            <button id="devBonus15Btn" class="btn-mini" style="padding:2px 7px;font-size:11px">+15m Bonus</button>
            ${(devSt.used_mins || 0) > 0 || (devSt.bonus_mins || 0) > 0 ? `<button id="devResetScreenTimeBtn" class="btn-mini" style="padding:2px 7px;font-size:11px" title="Reset today's used screen-time counter to 0m">↺ Reset</button>` : ""}
          </div>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;font-size:12px">
          <span>Daily Limit:</span>
          <select id="devScreenLimitSelect" class="time-input" style="flex:1">
            <option value="0" ${!devSt.limit_mins ? "selected" : ""}>Unlimited (or Profile Default)</option>
            <option value="30" ${devSt.limit_mins === 30 ? "selected" : ""}>30 mins/day</option>
            <option value="60" ${devSt.limit_mins === 60 ? "selected" : ""}>1 hour/day</option>
            <option value="90" ${devSt.limit_mins === 90 ? "selected" : ""}>1.5 hours/day</option>
            <option value="120" ${devSt.limit_mins === 120 ? "selected" : ""}>2 hours/day</option>
            <option value="180" ${devSt.limit_mins === 180 ? "selected" : ""}>3 hours/day</option>
          </select>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;font-size:12px">
          <span>Child Profile:</span>
          <input type="text" id="devProfileInput" value="${escapeHtml(devProfile)}" list="devProfilesDatalist" placeholder="e.g. Leo's Devices" class="time-input" style="flex:1" />
          <datalist id="devProfilesDatalist">
            ${allProfiles.map((fp) => `<option value="${escapeHtml(fp.profile_name)}"></option>`).join("")}
          </datalist>
          <button id="devSaveProfileBtn" class="btn-mini">Assign</button>
        </div>
      </div>

      <details class="clean-details" ${preserveDetailsOpen ? "open" : ""}>
        <summary class="clean-summary">
          <span>⚙️ App Blocks &amp; Weekday/Weekend Schedules</span>
          <span class="badge">${devRules.length} blocked</span>
        </summary>
        <div class="details-body">
          <div class="schedule-box" style="padding:8px 10px;gap:6px">
            <label class="toggle-pill" style="padding:2px 6px">
              <input type="checkbox" id="devBedtimeToggle" ${devSch.bedtime_enabled ? "checked" : ""} />
              <span>🌙 Bedtime (Pause All):</span>
            </label>
            <div class="schedule-time-row">
              <span>School:</span>
              <input type="time" id="devBedtimeStart" value="${escapeHtml(devSch.bedtime_start || "22:00")}" class="time-input" />
              <span>to</span>
              <input type="time" id="devBedtimeEnd" value="${escapeHtml(devSch.bedtime_end || "07:00")}" class="time-input" />
            </div>
            <div class="schedule-time-row">
              <span>Weekend:</span>
              <input type="time" id="devBedtimeWeStart" value="${escapeHtml(devSch.bedtime_weekend_start || "23:30")}" class="time-input" />
              <span>to</span>
              <input type="time" id="devBedtimeWeEnd" value="${escapeHtml(devSch.bedtime_weekend_end || "08:30")}" class="time-input" />
              <button id="devBedtimeSaveBtn" class="btn-mini">Save</button>
            </div>
          </div>

          <div class="schedule-box" style="padding:8px 10px;gap:6px">
            <label class="toggle-pill" style="padding:2px 6px">
              <input type="checkbox" id="devHomeworkToggle" ${devSch.homework_enabled ? "checked" : ""} />
              <span>📚 Homework (No Games/Social):</span>
            </label>
            <div class="schedule-time-row">
              <input type="time" id="devHomeworkStart" value="${escapeHtml(devSch.homework_start || "15:00")}" class="time-input" />
              <span>to</span>
              <input type="time" id="devHomeworkEnd" value="${escapeHtml(devSch.homework_end || "17:30")}" class="time-input" />
              <label class="toggle-pill" style="padding:2px 6px">
                <input type="checkbox" id="devHomeworkWeekendToggle" ${devSch.homework_weekend_enabled ? "checked" : ""} />
                <span>Weekends</span>
              </label>
              <button id="devHomeworkSaveBtn" class="btn-mini">Save</button>
            </div>
          </div>

          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-top:4px;font-size:12px">
            <span>⏱️ Action / Timer:</span>
            <select id="devBlockDurationSelect" class="time-input" style="flex:1">
              <option value="allow:15">⏳ Allow for 15m (then block)</option>
              <option value="allow:30" selected>⏳ Allow for 30m (then block)</option>
              <option value="allow:45">⏳ Allow for 45m (then block)</option>
              <option value="allow:60">⏳ Allow for 1h (then block)</option>
              <option value="allow:120">⏳ Allow for 2h (then block)</option>
              <option value="allow:custom">⏳ Allow Custom Mins (then block)...</option>
              <option value="block:0">🚫 Block Forever (Until Unblocked)</option>
              <option value="block:15">🚫 Block for 15m (then allow)</option>
              <option value="block:30">🚫 Block for 30m (then allow)</option>
              <option value="block:60">🚫 Block for 1h (then allow)</option>
              <option value="block:120">🚫 Block for 2h (then allow)</option>
              <option value="block:240">🚫 Block for 4h (then allow)</option>
              <option value="block:1440">🚫 Block for 24h (then allow)</option>
              <option value="block:custom">🚫 Block Custom Mins...</option>
            </select>
          </div>
          <div class="preset-group" style="margin-top:4px">
            ${devPresetChipsHtml}
          </div>
          <div class="custom-block-box" style="width:100%;margin-top:4px">
            <input type="text" id="devBlockInput" style="flex:1;width:auto" placeholder="Website or app on this device..." />
            <button id="devBlockAddBtn" class="btn-mini">Apply</button>
          </div>
        </div>
      </details>

      ${devBlockedTagsHtml}
      ${devBlockedLogHtml}
      ${build24hHeatmapHtml(p.hourly_heatmap || [])}
    </div>

    <div class="kv-list" style="margin-bottom:14px">
      <div class="kv-row">
        <span class="kv-key">Connected Router</span>
        <span class="kv-val" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;justify-content:flex-end">
          <select id="devConnectedRouterSelect" class="time-input" style="padding:2px 6px;font-size:12px">
            <option value="" ${!d.router_manual ? "selected" : ""}>Auto (${escapeHtml(d.connected_router || latestLan?.router_name || "Main Router")})</option>
            ${(latestLan?.routers || [])
              .map(
                (r) =>
                  `<option value="${escapeHtml(r.name)}" ${d.router_manual && d.connected_router === r.name ? "selected" : ""}>📌 ${escapeHtml(r.name)} (${escapeHtml(r.ip)})</option>`
              )
              .join("")}
          </select>
        </span>
      </div>
      ${
        d.device_type !== "router" &&
        d.device_type !== "this_pc" &&
        (!(d.connected_interface || "").toLowerCase().includes("ethernet") || Boolean(d.force_huawei))
          ? `<div class="kv-row">
              <span class="kv-key">Huawei Wi-Fi Pinning (Static Devices)</span>
              <span class="kv-val" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;justify-content:flex-end">
                <button id="devForceHuaweiBtn" class="btn-mini" style="${d.force_huawei ? "background:rgba(139,92,246,0.25);border-color:#a78bfa;color:#ddd6fe" : "border-color:rgba(96,165,250,0.5);color:#93c5fd"}">
                  ${d.force_huawei_pending ? "⏳ Applying on FiberGateway (~25s)..." : d.force_huawei ? "🔒 Forced to HUAWEI WiFi BE3 (Click to Unpin)" : "📌 Force Device to HUAWEI WiFi BE3"}
                </button>
              </span>
            </div>`
          : ""
      }
      <div class="kv-row"><span class="kv-key">Connection Band / Port</span><span class="kv-val">${escapeHtml(d.connected_interface || "Wi-Fi / LAN")}</span></div>
      <div class="kv-row"><span class="kv-key">IP Address</span><span class="kv-val">${escapeHtml(d.ip)}</span></div>
      <div class="kv-row"><span class="kv-key">MAC Address</span><span class="kv-val">${escapeHtml(d.mac || "—")}</span></div>
      <div class="kv-row"><span class="kv-key">Hostname</span><span class="kv-val">${escapeHtml(d.hostname || "—")}</span></div>
      <div class="kv-row"><span class="kv-key">Manufacturer</span><span class="kv-val">${escapeHtml(d.vendor || "—")}</span></div>
      <div class="kv-row"><span class="kv-key">Open Services</span><span class="kv-val">${servicesHtml}</span></div>
    </div>

    <div style="display:flex;justify-content:space-between;align-items:center">
      <strong style="color:#34d399;font-size:13px">Live Websites &amp; Domains Visited</strong>
      <button id="refreshDeviceInspectBtn" class="btn-mini">↻ Refresh</button>
    </div>
    ${websitesHtml}
  `;

  const devRenameBtn = document.getElementById("devInspectorRenameBtn");
  if (devRenameBtn) {
    devRenameBtn.addEventListener("click", async () => {
      const newName = prompt(`Enter a friendly name for device (${d.mac}):`, d.custom_name || d.hostname || "");
      if (newName === null) return;
      await fetch("/api/lan/rename", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mac: d.mac, name: newName }),
      });
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  }

  const devWolBtn = document.getElementById("devInspectorWolBtn");
  if (devWolBtn) {
    devWolBtn.addEventListener("click", async () => {
      devWolBtn.textContent = "⚡ Sent!";
      await fetch("/api/lan/wol", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mac: d.mac }),
      });
      setTimeout(() => {
        devWolBtn.textContent = "⚡ Wake";
      }, 1500);
    });
  }

  const devTrustBtn = document.getElementById("devInspectorTrustBtn");
  if (devTrustBtn) {
    devTrustBtn.addEventListener("click", async () => {
      await fetch("/api/lan/trust", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mac: d.mac, trusted: true }),
      });
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  }

  const refreshBtn = document.getElementById("refreshDeviceInspectBtn");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => inspectLanDevice(d.ip, d.mac));
  }

  const devRouterSel = document.getElementById("devConnectedRouterSelect");
  if (devRouterSel) {
    devRouterSel.addEventListener("change", async (e) => {
      const val = e.target.value;
      await fetch("/api/lan/set_router", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mac: d.mac,
          router_name: val,
          manual: Boolean(val),
        }),
      });
      await fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  }

  const devForceHuaweiBtn = document.getElementById("devForceHuaweiBtn");
  if (devForceHuaweiBtn) {
    devForceHuaweiBtn.addEventListener("click", async () => {
      devForceHuaweiBtn.textContent = "⏳ Applying on FiberGateway (~25s)...";
      devForceHuaweiBtn.disabled = true;
      const res = await fetch("/api/lan/force_huawei", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mac: d.mac,
          forced: !d.force_huawei,
        }),
      });
      const data = await res.json();
      if (!data.ok && data.error) {
        alert(data.error);
      }
      await fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  }

  body.querySelectorAll(".dev-pause-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const mins = parseInt(btn.dataset.mins, 10) || 0;
      await postParentalAction({ action: "pause", minutes: mins, target_ip: d.ip });
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  });

  const quickTimerBtn = document.getElementById("devQuickTimerStartBtn");
  const quickTimerInput = document.getElementById("devQuickTimerSiteInput");
  if (quickTimerBtn && quickTimerInput) {
    const runQuickTimer = async () => {
      const domainVal = quickTimerInput.value.trim();
      if (!domainVal) return;
      const sel = resolveRuleActionSelection(document.getElementById("devQuickTimerActionSelect"));
      if (!sel) return;
      if (sel.mode === "allow") {
        await postParentalAction({ action: "allow_for", domain: domainVal, target_ip: d.ip, minutes: sel.minutes });
      } else {
        await postParentalAction({ action: "add", domain: domainVal, target_ip: d.ip, minutes: sel.minutes });
      }
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    };
    quickTimerBtn.addEventListener("click", runQuickTimer);
    quickTimerInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") runQuickTimer();
    });
  }

  const devSsToggle = document.getElementById("devSafeSearchToggle");
  if (devSsToggle) {
    devSsToggle.addEventListener("change", async (e) => {
      await postParentalAction({ action: "safesearch", enabled: e.target.checked, target_ip: d.ip });
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  }

  const devFsToggle = document.getElementById("devFamilySafeToggle");
  if (devFsToggle) {
    devFsToggle.addEventListener("change", async (e) => {
      await postParentalAction({ action: "family_safe", enabled: e.target.checked, target_ip: d.ip });
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  }

  const devSmToggle = document.getElementById("devStudyModeToggle");
  if (devSmToggle) {
    devSmToggle.addEventListener("change", async (e) => {
      await postParentalAction({ action: "study_mode", enabled: e.target.checked, target_ip: d.ip });
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  }

  document.getElementById("devScreenLimitSelect")?.addEventListener("change", async (e) => {
    await postParentalAction({
      action: "screen_limit",
      limit_mins: parseInt(e.target.value, 10) || 0,
      target_ip: d.ip,
    });
    fetchLanStatus();
    inspectLanDevice(d.ip, d.mac);
  });

  document.getElementById("devPauseScreenTimeBtn")?.addEventListener("click", async (e) => {
    const isPausedNow = e.currentTarget.dataset.paused === "1";
    await postParentalAction({ action: "pause_screen_time", paused: !isPausedNow, target_ip: d.ip });
    fetchLanStatus();
    inspectLanDevice(d.ip, d.mac);
  });

  document.getElementById("devBonus15Btn")?.addEventListener("click", async () => {
    await postParentalAction({ action: "bonus_time", add_mins: 15, target_ip: d.ip });
    fetchLanStatus();
    inspectLanDevice(d.ip, d.mac);
  });

  document.getElementById("devResetScreenTimeBtn")?.addEventListener("click", async () => {
    await postParentalAction({ action: "reset_screen_time", target_ip: d.ip });
    fetchLanStatus();
    inspectLanDevice(d.ip, d.mac);
  });

  document.getElementById("devSaveProfileBtn")?.addEventListener("click", async () => {
    const val = document.getElementById("devProfileInput")?.value || "";
    await postParentalAction({ action: "assign_profile", profile_name: val.trim(), target_ip: d.ip });
    fetchLanStatus();
    inspectLanDevice(d.ip, d.mac);
  });

  const saveDevBedtime = async () => {
    const enabled = Boolean(document.getElementById("devBedtimeToggle")?.checked);
    const start = document.getElementById("devBedtimeStart")?.value || "22:00";
    const end = document.getElementById("devBedtimeEnd")?.value || "07:00";
    const weekend_start = document.getElementById("devBedtimeWeStart")?.value || "23:30";
    const weekend_end = document.getElementById("devBedtimeWeEnd")?.value || "08:30";
    await postParentalAction({
      action: "schedule",
      schedule_type: "bedtime",
      enabled,
      start,
      end,
      weekend_start,
      weekend_end,
      target_ip: d.ip,
    });
    fetchLanStatus();
    inspectLanDevice(d.ip, d.mac);
  };
  document.getElementById("devBedtimeToggle")?.addEventListener("change", saveDevBedtime);
  document.getElementById("devBedtimeSaveBtn")?.addEventListener("click", saveDevBedtime);

  const saveDevHomework = async () => {
    const enabled = Boolean(document.getElementById("devHomeworkToggle")?.checked);
    const start = document.getElementById("devHomeworkStart")?.value || "15:00";
    const end = document.getElementById("devHomeworkEnd")?.value || "17:30";
    const weekend_enabled = Boolean(document.getElementById("devHomeworkWeekendToggle")?.checked);
    await postParentalAction({
      action: "schedule",
      schedule_type: "homework",
      enabled,
      start,
      end,
      weekend_enabled,
      target_ip: d.ip,
    });
    fetchLanStatus();
    inspectLanDevice(d.ip, d.mac);
  };
  document.getElementById("devHomeworkToggle")?.addEventListener("change", saveDevHomework);
  document.getElementById("devHomeworkWeekendToggle")?.addEventListener("change", saveDevHomework);
  document.getElementById("devHomeworkSaveBtn")?.addEventListener("click", saveDevHomework);

  body.querySelectorAll(".dev-preset-chip").forEach((chip) => {
    chip.addEventListener("click", async () => {
      const preset = chip.dataset.preset;
      const isBlocked = chip.classList.contains("blocked");
      const isAllowedTimer = chip.dataset.allowanceActive === "1";
      const sel = resolveRuleActionSelection(document.getElementById("devBlockDurationSelect"));
      if (!sel) return;

      if (sel.mode === "allow" && !isAllowedTimer) {
        await postParentalAction({ action: "allow_for", domain: preset, target_ip: d.ip, minutes: sel.minutes });
      } else if (isBlocked || isAllowedTimer) {
        await postParentalAction({ action: "remove", domain: preset, target_ip: d.ip });
      } else {
        await postParentalAction({ action: "add", domain: preset, target_ip: d.ip, minutes: sel.minutes });
      }
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  });

  const devAddBtn = document.getElementById("devBlockAddBtn");
  const devInput = document.getElementById("devBlockInput");
  if (devAddBtn && devInput) {
    const doDevAdd = async () => {
      const val = devInput.value.trim();
      if (!val) return;
      const sel = resolveRuleActionSelection(document.getElementById("devBlockDurationSelect"));
      if (!sel) return;
      devInput.value = "";
      if (sel.mode === "allow") {
        await postParentalAction({ action: "allow_for", domain: val, target_ip: d.ip, minutes: sel.minutes });
      } else {
        await postParentalAction({ action: "add", domain: val, target_ip: d.ip, minutes: sel.minutes });
      }
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    };
    devAddBtn.addEventListener("click", doDevAdd);
    devInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") doDevAdd();
    });
  }

  body.querySelectorAll(".dev-pause-tu-tag").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const isPausedNow = btn.dataset.paused === "1";
      await postParentalAction({ action: "pause_temp_unblock", domain: btn.dataset.domain, paused: !isPausedNow, target_ip: d.ip });
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  });

  body.querySelectorAll(".dev-block-now-tag").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await postParentalAction({ action: "add", domain: btn.dataset.domain, target_ip: d.ip, minutes: 0 });
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  });

  body.querySelectorAll(".dev-unblock-tag").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await postParentalAction({ action: "remove", domain: btn.dataset.domain, target_ip: d.ip });
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  });

  body.querySelectorAll(".toggle-site-block-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const domain = btn.dataset.domain;
      const isBlocked = btn.dataset.blocked === "1";
      if (isBlocked) {
        await postParentalAction({ action: "remove", domain, target_ip: d.ip });
      } else {
        const sel = resolveRuleActionSelection(document.getElementById("devBlockDurationSelect"));
        if (!sel) return;
        if (sel.mode === "allow") {
          await postParentalAction({ action: "allow_for", domain, target_ip: d.ip, minutes: sel.minutes });
        } else {
          await postParentalAction({ action: "add", domain, target_ip: d.ip, minutes: sel.minutes });
        }
      }
      fetchLanStatus();
      inspectLanDevice(d.ip, d.mac);
    });
  });
}

// Speedtest functions
async function startSpeedtest() {
  const btn = document.getElementById("startSpeedtestBtn");
  btn.disabled = true;
  btn.textContent = "Testing in progress...";
  try {
    const res = await fetch("/api/speedtest/start", { method: "POST" });
    if (res.ok) {
      const data = await res.json();
      renderSpeedtestStatus(data.status);
      if (speedtestPollTimer) clearInterval(speedtestPollTimer);
      speedtestPollTimer = setInterval(fetchSpeedtestStatus, 250);
    }
  } catch (err) {
    console.error("Failed to start speedtest:", err);
    btn.disabled = false;
    btn.textContent = "Start Speedtest";
  }
}

async function fetchSpeedtestStatus() {
  try {
    const res = await fetch("/api/speedtest/status");
    if (!res.ok) return;
    const status = await res.json();
    renderSpeedtestStatus(status);
    if (!status.running && speedtestPollTimer) {
      clearInterval(speedtestPollTimer);
      speedtestPollTimer = null;
    }
  } catch (err) {
    console.error("Speedtest status error:", err);
  }
}

function renderSpeedtestStatus(st) {
  if (!st) return;
  const btn = document.getElementById("startSpeedtestBtn");
  const phaseLabel = document.getElementById("stPhaseLabel");
  const liveMbps = document.getElementById("stLiveMbps");
  const liveMBps = document.getElementById("stLiveMBps");
  const progBar = document.getElementById("stProgressBar");

  const phaseMap = {
    idle: "Ready to Test",
    ping: "1/3 • Testing Ping & Jitter...",
    download: "2/3 • Testing Download Speed...",
    upload: "3/3 • Testing Upload Speed...",
    done: "Speedtest Complete",
    error: "Speedtest Error",
  };
  phaseLabel.textContent = phaseMap[st.phase] || st.phase;
  progBar.style.width = `${st.progress || 0}%`;

  if (st.running) {
    btn.disabled = true;
    btn.textContent = "Running Speedtest...";
    if (st.phase === "ping") {
      liveMbps.textContent = st.ping_ms !== null ? `${st.ping_ms} ms` : "...";
      liveMBps.textContent = "";
    } else {
      liveMbps.textContent = st.live_mbps ? st.live_mbps.toFixed(1) : "0.0";
      liveMBps.textContent = st.live_mbps ? `(${(st.live_mbps / 8).toFixed(1)} MB/s)` : "";
    }
  } else {
    btn.disabled = false;
    btn.textContent = st.phase === "done" ? "Run Speedtest Again" : "Start Speedtest";
    if (st.phase === "done" && st.download_mbps !== null) {
      liveMbps.textContent = st.download_mbps.toFixed(1);
      liveMBps.textContent = `(${(st.download_mbps / 8).toFixed(1)} MB/s down)`;
    } else if (st.phase === "error") {
      liveMbps.textContent = "Error";
      liveMBps.textContent = st.error || "";
    }
  }

  document.getElementById("stDownMbps").textContent =
    st.download_mbps !== null ? `${st.download_mbps.toFixed(1)} Mbps` : "—";
  document.getElementById("stDownMBps").textContent =
    st.download_mbps !== null ? `Real file speed: ${(st.download_mbps / 8).toFixed(1)} MB/s` : "Real file speed: —";

  document.getElementById("stUpMbps").textContent =
    st.upload_mbps !== null ? `${st.upload_mbps.toFixed(1)} Mbps` : "—";
  document.getElementById("stUpMBps").textContent =
    st.upload_mbps !== null ? `Real file speed: ${(st.upload_mbps / 8).toFixed(1)} MB/s` : "Real file speed: —";

  document.getElementById("stPingVal").textContent =
    st.ping_ms !== null ? `${st.ping_ms} ms` : "—";
  document.getElementById("stJitterVal").textContent =
    st.jitter_ms !== null ? `Jitter: ±${st.jitter_ms} ms` : "Jitter: —";

  document.getElementById("stIspVal").textContent = st.isp || "—";
  document.getElementById("stServerVal").textContent = st.server_location
    ? `Server: ${st.server_location}${st.client_ip ? " • IP: " + st.client_ip : ""}`
    : "Server: Cloudflare Edge";

  // Render speedtest history table
  const tbody = document.getElementById("speedtestHistoryBody");
  const history = st.history || [];
  if (history.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:20px;color:var(--text-muted)">No speedtests run yet. Click "Start Speedtest" above!</td></tr>`;
    return;
  }

  tbody.innerHTML = history
    .map((h) => {
      return `
        <tr>
          <td class="cell-secondary">${formatTimeAgo(h.timestamp)}</td>
          <td class="num down-color"><strong>↓ ${h.download_mbps.toFixed(1)} Mbps</strong> <span class="cell-secondary">(${(h.download_mbps / 8).toFixed(1)} MB/s)</span></td>
          <td class="num up-color"><strong>↑ ${h.upload_mbps.toFixed(1)} Mbps</strong> <span class="cell-secondary">(${(h.upload_mbps / 8).toFixed(1)} MB/s)</span></td>
          <td class="num">${h.ping_ms} ms</td>
          <td class="num cell-secondary">±${h.jitter_ms} ms</td>
          <td>${escapeHtml(h.isp)}</td>
          <td><span class="proto-badge">${escapeHtml(h.server_location)}</span></td>
        </tr>
      `;
    })
    .join("");
}

// Data Usage Ledger Functions
async function fetchUsageLedger() {
  try {
    const res = await fetch("/api/usage");
    if (!res.ok) return;
    const data = await res.json();
    renderUsageLedger(data);
  } catch (err) {
    console.error("Failed to fetch usage ledger:", err);
  }
}

function renderUsageLedger(data) {
  if (!data) return;
  const t = data.today || {};
  const w = data.last_7d || {};
  const m = data.last_30d || {};

  document.getElementById("usageTodayTotal").textContent = formatBytes(t.total || 0);
  document.getElementById("usageTodaySent").textContent = formatBytes(t.sent || 0);
  document.getElementById("usageTodayRecv").textContent = formatBytes(t.recv || 0);

  document.getElementById("usage7dTotal").textContent = formatBytes(w.total || 0);
  document.getElementById("usage7dSent").textContent = formatBytes(w.sent || 0);
  document.getElementById("usage7dRecv").textContent = formatBytes(w.recv || 0);

  document.getElementById("usage30dTotal").textContent = formatBytes(m.total || 0);
  document.getElementById("usage30dSent").textContent = formatBytes(m.sent || 0);
  document.getElementById("usage30dRecv").textContent = formatBytes(m.recv || 0);

  const dCapIn = document.getElementById("dailyCapInput");
  const mCapIn = document.getElementById("monthlyCapInput");
  if (dCapIn && document.activeElement !== dCapIn) dCapIn.value = data.daily_cap_mb || "";
  if (mCapIn && document.activeElement !== mCapIn) mCapIn.value = data.monthly_cap_mb || "";

  const capSec = document.getElementById("dataCapProgressSection");
  if (capSec) {
    const hasCaps = (data.daily_cap_mb || 0) > 0 || (data.monthly_cap_mb || 0) > 0;
    capSec.classList.toggle("hidden", !hasCaps);
    if (hasCaps) {
      const dPct = Math.min(100, data.daily_cap_pct || 0);
      const mPct = Math.min(100, data.monthly_cap_pct || 0);
      document.getElementById("dailyCapPctLabel").textContent =
        data.daily_cap_mb > 0 ? `${data.daily_cap_pct}% of ${data.daily_cap_mb} MB` : "Unlimited";
      document.getElementById("monthlyCapPctLabel").textContent =
        data.monthly_cap_mb > 0 ? `${data.monthly_cap_pct}% of ${data.monthly_cap_mb} MB` : "Unlimited";
      document.getElementById("dailyCapBar").style.width = `${dPct}%`;
      document.getElementById("monthlyCapBar").style.width = `${mPct}%`;
    }
  }

  const renderAppRows = (list, tbodyId) => {
    const tbody = document.getElementById(tbodyId);
    if (!tbody) return;
    if (!list || list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;padding:18px;color:var(--text-muted)">No application data recorded yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map((a) => {
        const icon = CATEGORY_ICONS[a.category] || "📦";
        return `
          <tr>
            <td><div class="cell-primary">${icon} ${escapeHtml(a.app_name)}</div></td>
            <td class="num up-color">↑ ${formatBytes(a.bytes_sent)}</td>
            <td class="num down-color">↓ ${formatBytes(a.bytes_received)}</td>
            <td class="num"><strong>${formatBytes(a.total_bytes)}</strong></td>
          </tr>
        `;
      })
      .join("");
  };

  renderAppRows(data.apps_today || [], "usageAppsTodayBody");
  renderAppRows(data.apps_30d || [], "usageApps30dBody");

  const dailyBody = document.getElementById("usageDailyBody");
  const days = data.daily_breakdown || [];
  if (dailyBody) {
    if (days.length === 0) {
      dailyBody.innerHTML = `<tr><td colspan="4" style="text-align:center;padding:18px;color:var(--text-muted)">No daily breakdown available yet.</td></tr>`;
    } else {
      dailyBody.innerHTML = days
        .map(
          (d) => `
          <tr>
            <td><strong>${escapeHtml(d.date)}</strong></td>
            <td class="num up-color">↑ ${formatBytes(d.bytes_sent)}</td>
            <td class="num down-color">↓ ${formatBytes(d.bytes_received)}</td>
            <td class="num"><strong>${formatBytes(d.total_bytes)}</strong></td>
          </tr>
        `
        )
        .join("");
    }
  }
}

// Diagnostics & Open Ports Toolkit Functions
function initToolkitListeners() {
  const traceBtn = document.getElementById("runTracerouteBtn");
  const traceInput = document.getElementById("tracerouteInput");
  if (traceBtn && traceInput) {
    const doTrace = async () => {
      const target = traceInput.value.trim() || "1.1.1.1";
      traceBtn.disabled = true;
      traceBtn.textContent = "Tracing...";
      const tbody = document.getElementById("tracerouteTableBody");
      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:18px;color:var(--text-muted)">Probing hops to <strong>${escapeHtml(target)}</strong>...</td></tr>`;
      }
      try {
        const res = await fetch("/api/diagnostics/traceroute", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target }),
        });
        if (res.ok) {
          renderTraceroute(await res.json());
        }
      } finally {
        traceBtn.disabled = false;
        traceBtn.textContent = "Trace Route";
      }
    };
    traceBtn.addEventListener("click", doTrace);
    traceInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") doTrace();
    });
  }

  const dnsBtn = document.getElementById("runDnsBenchBtn");
  if (dnsBtn) {
    dnsBtn.addEventListener("click", async () => {
      dnsBtn.disabled = true;
      dnsBtn.textContent = "Benchmarking...";
      try {
        const res = await fetch("/api/diagnostics/dns_benchmark", { method: "POST" });
        if (res.ok) {
          const data = await res.json();
          renderDnsBenchmark(data.dns_benchmark || []);
        }
      } finally {
        dnsBtn.disabled = false;
        dnsBtn.textContent = "Run DNS Benchmark";
      }
    });
  }

  const portsBtn = document.getElementById("refreshPortsBtn");
  if (portsBtn) {
    portsBtn.addEventListener("click", fetchOpenPorts);
  }
}

async function fetchToolkitStatus() {
  fetchOpenPorts();
  try {
    const res = await fetch("/api/diagnostics/status");
    if (!res.ok) return;
    const data = await res.json();
    document.getElementById("diagGwIp").textContent = data.gateway_ip || "192.168.1.254";
    document.getElementById("diagGwRtt").textContent =
      data.gateway_avg_ms !== null ? `${data.gateway_avg_ms} ms` : "—";
    document.getElementById("diagGwLoss").textContent = `${data.gateway_loss_pct || 0}%`;

    document.getElementById("diagNetRtt").textContent =
      data.internet_avg_ms !== null ? `${data.internet_avg_ms} ms` : "—";
    document.getElementById("diagNetLoss").textContent = `${data.internet_loss_pct || 0}%`;

    if (data.dns_benchmark && data.dns_benchmark.length > 0) {
      renderDnsBenchmark(data.dns_benchmark);
    }
    if (data.traceroute && data.traceroute.hops && data.traceroute.hops.length > 0) {
      renderTraceroute(data.traceroute);
    }
  } catch (err) {
    console.error("Failed to fetch diagnostics:", err);
  }
}

function renderTraceroute(tr) {
  const tbody = document.getElementById("tracerouteTableBody");
  if (!tbody) return;
  if (tr.error) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:18px;color:#fca5a5">${escapeHtml(tr.error)}</td></tr>`;
    return;
  }
  const hops = tr.hops || [];
  if (hops.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:18px;color:var(--text-muted)">No hops returned.</td></tr>`;
    return;
  }
  tbody.innerHTML = hops
    .map((h) => {
      const rttClass = h.rtt_ms === null ? "cell-secondary" : h.rtt_ms > 80 ? "rtt-warn" : "rtt-good";
      return `
        <tr>
          <td><span class="proto-badge">#${h.ttl}</span></td>
          <td>
            <div class="cell-primary">${escapeHtml(h.ip)}</div>
            <div class="cell-secondary">${escapeHtml(h.hostname || "")}</div>
          </td>
          <td>${escapeHtml(h.org || "—")}</td>
          <td>${escapeHtml(h.country || "—")}</td>
          <td class="num ${rttClass}">${h.rtt_ms !== null ? h.rtt_ms + " ms" : "*"}</td>
        </tr>
      `;
    })
    .join("");
}

function renderDnsBenchmark(list) {
  const tbody = document.getElementById("dnsBenchTableBody");
  if (!tbody || !list || list.length === 0) return;
  tbody.innerHTML = list
    .map((r, idx) => {
      const badge = idx === 0 && r.avg_ms !== null ? ` <span class="proto-badge">🏆 FASTEST</span>` : "";
      return `
        <tr>
          <td><div class="cell-primary">${escapeHtml(r.provider)}${badge}</div></td>
          <td class="cell-secondary">${escapeHtml(r.ip)}</td>
          <td class="num ${r.avg_ms !== null ? "down-color" : "cell-secondary"}"><strong>${r.avg_ms !== null ? r.avg_ms + " ms" : "Timeout"}</strong></td>
          <td class="num cell-secondary">${r.min_ms !== null ? r.min_ms + " ms" : "—"}</td>
        </tr>
      `;
    })
    .join("");
}

async function fetchOpenPorts() {
  const tbody = document.getElementById("openPortsTableBody");
  if (!tbody) return;
  try {
    const res = await fetch("/api/security/ports");
    if (!res.ok) return;
    const data = await res.json();
    const ports = data.ports || [];
    if (ports.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:18px;color:var(--text-muted)">No listening ports detected.</td></tr>`;
      return;
    }
    tbody.innerHTML = ports
      .map((p) => {
        const icon = CATEGORY_ICONS[p.category] || "⚙️";
        const isExposed = p.risk === "medium";
        return `
          <tr>
            <td>
              <span class="proto-badge">${escapeHtml(p.proto)} :${p.port}</span>
              <div class="cell-secondary">${escapeHtml(p.service)}</div>
            </td>
            <td>
              <div class="cell-primary">${icon} ${escapeHtml(p.app_name)}</div>
              <div class="cell-secondary">${escapeHtml(p.raw_proc)} ${p.pid ? `(PID ${p.pid})` : ""}</div>
            </td>
            <td style="font-family:var(--mono)">${escapeHtml(p.local_ip)}:${p.port}</td>
            <td>
              <span class="status-pill ${isExposed ? "paused" : "online"}">
                ${isExposed ? "⚠️ " : "🔒 "}${escapeHtml(p.exposure)}
              </span>
            </td>
            <td>
              ${
                p.pid && p.pid > 1
                  ? `<button class="btn-mini kill-port-proc-btn" data-pid="${p.pid}" data-app="${escapeHtml(p.app_name)}" style="border-color:rgba(239,68,68,0.4);color:#fca5a5">🛑 Stop Process</button>`
                  : `<span class="cell-secondary">System</span>`
              }
            </td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll(".kill-port-proc-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const pid = parseInt(btn.dataset.pid, 10);
        const app = btn.dataset.app;
        if (!confirm(`Stop ${app} (PID ${pid}) listening on this port?`)) return;
        const r = await fetch("/api/process/kill", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pid }),
        });
        const resData = await r.json();
        alert(resData.message || "Signal sent.");
        fetchOpenPorts();
      });
    });
  } catch (err) {
    console.error("Failed to fetch open ports:", err);
  }
}
