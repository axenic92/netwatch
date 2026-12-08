#!/usr/bin/env python3
"""
NetWatch - Simple, human-friendly continuous internet connection monitor.
Scans active sockets, bandwidth, process names, hostnames, and GeoIP/Org info,
serving a real-time web dashboard on http://127.0.0.1:8765.
"""

import collections
import concurrent.futures
import contextlib
import datetime
import glob
import hashlib
import hmac
import html
import http.cookiejar
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "static"
DB_PATH = DATA_DIR / "netwatch.db"

HOST = os.environ.get("NETWATCH_HOST", "0.0.0.0")
PORT = int(os.environ.get("NETWATCH_PORT", "8765"))
ACTIVE_POLL_INTERVAL = 5.0  # seconds when dashboard is actively viewed
IDLE_POLL_INTERVAL = 15.0   # seconds when dashboard tab is closed/hidden
DB_FLUSH_INTERVAL = 60.0    # seconds between SQLite history writes


@contextlib.contextmanager
def _db_connect(db_target, **kwargs):
    """Open an SQLite connection, commit/rollback transaction on exit, and always close the connection FD."""
    conn = sqlite3.connect(db_target, **kwargs)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


WELL_KNOWN_PORTS = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
    1119: "Battle.net",
    1935: "RTMP",
    3478: "STUN/WebRTC",
    3724: "WoW Game",
    5222: "XMPP/Chat",
    5223: "XMPP-TLS",
    5228: "Google Play",
    5353: "mDNS",
    6881: "BitTorrent",
    8080: "HTTP-Alt",
    8096: "Jellyfin",
    8443: "HTTPS-Alt",
    8920: "Jellyfin-TLS",
    27015: "Steam Game",
    27036: "Steam In-Home",
    32400: "Plex Media",
}

PROCESS_FRIENDLY_NAMES = {
    "jellyfin": ("Jellyfin Media Server", "media"),
    "firefox": ("Firefox Web Browser", "browser"),
    "firefox-bin": ("Firefox Web Browser", "browser"),
    "chrome": ("Google Chrome", "browser"),
    "chromium": ("Chromium Browser", "browser"),
    "brave": ("Brave Browser", "browser"),
    "vivaldi-bin": ("Vivaldi Browser", "browser"),
    "steam": ("Steam Client", "game"),
    "steamwebhelper": ("Steam Web Helper", "game"),
    "steam-runtime-l": ("Steam Runtime", "game"),
    "wow.exe": ("World of Warcraft", "game"),
    "wowvoiceproxy.e": ("WoW Voice Chat", "game"),
    "wowvoiceproxy.exe": ("WoW Voice Chat", "game"),
    "agent.exe": ("Battle.net Update Agent", "game"),
    "battle.net.exe": ("Battle.net Launcher", "game"),
    "curse.agent.hos": ("CurseForge Agent", "game"),
    "discord": ("Discord", "chat"),
    "spotify": ("Spotify", "media"),
    "stremio": ("Stremio", "media"),
    "node": ("Node.js Service", "dev"),
    "python": ("Python Script", "dev"),
    "python3": ("Python Script", "dev"),
    "agy": ("Antigravity AI", "dev"),
    "curl": ("cURL request", "tool"),
    "wget": ("Wget downloader", "tool"),
    "git": ("Git / GitHub", "dev"),
    "ssh": ("SSH Client", "tool"),
    "systemd-resolve": ("System DNS Resolver", "system"),
    "networkmanager": ("NetworkManager", "system"),
}


def get_port_service(port: int, proto: str, local_port: int = 0) -> str:
    if port in WELL_KNOWN_PORTS:
        return WELL_KNOWN_PORTS[port]
    if local_port in WELL_KNOWN_PORTS:
        return WELL_KNOWN_PORTS[local_port]
    if 27000 <= port <= 27050 or 27000 <= local_port <= 27050:
        return "Steam"
    if 3478 <= port <= 3497:
        return "WebRTC/STUN"
    return proto.upper()


def classify_ip(ip_str: str) -> str:
    """Return 'loopback', 'lan', or 'internet'."""
    try:
        clean_ip = ip_str.split("%")[0]
        if clean_ip.startswith("[") and clean_ip.endswith("]"):
            clean_ip = clean_ip[1:-1]
        if clean_ip.startswith("::ffff:"):
            clean_ip = clean_ip[7:]
        addr = ipaddress.ip_address(clean_ip)
        if addr.is_loopback:
            return "loopback"
        if addr.is_private or addr.is_link_local or addr.is_multicast:
            return "lan"
        return "internet"
    except ValueError:
        return "internet"


def normalize_ip(ip_str: str) -> str:
    clean_ip = ip_str.split("%")[0]
    if clean_ip.startswith("[") and clean_ip.endswith("]"):
        clean_ip = clean_ip[1:-1]
    if clean_ip.startswith("::ffff:"):
        clean_ip = clean_ip[7:]
    return clean_ip


class ProcessResolver:
    """Resolves PIDs and raw process comm names into friendly application names."""

    def __init__(self):
        self.cache = {}  # pid -> (friendly_name, raw_name, category, cmdline, timestamp)

    def resolve(self, pid: int, raw_comm: str):
        if pid == os.getpid():
            return "NetWatch Speedtest", "netwatch", "tool", "NetWatch Built-in Speedtest"
        now = time.time()
        if pid in self.cache:
            entry = self.cache[pid]
            if now - entry[4] < 600:
                return entry[0], entry[1], entry[2], entry[3]

        cmdline = ""
        exe_name = raw_comm or "Unknown"
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw_bytes = f.read(2048)
                parts = [p.decode("utf-8", errors="replace") for p in raw_bytes.split(b"\0") if p]
                if parts:
                    cmdline = " ".join(parts)
                    first_arg = parts[0].replace("\\", "/")
                    base = os.path.basename(first_arg)
                    if base:
                        exe_name = base
        except OSError:
            pass

        lower_exe = exe_name.lower()
        lower_comm = (raw_comm or "").lower()

        friendly = exe_name
        category = "app"

        if lower_exe in PROCESS_FRIENDLY_NAMES:
            friendly, category = PROCESS_FRIENDLY_NAMES[lower_exe]
        elif lower_comm in PROCESS_FRIENDLY_NAMES:
            friendly, category = PROCESS_FRIENDLY_NAMES[lower_comm]
        elif "battle.net" in cmdline.lower():
            friendly, category = ("Battle.net Launcher", "game")
        elif "wow.exe" in cmdline.lower():
            friendly, category = ("World of Warcraft", "game")
        elif "stremio" in cmdline.lower():
            friendly, category = ("Stremio Media Server", "media")
        elif "steam" in cmdline.lower():
            friendly, category = (f"Steam ({exe_name})", "game")
        elif "firefox" in cmdline.lower():
            friendly, category = ("Firefox Web Browser", "browser")
        elif "chrome" in cmdline.lower() or "chromium" in cmdline.lower():
            friendly, category = (f"Chrome/Electron ({exe_name})", "browser")

        if len(self.cache) > 512:
            cutoff = now - 600
            self.cache = {k: v for k, v in self.cache.items() if v[4] >= cutoff}
        self.cache[pid] = (friendly, raw_comm or exe_name, category, cmdline[:300], now)
        return friendly, raw_comm or exe_name, category, cmdline[:300]


class IPIntelligence:
    """Background resolver for reverse DNS and GeoIP / Organization / ASN metadata."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.cache = {}  # ip -> dict(hostname, org, isp, country, countryCode, city, as_name)
        self.pending = set()
        self.queue = collections.deque()
        self.lock = threading.Lock()
        self._init_db()
        self._load_cache_from_db()
        self.worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
        self.worker_thread.start()

    def _init_db(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with _db_connect(self.db_path) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute("PRAGMA cache_size=-4000")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ip_cache (
                    ip TEXT PRIMARY KEY,
                    hostname TEXT,
                    org TEXT,
                    isp TEXT,
                    country TEXT,
                    country_code TEXT,
                    city TEXT,
                    as_name TEXT,
                    updated_at REAL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS connection_history (
                    conn_key TEXT PRIMARY KEY,
                    proto TEXT,
                    local_ip TEXT,
                    local_port INTEGER,
                    remote_ip TEXT,
                    remote_port INTEGER,
                    service TEXT,
                    scope TEXT,
                    pid INTEGER,
                    app_name TEXT,
                    raw_proc TEXT,
                    category TEXT,
                    bytes_sent INTEGER,
                    bytes_received INTEGER,
                    first_seen REAL,
                    last_seen REAL,
                    state TEXT
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_history_last_seen ON connection_history(last_seen DESC)")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS speedtest_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    ping_ms REAL,
                    jitter_ms REAL,
                    download_mbps REAL,
                    upload_mbps REAL,
                    isp TEXT,
                    client_ip TEXT,
                    server_location TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS lan_devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT,
                    hostname TEXT,
                    vendor TEXT,
                    custom_name TEXT,
                    device_type TEXT,
                    first_seen REAL,
                    last_seen REAL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS dns_query_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    client_ip TEXT,
                    domain TEXT,
                    blocked INTEGER
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_client_ts ON dns_query_log(client_ip, timestamp DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_blocked_ts ON dns_query_log(blocked, timestamp DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_query_log(timestamp DESC)")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS parental_rules (
                    domain TEXT PRIMARY KEY,
                    created_at REAL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS parental_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS device_parental_rules (
                    client_ip TEXT,
                    domain TEXT,
                    created_at REAL,
                    PRIMARY KEY (client_ip, domain)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS device_parental_settings (
                    client_ip TEXT PRIMARY KEY,
                    family_safe INTEGER,
                    safesearch INTEGER DEFAULT 0,
                    paused_until REAL DEFAULT 0,
                    bedtime_enabled INTEGER DEFAULT 0,
                    bedtime_start TEXT DEFAULT '22:00',
                    bedtime_end TEXT DEFAULT '07:00',
                    homework_enabled INTEGER DEFAULT 0,
                    homework_start TEXT DEFAULT '15:00',
                    homework_end TEXT DEFAULT '17:30'
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS reward_codes (
                    code TEXT PRIMARY KEY,
                    reward_type TEXT,
                    minutes INTEGER DEFAULT 30,
                    domain TEXT DEFAULT '',
                    created_at REAL,
                    used INTEGER DEFAULT 0,
                    used_by_ip TEXT DEFAULT '',
                    used_at REAL DEFAULT 0
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS temp_unblocks (
                    domain TEXT,
                    client_ip TEXT,
                    expires_at REAL,
                    PRIMARY KEY (domain, client_ip)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS device_presence_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    mac TEXT,
                    ip TEXT,
                    device_name TEXT,
                    event_type TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS threat_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    client_ip TEXT,
                    app_name TEXT,
                    target TEXT,
                    threat_type TEXT,
                    action_taken TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS blocked_apps (
                    app_name TEXT PRIMARY KEY,
                    created_at REAL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS blocked_countries (
                    country_code TEXT PRIMARY KEY,
                    created_at REAL
                )
            """)
            for col_def in [
                "safesearch INTEGER DEFAULT 0",
                "paused_until REAL DEFAULT 0",
                "bedtime_enabled INTEGER DEFAULT 0",
                "bedtime_start TEXT DEFAULT '22:00'",
                "bedtime_end TEXT DEFAULT '07:00'",
                "homework_enabled INTEGER DEFAULT 0",
                "homework_start TEXT DEFAULT '15:00'",
                "homework_end TEXT DEFAULT '17:30'",
                "bedtime_weekend_start TEXT DEFAULT '23:30'",
                "bedtime_weekend_end TEXT DEFAULT '08:30'",
                "homework_weekend_enabled INTEGER DEFAULT 0",
                "study_mode INTEGER DEFAULT 0",
                "daily_limit_mins INTEGER DEFAULT 0",
                "bonus_mins_today INTEGER DEFAULT 0",
                "bonus_date TEXT DEFAULT ''",
                "profile_name TEXT DEFAULT ''",
                "screen_time_paused INTEGER DEFAULT 0",
            ]:
                try:
                    conn.execute(f"ALTER TABLE device_parental_settings ADD COLUMN {col_def}")
                except sqlite3.Error:
                    pass
            for tbl_name in ("parental_rules", "device_parental_rules"):
                try:
                    conn.execute(f"ALTER TABLE {tbl_name} ADD COLUMN expires_at REAL DEFAULT 0")
                except sqlite3.Error:
                    pass
            try:
                conn.execute("ALTER TABLE temp_unblocks ADD COLUMN paused_rem_sec REAL DEFAULT 0")
            except sqlite3.Error:
                pass
            try:
                conn.execute("ALTER TABLE lan_devices ADD COLUMN trusted INTEGER DEFAULT 1")
            except sqlite3.Error:
                pass
            try:
                conn.execute("ALTER TABLE lan_devices ADD COLUMN profile_name TEXT DEFAULT ''")
            except sqlite3.Error:
                pass
            for col_def in [
                "connected_router TEXT DEFAULT ''",
                "connected_interface TEXT DEFAULT ''",
                "router_manual INTEGER DEFAULT 0",
                "force_huawei INTEGER DEFAULT 0",
            ]:
                try:
                    conn.execute(f"ALTER TABLE lan_devices ADD COLUMN {col_def}")
                except sqlite3.Error:
                    pass
            conn.execute("""
                CREATE TABLE IF NOT EXISTS router_nodes (
                    ip TEXT PRIMARY KEY,
                    mac TEXT DEFAULT '',
                    name TEXT DEFAULT '',
                    router_type TEXT DEFAULT 'auto',
                    role TEXT DEFAULT 'router',
                    username TEXT DEFAULT 'admin',
                    password TEXT DEFAULT '',
                    last_sync REAL DEFAULT 0,
                    last_status TEXT DEFAULT '',
                    client_count INTEGER DEFAULT 0
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS daily_app_usage (
                    date_str TEXT,
                    app_name TEXT,
                    category TEXT,
                    bytes_sent INTEGER DEFAULT 0,
                    bytes_received INTEGER DEFAULT 0,
                    PRIMARY KEY (date_str, app_name)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS screen_time_usage (
                    date_str TEXT,
                    client_ip TEXT,
                    preset TEXT,
                    minutes_used INTEGER DEFAULT 0,
                    last_tick_min INTEGER DEFAULT 0,
                    PRIMARY KEY (date_str, client_ip, preset)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS unlock_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    client_ip TEXT,
                    device_name TEXT,
                    domain TEXT,
                    reason TEXT,
                    status TEXT DEFAULT 'pending'
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS safety_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    client_ip TEXT,
                    domain TEXT,
                    matched_keyword TEXT,
                    category TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS family_profiles (
                    profile_name TEXT PRIMARY KEY,
                    daily_limit_mins INTEGER DEFAULT 0,
                    bonus_mins_today INTEGER DEFAULT 0,
                    bonus_date TEXT DEFAULT '',
                    study_mode INTEGER DEFAULT 0,
                    paused_until REAL DEFAULT 0,
                    bedtime_enabled INTEGER DEFAULT 0,
                    bedtime_start TEXT DEFAULT '22:00',
                    bedtime_end TEXT DEFAULT '07:00',
                    bedtime_weekend_start TEXT DEFAULT '23:30',
                    bedtime_weekend_end TEXT DEFAULT '08:30',
                    homework_enabled INTEGER DEFAULT 0,
                    homework_start TEXT DEFAULT '15:00',
                    homework_end TEXT DEFAULT '17:30'
                )
            """)
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def _load_cache_from_db(self):
        try:
            with _db_connect(self.db_path) as conn:
                cur = conn.execute("SELECT ip, hostname, org, isp, country, country_code, city, as_name FROM ip_cache")
                for row in cur.fetchall():
                    self.cache[row[0]] = {
                        "hostname": row[1] or "",
                        "org": row[2] or "",
                        "isp": row[3] or "",
                        "country": row[4] or "",
                        "countryCode": row[5] or "",
                        "city": row[6] or "",
                        "asName": row[7] or "",
                    }
        except sqlite3.Error:
            pass

    def get_info(self, ip: str) -> dict:
        scope = classify_ip(ip)
        if scope == "loopback":
            return {
                "hostname": "localhost",
                "org": "This Computer (Loopback)",
                "isp": "Local IPC",
                "country": "Local",
                "countryCode": "LO",
                "city": "",
                "asName": "",
            }
        if scope == "lan":
            with self.lock:
                if ip in self.cache:
                    return self.cache[ip]
            return {
                "hostname": f"LAN Device ({ip})",
                "org": "Local Network (LAN)",
                "isp": "Private Network",
                "country": "LAN",
                "countryCode": "LAN",
                "city": "",
                "asName": "",
            }

        with self.lock:
            if ip in self.cache:
                return self.cache[ip]
            if ip not in self.pending:
                self.pending.add(ip)
                self.queue.append(ip)

        return {
            "hostname": "Resolving...",
            "org": "Looking up provider...",
            "isp": "",
            "country": "",
            "countryCode": "",
            "city": "",
            "asName": "",
        }

    def _worker_loop(self):
        while True:
            batch = []
            with self.lock:
                while self.queue and len(batch) < 15:
                    batch.append(self.queue.popleft())

            if not batch:
                time.sleep(0.5)
                continue

            # Step 1: Reverse DNS lookup for each IP concurrently so slow PTR servers don't block the queue
            rdns_results = {}
            def _lookup_ptr(target_ip: str):
                try:
                    host, _, _ = socket.gethostbyaddr(target_ip)
                    return host
                except Exception:
                    return ""

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                fut_map = {pool.submit(_lookup_ptr, ip): ip for ip in batch}
                for fut in concurrent.futures.as_completed(fut_map):
                    ip = fut_map[fut]
                    try:
                        rdns_results[ip] = fut.result()
                    except Exception:
                        rdns_results[ip] = ""

            # Step 2: Query ip-api.com batch endpoint for public IPs
            public_ips = [ip for ip in batch if classify_ip(ip) == "internet"]
            geo_results = {}
            if public_ips:
                try:
                    payload = json.dumps([
                        {"query": ip, "fields": "status,query,country,countryCode,city,isp,org,as,reverse"}
                        for ip in public_ips
                    ]).encode("utf-8")
                    req = urllib.request.Request(
                        "http://ip-api.com/batch",
                        data=payload,
                        headers={"Content-Type": "application/json", "User-Agent": "NetWatch-LocalMonitor/1.0"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=4.0) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                        if isinstance(data, list):
                            for item in data:
                                q = item.get("query")
                                if q and item.get("status") == "success":
                                    geo_results[q] = item
                except Exception:
                    pass

            # Save results
            now = time.time()
            rows_to_save = []
            with self.lock:
                for ip in batch:
                    geo = geo_results.get(ip, {})
                    hostname = rdns_results.get(ip) or geo.get("reverse") or ""
                    org = geo.get("org") or geo.get("isp") or self._infer_org_from_hostname(hostname) or "External Server"
                    isp = geo.get("isp") or ""
                    country = geo.get("country") or ""
                    country_code = geo.get("countryCode") or ""
                    city = geo.get("city") or ""
                    as_name = geo.get("as") or ""

                    info = {
                        "hostname": hostname,
                        "org": org,
                        "isp": isp,
                        "country": country,
                        "countryCode": country_code,
                        "city": city,
                        "asName": as_name,
                    }
                    self.cache[ip] = info
                    self.pending.discard(ip)
                    rows_to_save.append((ip, hostname, org, isp, country, country_code, city, as_name, now))

            if rows_to_save:
                try:
                    with _db_connect(self.db_path) as conn:
                        conn.executemany(
                            """INSERT OR REPLACE INTO ip_cache
                               (ip, hostname, org, isp, country, country_code, city, as_name, updated_at)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            rows_to_save,
                        )
                except sqlite3.Error:
                    pass

    @staticmethod
    def _infer_org_from_hostname(hostname: str) -> str:
        h = (hostname or "").lower()
        if not h:
            return ""
        if "1e100.net" in h or "google" in h or "googleusercontent" in h:
            return "Google LLC"
        if "amazonaws.com" in h or "cloudfront.net" in h:
            return "Amazon Web Services (AWS)"
        if "cloudflare" in h:
            return "Cloudflare CDN"
        if "akamai" in h or "akadns" in h:
            return "Akamai Technologies"
        if "fastly" in h:
            return "Fastly CDN"
        if "steam" in h or "valve" in h:
            return "Valve / Steam Network"
        if "battle.net" in h or "blizzard" in h:
            return "Blizzard Entertainment"
        if "github" in h:
            return "GitHub, Inc."
        if "microsoft" in h or "azure" in h or "msedge" in h:
            return "Microsoft Corporation"
        return ""


class BrowserWebsiteInspector:
    """
    Reads live open tabs (from Firefox recovery.jsonlz4) and recently accessed websites
    (from Firefox places.sqlite + WAL and NetWatch DNS queries) so the Connection Inspector
    can display every accessed website instead of just saying 'Firefox Web Browser'.
    """

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.lock = threading.Lock()
        self._cache = None
        self._cache_ts = 0.0
        self._last_mtimes = None

    @staticmethod
    def _decompress_mozlz4(raw: bytes) -> bytes:
        if len(raw) < 12 or raw[:8] != b"mozLz40\x00":
            return b""
        src = raw[12:]
        out = bytearray()
        i = 0
        n = len(src)
        while i < n:
            token = src[i]
            i += 1
            lit_len = token >> 4
            if lit_len == 15:
                while i < n:
                    b = src[i]
                    i += 1
                    lit_len += b
                    if b != 255:
                        break
            out.extend(src[i : i + lit_len])
            i += lit_len
            if i >= n:
                break
            if i + 2 > n:
                break
            offset = src[i] | (src[i + 1] << 8)
            i += 2
            if offset <= 0 or offset > len(out):
                break
            match_len = (token & 0x0F) + 4
            if match_len == 19:
                while i < n:
                    b = src[i]
                    i += 1
                    match_len += b
                    if b != 255:
                        break
            start = len(out) - offset
            for j in range(match_len):
                out.append(out[start + j])
        return bytes(out)

    @staticmethod
    def _clean_domain(url_or_host: str) -> str:
        if "://" in url_or_host:
            host = urllib.parse.urlparse(url_or_host).hostname or ""
        else:
            host = url_or_host.split("/")[0].split(":")[0]
        host = host.lower().strip().strip(".")
        return host

    def get_accessed_websites(self, limit: int = 80) -> dict:
        now = time.time()
        with self.lock:
            if self._cache is not None and (now - self._cache_ts) < 15.0:
                return self._cache

        # Check mtime of Firefox recovery.jsonlz4/places.sqlite AND Chromium/Brave/Chrome/Vivaldi History DBs
        profile_roots = [
            os.path.expanduser("~/.config/mozilla/firefox/*.default*"),
            os.path.expanduser("~/.mozilla/firefox/*.default*"),
        ]
        profile_dirs = []
        for pattern in profile_roots:
            for p in glob.glob(pattern):
                if os.path.isdir(p) and p not in profile_dirs:
                    profile_dirs.append(p)

        chromium_history_paths = []
        for c_pattern in [
            "~/.config/google-chrome/*/History",
            "~/.config/chromium/*/History",
            "~/.config/BraveSoftware/Brave-Browser/*/History",
            "~/.config/vivaldi/*/History",
        ]:
            for hp in glob.glob(os.path.expanduser(c_pattern)):
                if os.path.isfile(hp) and hp not in chromium_history_paths:
                    chromium_history_paths.append(hp)

        current_mtimes = []
        for pdir in profile_dirs:
            for rel in ("sessionstore-backups/recovery.jsonlz4", "places.sqlite", "places.sqlite-wal"):
                fp = os.path.join(pdir, rel)
                try:
                    current_mtimes.append((fp, os.path.getmtime(fp)))
                except OSError:
                    pass
        for chp in chromium_history_paths:
            try:
                current_mtimes.append((chp, os.path.getmtime(chp)))
            except OSError:
                pass
        mtime_sig = tuple(current_mtimes)

        with self.lock:
            if self._cache is not None and mtime_sig == self._last_mtimes and (now - self._cache_ts) < 60.0:
                self._cache_ts = now
                return self._cache

        open_tabs = []
        history_sites = []
        seen_open_urls = set()

        for pdir in profile_dirs:
            for rel in (
                "sessionstore-backups/recovery.jsonlz4",
                "sessionstore-backups/recovery.baklz4",
                "sessionstore.jsonlz4",
            ):
                spath = os.path.join(pdir, rel)
                if not os.path.exists(spath):
                    continue
                try:
                    with open(spath, "rb") as f:
                        dec = self._decompress_mozlz4(f.read())
                    if not dec:
                        continue
                    obj = json.loads(dec.decode("utf-8", errors="replace"))
                    for w in obj.get("windows", []):
                        for tab in w.get("tabs", []):
                            entries = tab.get("entries", [])
                            if not entries:
                                continue
                            idx = tab.get("index", len(entries)) - 1
                            idx = max(0, min(len(entries) - 1, idx))
                            e = entries[idx]
                            url = e.get("url") or ""
                            if not url or url.startswith(("about:", "moz-extension:", "chrome:", "javascript:", "data:")):
                                continue
                            domain = self._clean_domain(url)
                            if not domain or domain in ("127.0.0.1", "localhost"):
                                continue
                            if url in seen_open_urls:
                                continue
                            seen_open_urls.add(url)
                            last_acc = (tab.get("lastAccessed") or 0) / 1000.0
                            open_tabs.append({
                                "domain": domain,
                                "title": e.get("title") or domain,
                                "url": url,
                                "timestamp": last_acc if last_acc > 0 else now,
                                "source": "open_tab",
                                "browser": "Firefox",
                                "is_open_tab": True,
                            })
                    if open_tabs:
                        break
                except Exception:
                    pass

        open_tabs.sort(key=lambda x: x["timestamp"], reverse=True)

        # 2. Read accessed websites from Firefox places.sqlite (try immutable read-only URI first to avoid disk copy)
        seen_domains = {t["domain"]: t for t in open_tabs}
        seen_history_keys = set()

        for pdir in profile_dirs:
            places_path = os.path.join(pdir, "places.sqlite")
            if not os.path.exists(places_path):
                continue
            try:
                with _db_connect(f"file:{places_path}?mode=ro", uri=True, timeout=1.5) as conn:
                    cur = conn.execute(
                        """SELECT url, title, last_visit_date, visit_count
                           FROM moz_places
                           WHERE last_visit_date IS NOT NULL
                             AND url NOT LIKE 'place:%'
                             AND url NOT LIKE 'about:%'
                             AND url NOT LIKE 'moz-extension:%'
                           ORDER BY last_visit_date DESC
                           LIMIT 250"""
                    )
                    for url, title, last_visit_us, visit_count in cur.fetchall():
                        domain = self._clean_domain(url)
                        if not domain or domain in ("127.0.0.1", "localhost"):
                            continue
                        ts = (last_visit_us or 0) / 1_000_000.0
                        clean_title = (title or "").strip()
                        if not clean_title and any(x["domain"] == domain for x in history_sites):
                            continue
                        dedup_key = f"{domain}|{clean_title or url}"
                        if dedup_key in seen_history_keys:
                            continue
                        seen_history_keys.add(dedup_key)
                        item = {
                            "domain": domain,
                            "title": clean_title or domain,
                            "url": url,
                            "timestamp": ts,
                            "visit_count": visit_count or 1,
                            "source": "browser_history",
                            "browser": "Firefox",
                            "is_open_tab": any(t["url"] == url or t["domain"] == domain for t in open_tabs),
                        }
                        history_sites.append(item)
                        if len(history_sites) >= limit:
                            break
            except Exception:
                pass

        # 2b. Read accessed websites from Chrome / Brave / Chromium / Vivaldi History SQLite DBs
        WEBKIT_EPOCH_OFFSET = 11644473600.0
        for chp in chromium_history_paths:
            browser_label = "Brave" if "Brave" in chp else ("Vivaldi" if "vivaldi" in chp else ("Chromium" if "chromium" in chp else "Chrome"))
            try:
                try:
                    conn_ctx = _db_connect(f"file:{chp}?mode=ro", uri=True, timeout=1.0)
                except sqlite3.Error:
                    conn_ctx = _db_connect(f"file:{chp}?mode=ro&immutable=1", uri=True, timeout=1.0)
                with conn_ctx as conn:
                    cur = conn.execute(
                        """SELECT url, title, last_visit_time, visit_count
                           FROM urls
                           WHERE last_visit_time > 0
                             AND url NOT LIKE 'chrome:%'
                             AND url NOT LIKE 'chrome-extension:%'
                             AND url NOT LIKE 'brave:%'
                             AND url NOT LIKE 'vivaldi:%'
                           ORDER BY last_visit_time DESC
                           LIMIT 150"""
                    )
                    for url, title, last_visit_wk, visit_count in cur.fetchall():
                        domain = self._clean_domain(url)
                        if not domain or domain in ("127.0.0.1", "localhost"):
                            continue
                        ts = max(0.0, ((last_visit_wk or 0) / 1_000_000.0) - WEBKIT_EPOCH_OFFSET)
                        clean_title = (title or "").strip()
                        dedup_key = f"{domain}|{clean_title or url}"
                        if dedup_key in seen_history_keys:
                            continue
                        seen_history_keys.add(dedup_key)
                        history_sites.append({
                            "domain": domain,
                            "title": clean_title or domain,
                            "url": url,
                            "timestamp": ts,
                            "visit_count": visit_count or 1,
                            "source": "browser_history",
                            "browser": browser_label,
                            "is_open_tab": any(t["url"] == url or t["domain"] == domain for t in open_tabs),
                        })
            except Exception:
                pass

        history_sites.sort(key=lambda x: x["timestamp"], reverse=True)

        # 3. Also pull unique domains from NetWatch's local DNS query log so background/API websites are included
        dns_domains = []
        try:
            with _db_connect(self.db_path) as conn:
                cur = conn.execute(
                    """SELECT domain, MAX(timestamp) as last_ts, MAX(blocked) as blk, COUNT(*) as cnt
                       FROM dns_query_log
                       GROUP BY domain
                       ORDER BY last_ts DESC
                       LIMIT 100"""
                )
                for dom, last_ts, blk, cnt in cur.fetchall():
                    if not dom:
                        continue
                    dns_domains.append({
                        "domain": dom,
                        "title": dom,
                        "url": f"https://{dom}",
                        "timestamp": last_ts,
                        "visit_count": cnt,
                        "blocked": bool(blk),
                        "source": "dns",
                        "is_open_tab": any(t["domain"] == dom or dom.endswith("." + t["domain"].replace("www.", "")) for t in open_tabs),
                    })
        except sqlite3.Error:
            pass

        # Build a deduplicated summary list of unique domains accessed (open tabs first, then history, then DNS)
        unique_sites = []
        seen_site_domains = set()
        for item in open_tabs + history_sites:
            base_dom = item["domain"]
            if base_dom not in seen_site_domains:
                seen_site_domains.add(base_dom)
                unique_sites.append(item)

        result = {
            "open_tabs": open_tabs,
            "accessed_pages": history_sites[:limit],
            "unique_websites": unique_sites[:limit],
            "dns_domains": dns_domains[:60],
        }
        with self.lock:
            self._cache = result
            self._cache_ts = now
            self._last_mtimes = mtime_sig
        return result


class NetworkScanner:
    """Continuously scans kernel sockets via `ss -tupni` and `/proc/net/dev`."""

    USER_RE = re.compile(r'\("([^"]+)",pid=(\d+),fd=(\d+)\)')
    METRIC_BYTES_SENT_RE = re.compile(r'\bbytes_sent:(\d+)')
    METRIC_BYTES_RECV_RE = re.compile(r'\bbytes_received:(\d+)')
    METRIC_BYTES_ACKED_RE = re.compile(r'\bbytes_acked:(\d+)')
    METRIC_RTT_RE = re.compile(r'\brtt:([0-9.]+)/')

    def __init__(self, ip_intel: IPIntelligence, browser_inspector: BrowserWebsiteInspector = None):
        self.ip_intel = ip_intel
        self.browser_inspector = browser_inspector or BrowserWebsiteInspector(ip_intel.db_path)
        self.proc_resolver = ProcessResolver()
        self.lock = threading.Lock()
        self.fw_lock = threading.Lock()

        # Connection tracking: conn_key -> dict
        self.connections = {}
        # Interface counters from /proc/net/dev
        self.prev_iface_bytes = None
        self.prev_iface_time = None
        # Timeline history (last 60 ticks of global bandwidth)
        self.bandwidth_timeline = collections.deque(maxlen=60)
        self.session_start = time.time()
        self.total_session_sent = 0
        self.total_session_recv = 0
        self.current_up_bps = 0.0
        self.current_down_bps = 0.0
        self.last_db_flush = time.time()
        self.last_client_poll = time.time()
        self._cached_snapshots = {}
        self._dirty_keys = set()
        self.pending_app_usage = {}  # (date_str, app_name) -> [category, d_sent, d_recv]
        self.throttled_pids = {}  # pid -> duty_cycle_pct (10..90)
        self.blocked_apps = set()        # app_name -> blocked from internet
        self.blocked_countries = set()   # countryCode (e.g. 'RU', 'CN', 'KP') -> blocked
        self.threat_shield_enabled = True
        self.daily_data_cap_mb = 0
        self.monthly_data_cap_mb = 0
        self._last_cap_alert_day = ""
        self._last_threat_alert_ts = {}
        self.recent_threats = collections.deque(maxlen=25)
        self.parental_ref = None
        self.lan_scanner_ref = None
        self._ss_cap_checked = False
        self._load_caps_from_db()

        self.thread = threading.Thread(target=self._run_loop, daemon=True)
        self.thread.start()
        self.qos_thread = threading.Thread(target=self._qos_shaper_loop, daemon=True)
        self.qos_thread.start()
        self.stream_enforcer_thread = threading.Thread(target=self._stream_enforcer_loop, daemon=True)
        self.stream_enforcer_thread.start()

    KNOWN_THREAT_INDICATORS = (
        ("cryptominer", ("xmrig", "minexmr", "nanopool.org", "supportxmr.com", "2miners.com", "ethermine.org", "nicehash.com", "herominers.com", "c3pool.com", "hashvault.pro")),
        ("malware_c2", ("feodotracker", "urlhaus", "dridex", "emotet", "qakbot", "trickbot", "cobaltstrike", "ngrok-free.app", "duckdns.org", "no-ip.org", " Serveo.net".strip().lower())),
        ("phishing_scam", ("free-robux", "steam-gift", "discord-nitro-free", "airdrop-claim", "wallet-validate")),
    )
    KNOWN_MINER_PORTS = {3333, 4444, 5555, 7777, 14433, 14444}

    def _load_caps_from_db(self):
        try:
            with _db_connect(self.ip_intel.db_path) as conn:
                cur = conn.execute("SELECT key, value FROM parental_settings WHERE key IN ('daily_data_cap_mb', 'monthly_data_cap_mb', 'threat_shield_enabled')")
                m = dict(cur.fetchall())
                self.daily_data_cap_mb = int(float(m.get("daily_data_cap_mb") or 0))
                self.monthly_data_cap_mb = int(float(m.get("monthly_data_cap_mb") or 0))
                if "threat_shield_enabled" in m:
                    self.threat_shield_enabled = m["threat_shield_enabled"] != "0"
                cur_a = conn.execute("SELECT app_name FROM blocked_apps")
                self.blocked_apps = {r[0] for r in cur_a.fetchall()}
                cur_c = conn.execute("SELECT country_code FROM blocked_countries")
                self.blocked_countries = {r[0].upper() for r in cur_c.fetchall()}
                cur_th = conn.execute(
                    "SELECT id, timestamp, client_ip, app_name, target, threat_type, action_taken FROM threat_alerts ORDER BY timestamp DESC LIMIT 20"
                )
                for r in reversed(cur_th.fetchall()):
                    self.recent_threats.appendleft({
                        "id": r[0],
                        "timestamp": r[1],
                        "client_ip": r[2],
                        "app_name": r[3],
                        "target": r[4],
                        "threat_type": r[5],
                        "action_taken": r[6],
                    })
        except Exception:
            pass

    def set_app_blocked(self, app_name: str, blocked: bool):
        clean = (app_name or "").strip()
        if not clean or "NetWatch" in clean:
            return
        with self.lock:
            if blocked:
                self.blocked_apps.add(clean)
            else:
                self.blocked_apps.discard(clean)
        try:
            with _db_connect(self.ip_intel.db_path) as conn:
                if blocked:
                    conn.execute("INSERT OR REPLACE INTO blocked_apps (app_name, created_at) VALUES (?, ?)", (clean, time.time()))
                else:
                    conn.execute("DELETE FROM blocked_apps WHERE app_name = ?", (clean,))
        except sqlite3.Error:
            pass
        with self.lock:
            self._cached_snapshots.clear()
        threading.Thread(target=self.sync_kernel_firewall, daemon=True).start()
        if blocked:
            threading.Thread(
                target=self.kill_connections_matching,
                kwargs={"app_name": clean},
                daemon=True,
            ).start()

    def set_country_blocked(self, country_code: str, blocked: bool):
        cc = (country_code or "").strip().upper()[:4]
        if not cc or cc in ("LO", "LAN"):
            return
        with self.lock:
            if blocked:
                self.blocked_countries.add(cc)
            else:
                self.blocked_countries.discard(cc)
        try:
            with _db_connect(self.ip_intel.db_path) as conn:
                if blocked:
                    conn.execute("INSERT OR REPLACE INTO blocked_countries (country_code, created_at) VALUES (?, ?)", (cc, time.time()))
                else:
                    conn.execute("DELETE FROM blocked_countries WHERE country_code = ?", (cc,))
        except sqlite3.Error:
            pass
        with self.lock:
            self._cached_snapshots.clear()
        threading.Thread(target=self.sync_kernel_firewall, daemon=True).start()
        if blocked:
            threading.Thread(
                target=self.kill_connections_matching,
                kwargs={"country_code": cc},
                daemon=True,
            ).start()

    def set_threat_shield(self, enabled: bool):
        with self.lock:
            self.threat_shield_enabled = bool(enabled)
            self._cached_snapshots.clear()
        try:
            with _db_connect(self.ip_intel.db_path) as conn:
                conn.execute("INSERT OR REPLACE INTO parental_settings (key, value) VALUES ('threat_shield_enabled', ?)", ("1" if enabled else "0",))
        except sqlite3.Error:
            pass

    def _log_threat_event(self, client_ip: str, app_name: str, target: str, threat_type: str, action_taken: str):
        now = time.time()
        key = (app_name, target, threat_type)
        if now - self._last_threat_alert_ts.get(key, 0.0) < 60.0:
            return
        self._last_threat_alert_ts[key] = now
        self.recent_threats.appendleft({
            "id": int(now * 1000),
            "timestamp": now,
            "client_ip": client_ip,
            "app_name": app_name,
            "target": target,
            "threat_type": threat_type,
            "action_taken": action_taken,
        })
        try:
            with _db_connect(self.ip_intel.db_path) as conn:
                conn.execute(
                    "INSERT INTO threat_alerts (timestamp, client_ip, app_name, target, threat_type, action_taken) VALUES (?, ?, ?, ?, ?, ?)",
                    (now, client_ip, app_name, target, threat_type, action_taken),
                )
        except sqlite3.Error:
            pass
        try:
            subprocess.Popen(
                [
                    "notify-send",
                    "-a",
                    "NetWatch",
                    f"🛡️ NetWatch Security Shield ({threat_type})",
                    f"{app_name} -> {target} ({action_taken})",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass

    def set_data_caps(self, daily_mb: int, monthly_mb: int):
        self.daily_data_cap_mb = max(0, int(daily_mb))
        self.monthly_data_cap_mb = max(0, int(monthly_mb))
        try:
            with _db_connect(self.ip_intel.db_path) as conn:
                conn.execute("INSERT OR REPLACE INTO parental_settings (key, value) VALUES ('daily_data_cap_mb', ?)", (str(self.daily_data_cap_mb),))
                conn.execute("INSERT OR REPLACE INTO parental_settings (key, value) VALUES ('monthly_data_cap_mb', ?)", (str(self.monthly_data_cap_mb),))
        except sqlite3.Error:
            pass

    def set_process_throttle(self, pid: int, duty_pct: int) -> tuple:
        if not pid or pid <= 1 or pid == os.getpid():
            return False, "Cannot throttle protected or NetWatch process."
        if duty_pct <= 0 or duty_pct >= 100:
            self.throttled_pids.pop(pid, None)
            with self.lock:
                self._cached_snapshots.clear()
            try:
                os.kill(pid, signal.SIGCONT)
            except OSError:
                pass
            return True, f"Removed bandwidth throttle from PID {pid}."
        clamped = max(15, min(85, int(duty_pct)))
        self.throttled_pids[pid] = clamped
        with self.lock:
            self._cached_snapshots.clear()
        return True, f"Throttled PID {pid} to {clamped}% bandwidth duty cycle."

    def _qos_shaper_loop(self):
        """User-space process traffic shaper via high-frequency SIGSTOP/SIGCONT duty cycling."""
        while True:
            active_throttles = dict(self.throttled_pids)
            if not active_throttles:
                time.sleep(1.0)
                continue
            period = 0.25
            for pid, pct in list(active_throttles.items()):
                if not os.path.exists(f"/proc/{pid}"):
                    self.throttled_pids.pop(pid, None)
                    continue
                run_t = period * (pct / 100.0)
                stop_t = max(0.02, period - run_t)
                try:
                    os.kill(pid, signal.SIGSTOP)
                    time.sleep(stop_t)
                    os.kill(pid, signal.SIGCONT)
                    time.sleep(run_t)
                except OSError:
                    self.throttled_pids.pop(pid, None)

    def _ensure_ss_kill_capability(self, interactive: bool = False) -> bool:
        """Check whether /usr/bin/ss and /usr/bin/nft have CAP_NET_ADMIN. Only invoke pkexec when interactive=True."""
        try:
            res_ss = subprocess.run(["getcap", "/usr/bin/ss"], capture_output=True, text=True, timeout=1.5, check=False)
            res_nft = subprocess.run(["getcap", "/usr/bin/nft"], capture_output=True, text=True, timeout=1.5, check=False)
            if "cap_net_admin" in (res_ss.stdout or "") and "cap_net_admin" in (res_nft.stdout or ""):
                self._ss_cap_checked = True
                return True
        except Exception:
            pass
        if not interactive or self._ss_cap_checked:
            return False
        self._ss_cap_checked = True
        try:
            subprocess.run(
                [
                    "pkexec",
                    "sh",
                    "-c",
                    "setcap cap_net_admin,cap_sys_ptrace,cap_dac_read_search+ep $(readlink -f /usr/bin/ss) && "
                    "setcap cap_net_admin,cap_net_raw+ep $(readlink -f /usr/bin/nft) && "
                    "echo 'net.ipv4.ip_unprivileged_port_start=53' > /etc/sysctl.d/99-netwatch-dns.conf && "
                    "sysctl -w net.ipv4.ip_unprivileged_port_start=53 || true",
                ],
                timeout=30.0,
                check=False,
            )
            res2 = subprocess.run(["getcap", "/usr/bin/nft"], capture_output=True, text=True, timeout=1.5, check=False)
            return "cap_net_admin" in (res2.stdout or "")
        except Exception:
            return False

    def sync_kernel_firewall(self):
        """Sync an isolated nftables table (inet netwatch) for 0ms packet rejection of blocked local servers (Jellyfin/Plex) and paused devices."""
        if not self.fw_lock.acquire(blocking=False):
            return
        try:
            self._sync_kernel_firewall_locked()
        finally:
            self.fw_lock.release()

    def _sync_kernel_firewall_locked(self):
        self._ensure_ss_kill_capability(interactive=False)
        p = self.parental_ref
        gw_ip = (self.lan_scanner_ref.gateway_ip if self.lan_scanner_ref else "") or ""
        local_ip = (self.lan_scanner_ref.local_ip if self.lan_scanner_ref else "") or ""

        with self.lock:
            blocked_apps_now = set(self.blocked_apps)

        in_rules = [
            f"ip saddr {{ 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12 }} udp dport {{ 53, 5354 }} accept",
            f"ip saddr {{ 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12 }} tcp dport {{ 53, 5354, {PORT} }} accept",
        ]
        out_rules = []
        fwd_rules = []
        nat_pre_rules = []
        raw_pre_rules = []
        netdev_in_rules = []
        netdev_egress_rules = []

        if not hasattr(self, "_quarantined_devices"):
            self._quarantined_devices = {}
        if not hasattr(self, "_curing_devices"):
            self._curing_devices = {}
        if not hasattr(self, "_arp_trigger_ips"):
            self._arp_trigger_ips = []

        # 1. Per-App Firewall for local servers (Jellyfin :8096/:8920, Plex :32400) or Global Jellyfin Block
        jellyfin_global_blocked = (
            "Jellyfin Media Server" in blocked_apps_now
            or (p and p.is_domain_blocked("jellyfin.server", client_ip=""))
        )
        if jellyfin_global_blocked:
            in_rules.append("tcp dport { 8096, 8920, 32400 } reject with tcp reset")
            out_rules.append("tcp sport { 8096, 8920, 32400 } reject with tcp reset")
            in_rules.append("udp dport { 1900, 7359 } drop")

        if "Plex Media Server" in blocked_apps_now and not jellyfin_global_blocked:
            in_rules.append("tcp dport 32400 reject with tcp reset")
            out_rules.append("tcp sport 32400 reject with tcp reset")

        # 1b. Block outbound/inbound traffic for any other blocked apps, blocked countries, or blocked domains with known active/resolved IPs
        with self.lock:
            active_conns_snapshot = list(self.connections.values())
            blocked_countries_now = set(self.blocked_countries)

        blocked_dest_v4 = set()
        blocked_dest_v6 = set()
        if p:
            local_aliases = p._get_client_ip_aliases(local_ip) if local_ip else []
            with p.lock:
                raw_blocked_doms = set(p.blocked_domains)
                for cip in local_aliases:
                    raw_blocked_doms.update(p.device_blocked_domains.get(cip, set()))
            if p.is_homework_active(local_ip) or p.get_device_screen_time_status(local_ip).get("exceeded"):
                with p.lock:
                    raw_blocked_doms.update(p._homework_domains)
            if p.block_vpn_doh:
                raw_blocked_doms.update(p.VPN_DOH_BYPASS_DOMAINS)
            local_blocked_doms = {d for d in raw_blocked_doms if p.is_domain_blocked(d, client_ip=local_ip)}
            for resolved_ip in p.get_ips_for_domains(local_blocked_doms):
                try:
                    addr_obj = ipaddress.ip_address(resolved_ip)
                    if not addr_obj.is_private and not addr_obj.is_loopback:
                        if isinstance(addr_obj, ipaddress.IPv4Address):
                            blocked_dest_v4.add(resolved_ip)
                        else:
                            blocked_dest_v6.add(resolved_ip)
                except ValueError:
                    pass

        for c in active_conns_snapshot:
            c_app = c.get("app_name") or ""
            rem_ip = c.get("remote_ip") or ""
            c_scope = c.get("scope") or ""
            info = c.get("ip_info") or {}
            cc = (info.get("countryCode") or "").upper()
            host = (info.get("hostname") or "").lower()
            dns_dom = (p.ip_domain_map.get(rem_ip, "") if p else "")
            if c_scope == "internet" and rem_ip:
                domain_blocked_here = bool(
                    p and (
                        (host and host != "resolving..." and p.is_domain_blocked(host, client_ip=local_ip))
                        or (dns_dom and p.is_domain_blocked(dns_dom, client_ip=local_ip))
                    )
                )
                if c_app in blocked_apps_now or (cc and cc in blocked_countries_now) or domain_blocked_here:
                    try:
                        addr_obj = ipaddress.ip_address(rem_ip)
                        if isinstance(addr_obj, ipaddress.IPv4Address):
                            blocked_dest_v4.add(rem_ip)
                        else:
                            blocked_dest_v6.add(rem_ip)
                    except ValueError:
                        pass

        if blocked_dest_v4:
            v4_set = ", ".join(sorted(blocked_dest_v4)[:128])
            out_rules.append(f"ip daddr {{ {v4_set} }} reject")
            in_rules.append(f"ip saddr {{ {v4_set} }} drop")
        if blocked_dest_v6:
            v6_set = ", ".join(sorted(blocked_dest_v6)[:128])
            out_rules.append(f"ip6 daddr {{ {v6_set} }} reject")
            in_rules.append(f"ip6 saddr {{ {v6_set} }} drop")

        # 2. Global Pause or This-PC Pause: block all non-LAN outbound internet traffic at the kernel level (0ms)
        if p and (p.is_internet_paused("") or (local_ip and p.is_internet_paused(local_ip))):
            out_rules.append(f"ip daddr != {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 }} tcp dport != {{ 53, {PORT} }} reject with tcp reset")
            out_rules.append("ip daddr != { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 } udp dport != { 53, 67, 68 } drop")
            out_rules.append("ip6 daddr != { ::1, fe80::/10, fc00::/7, ff00::/8 } meta l4proto { tcp, udp } reject")

        # 3. Per-device Pause or Per-device Jellyfin/LAN Block (IPv4 + Hardware MAC address enforcement)
        if p:
            known_ips = set()
            ip_to_mac = {}
            if self.lan_scanner_ref:
                with self.lan_scanner_ref.lock:
                    for d in self.lan_scanner_ref.online_devices.values():
                        dip_val = d.get("ip")
                        dmac_val = (d.get("mac") or "").lower().strip()
                        if dip_val:
                            known_ips.add(dip_val)
                            if dmac_val and re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", dmac_val):
                                ip_to_mac[dip_val] = dmac_val
                try:
                    with _db_connect(self.ip_intel.db_path) as conn:
                        for r_mac, r_ip in conn.execute("SELECT mac, ip FROM lan_devices").fetchall():
                            if r_ip:
                                known_ips.add(r_ip)
                                m_clean = (r_mac or "").lower().strip()
                                if r_ip not in ip_to_mac and re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", m_clean):
                                    ip_to_mac[r_ip] = m_clean
                except sqlite3.Error:
                    pass
            with p.lock:
                known_ips.update(p.device_paused_until.keys())
                known_ips.update(p.device_blocked_domains.keys())
                known_ips.update(p.device_schedules.keys())
                known_ips.update(p.device_profiles.keys())

            local_mac = ((self.lan_scanner_ref.local_mac if self.lan_scanner_ref else "") or "").lower().strip()
            local_iface = ((self.lan_scanner_ref.local_iface if self.lan_scanner_ref else "") or "").strip()
            gw_mac = ip_to_mac.get(gw_ip, "") or ((self.lan_scanner_ref.expected_gateway_mac if self.lan_scanner_ref else "") or "").lower().strip()
            now_ts = time.time()
            current_quarantined = {}

            for dip in sorted(known_ips):
                if not dip or dip in (gw_ip, local_ip, "127.0.0.1"):
                    continue
                try:
                    ipaddress.IPv4Address(dip)
                except ValueError:
                    continue
                dmac = ip_to_mac.get(dip, "")
                if p.is_internet_paused(dip) or p.get_device_screen_time_status(dip).get("exceeded"):
                    in_rules.append(f"ip saddr {dip} tcp dport != {{ 53, {PORT} }} counter reject with tcp reset")
                    in_rules.append(f"ip saddr {dip} udp dport != 53 counter drop")
                    in_rules.append(f"ip saddr {dip} icmp type echo-request counter drop")
                    out_rules.append(f"ip daddr {dip} tcp sport != {{ 53, {PORT} }} counter reject with tcp reset")
                    out_rules.append(f"ip daddr {dip} tcp dport != {{ 53, {PORT} }} counter reject with tcp reset")
                    out_rules.append(f"ip daddr {dip} udp sport != 53 counter drop")
                    out_rules.append(f"ip daddr {dip} udp dport != 53 counter drop")
                    fwd_rules.append(f"ip saddr {dip} counter reject")
                    fwd_rules.append(f"ip daddr {dip} counter reject")
                    if local_ip:
                        nat_pre_rules.append(f"ip saddr {dip} ip daddr != {local_ip} udp dport 53 counter redirect to :53")
                        nat_pre_rules.append(f"ip saddr {dip} ip daddr != {local_ip} tcp dport 53 counter redirect to :53")
                        nat_pre_rules.append(f"ip saddr {dip} ip daddr != {local_ip} tcp dport != {{ 53, {PORT} }} counter redirect to :9")
                        raw_pre_rules.append(f"ip saddr {dip} ip daddr != {local_ip} counter drop")
                        raw_pre_rules.append(f"ip daddr {dip} ip saddr != {local_ip} counter drop")
                        netdev_in_rules.append(f"ip saddr {dip} ip daddr != {local_ip} udp dport != 53 counter drop")
                        netdev_in_rules.append(f"ip saddr {dip} ip daddr != {local_ip} icmp type echo-request counter drop")
                        netdev_in_rules.append(f"ip daddr {dip} ip saddr != {local_ip} counter drop")
                    if dmac:
                        in_rules.append(f"ether saddr {dmac} tcp dport != {{ 53, {PORT} }} counter reject with tcp reset")
                        in_rules.append(f"ether saddr {dmac} udp dport != 53 counter drop")
                        fwd_rules.append(f"ether saddr {dmac} counter reject")
                        raw_pre_rules.append(f"ether saddr {dmac} ip6 daddr != fe80::/10 counter drop")
                        netdev_in_rules.append(f"ether saddr {dmac} ip6 daddr != fe80::/10 counter drop")
                        current_quarantined[dip] = dmac
                        self._curing_devices.pop(dip, None)
                else:
                    if dip in self._quarantined_devices:
                        prev_mac = self._quarantined_devices[dip] or dmac
                        if prev_mac:
                            self._curing_devices[dip] = (prev_mac, now_ts + 8.0)
                    if p.is_domain_blocked("jellyfin.server", client_ip=dip):
                        in_rules.append(f"ip saddr {dip} tcp dport {{ 8096, 8920, 32400 }} reject with tcp reset")
                        in_rules.append(f"ip saddr {dip} udp dport {{ 1900, 7359 }} drop")
                        out_rules.append(f"ip daddr {dip} tcp sport {{ 8096, 8920, 32400 }} reject with tcp reset")
                        if dmac:
                            in_rules.append(f"ether saddr {dmac} tcp dport {{ 8096, 8920, 32400 }} reject with tcp reset")
                            in_rules.append(f"ether saddr {dmac} udp dport {{ 1900, 7359 }} drop")

            for c_ip, (_, exp_ts) in list(self._curing_devices.items()):
                if exp_ts <= now_ts or c_ip in current_quarantined:
                    self._curing_devices.pop(c_ip, None)
            self._quarantined_devices = current_quarantined

            # Build Layer-2 netdev ARP quarantine & restoration rules for paused/resumed LAN devices
            if (
                local_iface
                and local_ip
                and gw_ip
                and re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", local_mac)
                and re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", gw_mac)
                and (self._quarantined_devices or self._curing_devices)
            ):
                prefix = ".".join(local_ip.split(".")[:3])
                candidate_pool = [
                    f"{prefix}.{host_i}"
                    for host_i in range(254, 200, -1)
                    if f"{prefix}.{host_i}" not in known_ips and f"{prefix}.{host_i}" not in (gw_ip, local_ip)
                ]
                trig_ips = []
                pool_idx = 0
                arp_targets = []
                for q_ip, q_mac in sorted(self._quarantined_devices.items()):
                    arp_targets.append((q_ip, q_mac, local_mac, local_mac))
                for c_ip, (c_mac, _) in sorted(self._curing_devices.items()):
                    arp_targets.append((c_ip, c_mac, gw_mac, c_mac))

                for t_ip, t_mac, claim_gw_mac, claim_dev_mac in arp_targets:
                    if pool_idx + 4 > len(candidate_pool):
                        break
                    ip1, ip2, ip3, ip4 = candidate_pool[pool_idx : pool_idx + 4]
                    pool_idx += 4
                    trig_ips.extend([ip1, ip2, ip3, ip4])
                    netdev_egress_rules.append(
                        f"arp daddr ip {ip1} ether daddr set {t_mac} arp operation set reply "
                        f"arp saddr ip set {gw_ip} arp saddr ether set {claim_gw_mac} "
                        f"arp daddr ip set {t_ip} arp daddr ether set {t_mac} counter"
                    )
                    netdev_egress_rules.append(
                        f"arp daddr ip {ip2} ether daddr set {t_mac} arp operation set request "
                        f"arp saddr ip set {gw_ip} arp saddr ether set {claim_gw_mac} "
                        f"arp daddr ip set {t_ip} arp daddr ether set {t_mac} counter"
                    )
                    netdev_egress_rules.append(
                        f"arp daddr ip {ip3} ether daddr set {gw_mac} arp operation set reply "
                        f"arp saddr ip set {t_ip} arp saddr ether set {claim_dev_mac} "
                        f"arp daddr ip set {gw_ip} arp daddr ether set {gw_mac} counter"
                    )
                    netdev_egress_rules.append(
                        f"arp daddr ip {ip4} ether daddr set {gw_mac} arp operation set request "
                        f"arp saddr ip set {t_ip} arp saddr ether set {claim_dev_mac} "
                        f"arp daddr ip set {gw_ip} arp daddr ether set {gw_mac} counter"
                    )
                self._arp_trigger_ips = trig_ips
            else:
                self._arp_trigger_ips = []

        if netdev_in_rules or netdev_egress_rules:
            nd_in_body = "\n        ".join(netdev_in_rules)
            nd_eg_body = "\n        ".join(netdev_egress_rules)
            nd_script = f"""table netdev netwatch_arp
delete table netdev netwatch_arp
table netdev netwatch_arp {{
    chain ingress {{
        type filter hook ingress device "{local_iface}" priority -150; policy accept;
        {nd_in_body}
    }}
    chain egress {{
        type filter hook egress device "{local_iface}" priority 0; policy accept;
        {nd_eg_body}
    }}
}}
"""
            try:
                subprocess.run(["nft", "-f", "-"], input=nd_script, text=True, capture_output=True, timeout=2.0, check=False)
                self._pulse_arp_triggers()
            except Exception:
                pass
        else:
            subprocess.run(["nft", "delete", "table", "netdev", "netwatch_arp"], capture_output=True, timeout=1.5, check=False)

        if not in_rules and not out_rules and not fwd_rules and not nat_pre_rules and not raw_pre_rules:
            subprocess.run(["nft", "delete", "table", "inet", "netwatch"], capture_output=True, timeout=1.5, check=False)
            return

        in_body = "\n        ".join(in_rules)
        out_body = "\n        ".join(out_rules)
        fwd_body = "\n        ".join(fwd_rules)
        nat_pre_body = "\n        ".join(nat_pre_rules)
        raw_pre_body = "\n        ".join(raw_pre_rules)
        nft_script = f"""table inet netwatch
delete table inet netwatch
table inet netwatch {{
    chain nat_prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        {nat_pre_body}
    }}
    chain raw_prerouting {{
        type filter hook prerouting priority filter; policy accept;
        {raw_pre_body}
    }}
    chain input {{
        type filter hook input priority -10; policy accept;
        {in_body}
    }}
    chain output {{
        type filter hook output priority -10; policy accept;
        {out_body}
    }}
    chain forward {{
        type filter hook forward priority -10; policy accept;
        {fwd_body}
    }}
}}
"""
        try:
            subprocess.run(
                ["nft", "-f", "-"],
                input=nft_script,
                text=True,
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            # Ensure legacy ip filter ufw-user-input also permits current RFC1918 LAN DNS & dashboard traffic
            res_ufw = subprocess.run(
                ["nft", "list", "chain", "ip", "filter", "ufw-user-input"],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if res_ufw.returncode == 0 and "192.168.0.0/16" not in (res_ufw.stdout or ""):
                subprocess.run(
                    ["nft", "insert", "rule", "ip", "filter", "ufw-user-input", "ip", "saddr", "192.168.0.0/16", "udp", "dport", "53", "accept"],
                    capture_output=True,
                    timeout=1.5,
                    check=False,
                )
                subprocess.run(
                    ["nft", "insert", "rule", "ip", "filter", "ufw-user-input", "ip", "saddr", "192.168.0.0/16", "tcp", "dport", f"{{ 53, {PORT} }}", "accept"],
                    capture_output=True,
                    timeout=1.5,
                    check=False,
                )
        except Exception:
            pass

    def _pulse_arp_triggers(self):
        trig_ips = list(getattr(self, "_arp_trigger_ips", []))
        if not trig_ips:
            return
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                for tip in trig_ips:
                    try:
                        s.sendto(b"x", (tip, 9))
                    except OSError:
                        pass
        except OSError:
            pass

    def _stream_enforcer_loop(self):
        """Continuously severs active TCP streams (including local Jellyfin :8096 streams) for paused devices or blocked apps."""
        last_fw_sync = 0.0
        while True:
            time.sleep(1.2)
            p = self.parental_ref
            if not p:
                continue
            now_t = time.time()
            # Periodically re-sync kernel nftables every 15s (or when cure timers expire) so schedule transitions or expired pauses take effect automatically
            curing_expired = any(exp_ts <= now_t for _, exp_ts in getattr(self, "_curing_devices", {}).values())
            if now_t - last_fw_sync >= 15.0 or curing_expired:
                last_fw_sync = now_t
                try:
                    p._prune_expired_blocks(now_t)
                    self.sync_kernel_firewall()
                except Exception:
                    pass
            else:
                self._pulse_arp_triggers()
            gw_ip = (self.lan_scanner_ref.gateway_ip if self.lan_scanner_ref else "") or ""
            local_ip = (self.lan_scanner_ref.local_ip if self.lan_scanner_ref else "") or ""

            with self.lock:
                active_conns = [c for c in self.connections.values() if c.get("active")]
                blocked_apps_now = set(self.blocked_apps)
                blocked_countries_now = set(self.blocked_countries)

            need_fw_sync = False
            for c in active_conns:
                rem_ip = c.get("remote_ip") or ""
                loc_port = c.get("local_port") or 0
                rem_port = c.get("remote_port") or 0
                app_name = c.get("app_name") or ""
                scope = c.get("scope") or ""
                cc = ((c.get("ip_info") or {}).get("countryCode") or "").upper()

                if loc_port == PORT or rem_port == PORT:
                    continue

                should_sever = False
                info = c.get("ip_info") or {}
                host = (info.get("hostname") or "").lower()
                dns_dom = p.ip_domain_map.get(rem_ip, "")
                # 1. Per-App Firewall, Country Block, or Blocked Domain on Active Socket
                if app_name in blocked_apps_now or (scope == "internet" and cc and cc in blocked_countries_now):
                    should_sever = True
                    need_fw_sync = True
                elif scope == "internet" and (
                    (host and host != "resolving..." and p.is_domain_blocked(host, client_ip=local_ip))
                    or (dns_dom and p.is_domain_blocked(dns_dom, client_ip=local_ip))
                ):
                    should_sever = True
                    need_fw_sync = True
                # 2. Paused LAN Device or Jellyfin blocked on that LAN device
                elif scope == "lan" and rem_ip and rem_ip not in (gw_ip, local_ip, "127.0.0.1"):
                    if p.is_internet_paused(rem_ip) or p.get_device_screen_time_status(rem_ip).get("exceeded"):
                        should_sever = True
                    elif loc_port in (8096, 8920, 32400) and p.is_domain_blocked("jellyfin.server", client_ip=rem_ip):
                        should_sever = True
                # 3. Global or This-PC Pause for Internet or Local Media Streams
                elif scope == "internet" and (p.is_internet_paused("") or p.is_internet_paused(local_ip)):
                    should_sever = True
                elif loc_port in (8096, 8920, 32400) and (p.is_internet_paused("") or p.is_domain_blocked("jellyfin.server", client_ip="")):
                    should_sever = True

                if should_sever:
                    try:
                        subprocess.run(
                            ["ss", "-K", "dst", rem_ip, "dport", "=", str(rem_port)],
                            timeout=0.5,
                            check=False,
                            capture_output=True,
                        )
                        if ":" not in rem_ip:
                            subprocess.run(
                                ["ss", "-K", "dst", f"[::ffff:{rem_ip}]", "dport", "=", str(rem_port)],
                                timeout=0.5,
                                check=False,
                                capture_output=True,
                            )
                    except Exception:
                        pass
            if need_fw_sync:
                try:
                    p._prune_expired_blocks(now_t)
                    self.sync_kernel_firewall()
                except Exception:
                    pass

    def kill_connections_matching(
        self,
        domain_suffixes=None,
        kill_all_internet: bool = False,
        target_ip: str = "",
        app_name: str = "",
        country_code: str = "",
    ) -> int:
        """Instantly sever active Internet and local LAN/Jellyfin streams matching blocked domains, paused device IP, app, or country."""
        self._ensure_ss_kill_capability()
        killed = 0
        gw_ip = (self.lan_scanner_ref.gateway_ip if self.lan_scanner_ref else "") or ""
        local_ip = (self.lan_scanner_ref.local_ip if self.lan_scanner_ref else "") or ""

        # If a specific LAN device IP is targeted (e.g. 192.168.50.133), sever all sockets to/from that IP immediately
        if app_name == "Jellyfin Media Server":
            try:
                subprocess.run(["ss", "-K", "sport", "=", ":8096"], timeout=0.6, check=False, capture_output=True)
                subprocess.run(["ss", "-K", "sport", "=", ":8920"], timeout=0.6, check=False, capture_output=True)
            except Exception:
                pass
        elif app_name == "Plex Media Server":
            try:
                subprocess.run(["ss", "-K", "sport", "=", ":32400"], timeout=0.6, check=False, capture_output=True)
            except Exception:
                pass
        if target_ip and target_ip not in (gw_ip, local_ip):
            is_jellyfin_only = bool(domain_suffixes and any("jellyfin" in d or "plex" in d or "8096" in d for d in domain_suffixes))
            try:
                if is_jellyfin_only:
                    for dst_target in (target_ip, f"[::ffff:{target_ip}]"):
                        subprocess.run(["ss", "-K", "dst", dst_target, "sport", "=", ":8096"], timeout=0.6, check=False, capture_output=True)
                        subprocess.run(["ss", "-K", "dst", dst_target, "sport", "=", ":8920"], timeout=0.6, check=False, capture_output=True)
                        subprocess.run(["ss", "-K", "dst", dst_target, "sport", "=", ":32400"], timeout=0.6, check=False, capture_output=True)
                elif not domain_suffixes:
                    for dst_target in (target_ip, f"[::ffff:{target_ip}]"):
                        subprocess.run(["ss", "-K", "dst", dst_target], timeout=0.6, check=False, capture_output=True)
                        subprocess.run(["ss", "-K", "src", dst_target], timeout=0.6, check=False, capture_output=True)
            except Exception:
                pass

        is_local_target = bool(target_ip and target_ip == local_ip)
        known_domain_ips = (
            self.parental_ref.get_ips_for_domains(domain_suffixes)
            if (domain_suffixes and self.parental_ref)
            else set()
        )
        if known_domain_ips and (not target_ip or is_local_target):
            for kip in list(known_domain_ips)[:48]:
                try:
                    subprocess.run(["ss", "-K", "dst", kip], timeout=0.5, check=False, capture_output=True)
                    if ":" not in kip:
                        subprocess.run(["ss", "-K", "dst", f"[::ffff:{kip}]"], timeout=0.5, check=False, capture_output=True)
                except Exception:
                    pass
        with self.lock:
            conns = list(self.connections.values())
        for c in conns:
            if not c.get("active"):
                continue
            scope = c.get("scope")
            if scope == "loopback":
                continue
            if c.get("local_port") == PORT or c.get("remote_port") == PORT:
                continue
            pid = c.get("pid") or 0
            if pid == os.getpid():
                continue
            rem_ip = c.get("remote_ip") or ""
            loc_port = c.get("local_port") or 0
            info = c.get("ip_info") or {}
            host = (info.get("hostname") or "").lower()
            org = (info.get("org") or "").lower()
            cc = (info.get("countryCode") or "").upper()
            dns_dom = self.parental_ref.ip_domain_map.get(rem_ip, "") if self.parental_ref else ""

            should_kill = False
            if app_name and c.get("app_name") == app_name:
                should_kill = True
            elif country_code and cc == country_code.upper() and scope == "internet":
                should_kill = True
            elif target_ip and not is_local_target and rem_ip == target_ip and not domain_suffixes:
                should_kill = True
            elif (kill_all_internet or (is_local_target and not domain_suffixes)) and (scope == "internet" or loc_port in (8096, 8920, 32400)):
                should_kill = True
            elif domain_suffixes:
                if scope == "internet" and (not target_ip or is_local_target) and rem_ip in known_domain_ips:
                    should_kill = True
                else:
                    for d in domain_suffixes:
                        dl = d.lower()
                        if dl in ("jellyfin.server", "jellyfin.local", "jellyfin.org", "8096") and loc_port in (8096, 8920, 32400):
                            if not target_ip or is_local_target or rem_ip == target_ip:
                                should_kill = True
                                break
                        elif scope == "internet" and (not target_ip or is_local_target) and (
                            (host and (host == dl or host.endswith("." + dl)))
                            or (dns_dom and (dns_dom == dl or dns_dom.endswith("." + dl)))
                            or (dl in org)
                        ):
                            should_kill = True
                            break
            if should_kill:
                try:
                    subprocess.run(
                        ["ss", "-K", "dst", rem_ip, "dport", "=", str(c["remote_port"])],
                        timeout=0.6,
                        check=False,
                        capture_output=True,
                    )
                    if ":" not in rem_ip:
                        subprocess.run(
                            ["ss", "-K", "dst", f"[::ffff:{rem_ip}]", "dport", "=", str(c["remote_port"])],
                            timeout=0.6,
                            check=False,
                            capture_output=True,
                        )
                except Exception:
                    pass
                killed += 1
        return killed

    @staticmethod
    def _read_net_dev():
        """Return (rx_bytes, tx_bytes) summed across non-loopback active interfaces."""
        rx_total = 0
        tx_total = 0
        try:
            with open("/proc/net/dev", "r") as f:
                for line in f:
                    if ":" not in line:
                        continue
                    iface, data = line.split(":", 1)
                    iface = iface.strip()
                    if iface == "lo":
                        continue
                    fields = data.split()
                    if len(fields) >= 9:
                        rx_total += int(fields[0])
                        tx_total += int(fields[8])
        except OSError:
            pass
        return rx_total, tx_total

    @staticmethod
    def _parse_addr_port(addr_port: str):
        # e.g. 192.168.50.111%eno1:68 or 192.168.50.111:443 or [::1]:8080
        if ":" not in addr_port:
            return addr_port, 0
        addr, port_str = addr_port.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            port = 0
        return normalize_ip(addr), port

    def _scan_ss(self):
        try:
            res = subprocess.run(
                ["ss", "-tupni"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            output = res.stdout
        except Exception:
            return []

        lines = output.splitlines()
        parsed = []
        current = None

        for line in lines:
            if not line.strip() or line.startswith("Netid"):
                continue
            if not line.startswith("\t") and not line.startswith(" "):
                if current:
                    parsed.append(current)
                parts = line.split()
                if len(parts) < 5:
                    current = None
                    continue
                proto = parts[0].lower()
                state = parts[1]
                recv_q = int(parts[2]) if parts[2].isdigit() else 0
                send_q = int(parts[3]) if parts[3].isdigit() else 0
                local_ip, local_port = self._parse_addr_port(parts[4])
                remote_ip, remote_port = self._parse_addr_port(parts[5])
                rest = " ".join(parts[6:]) if len(parts) > 6 else ""

                users = self.USER_RE.findall(rest)
                # Prefer non-wineserver process if multiple processes share the fd
                chosen_comm = "System / Other"
                chosen_pid = 0
                if users:
                    chosen_comm, pid_str, _ = users[0]
                    chosen_pid = int(pid_str)
                    for comm, pid_s, _ in users:
                        if comm.lower() != "wineserver":
                            chosen_comm = comm
                            chosen_pid = int(pid_s)
                            break

                current = {
                    "proto": proto,
                    "state": state,
                    "recv_q": recv_q,
                    "send_q": send_q,
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "raw_proc": chosen_comm,
                    "pid": chosen_pid,
                    "bytes_sent": 0,
                    "bytes_received": 0,
                    "rtt_ms": None,
                }
            else:
                if current is not None:
                    m_sent = self.METRIC_BYTES_SENT_RE.search(line)
                    m_acked = self.METRIC_BYTES_ACKED_RE.search(line)
                    m_recv = self.METRIC_BYTES_RECV_RE.search(line)
                    m_rtt = self.METRIC_RTT_RE.search(line)

                    if m_sent:
                        current["bytes_sent"] = int(m_sent.group(1))
                    elif m_acked:
                        current["bytes_sent"] = int(m_acked.group(1))
                    if m_recv:
                        current["bytes_received"] = int(m_recv.group(1))
                    if m_rtt:
                        try:
                            current["rtt_ms"] = round(float(m_rtt.group(1)), 1)
                        except ValueError:
                            pass

        if current:
            parsed.append(current)
        return parsed

    def _run_loop(self):
        while True:
            t0 = time.time()
            self._tick(t0)
            elapsed = time.time() - t0
            # Adaptive sleep: scan every 3s when UI is open, drop to 10s when no UI client is polling
            is_ui_active = (time.time() - self.last_client_poll) < 15.0
            target_interval = ACTIVE_POLL_INTERVAL if is_ui_active else IDLE_POLL_INTERVAL
            sleep_time = max(0.5, target_interval - elapsed)
            time.sleep(sleep_time)

    def _tick(self, now: float):
        # 1. Interface level bandwidth
        rx_bytes, tx_bytes = self._read_net_dev()
        iface_down_bps = 0.0
        iface_up_bps = 0.0
        if self.prev_iface_bytes is not None and self.prev_iface_time is not None:
            dt = max(0.1, now - self.prev_iface_time)
            d_rx = max(0, rx_bytes - self.prev_iface_bytes[0])
            d_tx = max(0, tx_bytes - self.prev_iface_bytes[1])
            iface_down_bps = d_rx / dt
            iface_up_bps = d_tx / dt
            self.total_session_recv += d_rx
            self.total_session_sent += d_tx
        self.prev_iface_bytes = (rx_bytes, tx_bytes)
        self.prev_iface_time = now

        # 2. Per-socket scan
        raw_sockets = self._scan_ss()
        seen_keys = set()
        pending_sever_actions = []
        should_flush_db = False

        # Resolve process command lines & friendly names before acquiring self.lock so /proc reads never block /api/snapshot
        resolved_procs = {}
        for s in raw_sockets:
            pid = s["pid"]
            if pid > 0 and pid not in resolved_procs:
                resolved_procs[pid] = self.proc_resolver.resolve(pid, s["raw_proc"])

        # Pre-warm browser websites cache outside self.lock so /api/snapshot never blocks on Firefox/Chromium SQLite/lz4 reads
        if self.browser_inspector:
            try:
                self.browser_inspector.get_accessed_websites(limit=80)
            except Exception:
                pass

        with self.lock:
            for s in raw_sockets:
                # Ignore NetWatch's own dashboard connection on PORT
                if s["local_port"] == PORT or s["remote_port"] == PORT:
                    if s["pid"] == os.getpid() or (s["local_ip"] in ("127.0.0.1", "::1") and s["remote_ip"] in ("127.0.0.1", "::1")):
                        continue

                key = f"{s['proto']}:{s['local_ip']}:{s['local_port']}->{s['remote_ip']}:{s['remote_port']}"
                seen_keys.add(key)

                if s["pid"] > 0:
                    friendly_app, raw_proc, category, cmdline = resolved_procs.get(
                        s["pid"], ("System / Background", s["raw_proc"], "system", "")
                    )
                elif s["local_port"] in (8096, 8920) or s["remote_port"] in (8096, 8920):
                    friendly_app, raw_proc, category, cmdline = ("Jellyfin Media Server", "jellyfin", "media", "")
                elif s["local_port"] == 32400 or s["remote_port"] == 32400:
                    friendly_app, raw_proc, category, cmdline = ("Plex Media Server", "plexmediaserver", "media", "")
                else:
                    friendly_app, raw_proc, category, cmdline = ("System / Background", s["raw_proc"], "system", "")

                scope = classify_ip(s["remote_ip"])
                service = get_port_service(s["remote_port"], s["proto"], s["local_port"])

                # Trigger or fetch IP intelligence
                ip_info = self.ip_intel.get_info(s["remote_ip"])

                # Queue Per-App Firewall, Paused LAN Device Stream Cut, Country Geo-IP Firewall, and Threat Shield outside self.lock
                if scope in ("internet", "lan") and s["pid"] != os.getpid():
                    cc = (ip_info.get("countryCode") or "").upper()
                    host_l = (ip_info.get("hostname") or "").lower()
                    org_l = (ip_info.get("org") or "").lower()
                    enforce_reason = ""
                    gw_ip = (self.lan_scanner_ref.gateway_ip if self.lan_scanner_ref else "") or ""
                    if friendly_app in self.blocked_apps:
                        enforce_reason = "Per-App Firewall Block"
                    elif scope == "lan" and self.parental_ref and s["remote_ip"] != gw_ip:
                        if self.parental_ref.is_internet_paused(s["remote_ip"]):
                            enforce_reason = f"Device Paused ({s['remote_ip']})"
                        elif s["local_port"] in (8096, 8920, 32400) and self.parental_ref.is_domain_blocked("jellyfin.server", client_ip=s["remote_ip"]):
                            enforce_reason = f"Jellyfin Blocked ({s['remote_ip']})"
                    elif scope == "internet":
                        if cc and cc in self.blocked_countries:
                            enforce_reason = f"Geo-IP Country Block ({cc})"
                        elif self.threat_shield_enabled:
                            if s["remote_port"] in self.KNOWN_MINER_PORTS:
                                enforce_reason = f"Cryptominer Stratum Port (:{s['remote_port']})"
                            else:
                                for t_cat, t_words in self.KNOWN_THREAT_INDICATORS:
                                    if any(w in host_l or w in org_l or w in raw_proc.lower() for w in t_words):
                                        enforce_reason = f"Threat Shield ({t_cat})"
                                        break
                    if enforce_reason:
                        pending_sever_actions.append((
                            s["local_ip"],
                            s["remote_ip"],
                            s["remote_port"],
                            friendly_app,
                            f"{ip_info.get('hostname') or s['remote_ip']}:{s['remote_port']}",
                            enforce_reason,
                        ))

                if key in self.connections:
                    entry = self.connections[key]
                    dt = max(0.2, now - entry["last_seen"])
                    d_sent = max(0, s["bytes_sent"] - entry["raw_bytes_sent"])
                    d_recv = max(0, s["bytes_received"] - entry["raw_bytes_received"])

                    entry["up_bps"] = round(d_sent / dt, 1)
                    entry["down_bps"] = round(d_recv / dt, 1)
                    entry["bytes_sent"] += d_sent
                    entry["bytes_received"] += d_recv
                    if scope != "loopback" and (d_sent > 0 or d_recv > 0):
                        day_str = datetime.date.today().isoformat()
                        u_key = (day_str, friendly_app)
                        if u_key not in self.pending_app_usage:
                            self.pending_app_usage[u_key] = [category, 0, 0]
                        self.pending_app_usage[u_key][1] += d_sent
                        self.pending_app_usage[u_key][2] += d_recv
                    entry["raw_bytes_sent"] = s["bytes_sent"]
                    entry["raw_bytes_received"] = s["bytes_received"]
                    entry["state"] = s["state"]
                    entry["rtt_ms"] = s["rtt_ms"] if s["rtt_ms"] is not None else entry["rtt_ms"]
                    entry["last_seen"] = now
                    if d_sent > 0 or d_recv > 0:
                        entry["last_active"] = now
                    entry["active"] = True
                    entry["app_name"] = friendly_app
                    entry["raw_proc"] = raw_proc
                    entry["category"] = category
                    entry["cmdline"] = cmdline
                    entry["pid"] = s["pid"] or entry["pid"]
                    entry["ip_info"] = ip_info
                else:
                    self.connections[key] = {
                        "key": key,
                        "proto": s["proto"].upper(),
                        "state": s["state"],
                        "local_ip": s["local_ip"],
                        "local_port": s["local_port"],
                        "remote_ip": s["remote_ip"],
                        "remote_port": s["remote_port"],
                        "service": service,
                        "scope": scope,
                        "pid": s["pid"],
                        "app_name": friendly_app,
                        "raw_proc": raw_proc,
                        "category": category,
                        "cmdline": cmdline,
                        "bytes_sent": s["bytes_sent"],
                        "bytes_received": s["bytes_received"],
                        "raw_bytes_sent": s["bytes_sent"],
                        "raw_bytes_received": s["bytes_received"],
                        "up_bps": 0.0,
                        "down_bps": 0.0,
                        "rtt_ms": s["rtt_ms"],
                        "first_seen": now,
                        "last_seen": now,
                        "last_active": now,
                        "active": True,
                        "ip_info": ip_info,
                    }
                    if scope != "loopback" and (s["bytes_sent"] > 0 or s["bytes_received"] > 0):
                        day_str = datetime.date.today().isoformat()
                        u_key = (day_str, friendly_app)
                        if u_key not in self.pending_app_usage:
                            self.pending_app_usage[u_key] = [category, 0, 0]
                        self.pending_app_usage[u_key][1] += s["bytes_sent"]
                        self.pending_app_usage[u_key][2] += s["bytes_received"]

            # Mark closed connections and prune very old closed ones from memory
            to_delete = []
            for key, entry in self.connections.items():
                if key not in seen_keys:
                    entry["active"] = False
                    entry["state"] = "CLOSED"
                    entry["up_bps"] = 0.0
                    entry["down_bps"] = 0.0
                    if now - entry["last_seen"] > 300:  # keep closed in live memory for 5 mins
                        to_delete.append(key)
                else:
                    entry["ip_info"] = self.ip_intel.get_info(entry["remote_ip"])

            for key in to_delete:
                del self.connections[key]
                self._dirty_keys.discard(key)

            self.current_up_bps = round(iface_up_bps, 1)
            self.current_down_bps = round(iface_down_bps, 1)
            self.bandwidth_timeline.append({
                "ts": round(now, 1),
                "up_bps": self.current_up_bps,
                "down_bps": self.current_down_bps,
            })
            # Pre-build both snapshots (loopback=False and loopback=True) atomically so get_snapshot() is instant O(1)
            self._cached_snapshots[False] = self._build_snapshot_locked(now, include_loopback=False)
            self._cached_snapshots[True] = self._build_snapshot_locked(now, include_loopback=True)

            # Flush non-loopback connections to SQLite every DB_FLUSH_INTERVAL seconds (outside self.lock)
            if now - self.last_db_flush >= DB_FLUSH_INTERVAL:
                self.last_db_flush = now
                should_flush_db = True

        for loc_ip, rem_ip, rem_port, f_app, target_lbl, reason in pending_sever_actions:
            try:
                subprocess.run(
                    ["ss", "-K", "dst", rem_ip, "dport", "=", str(rem_port)],
                    timeout=0.5,
                    check=False,
                    capture_output=True,
                )
                if ":" not in rem_ip:
                    subprocess.run(
                        ["ss", "-K", "dst", f"[::ffff:{rem_ip}]", "dport", "=", str(rem_port)],
                        timeout=0.5,
                        check=False,
                        capture_output=True,
                    )
            except Exception:
                pass
            self._log_threat_event(loc_ip, f_app, target_lbl, reason, "Connection Severed")

        if should_flush_db:
            self._flush_to_db()

    def _flush_to_db(self):
        rows = []
        usage_deltas = []
        with self.lock:
            for entry in self.connections.values():
                if entry["scope"] == "loopback":
                    continue
                rows.append((
                    entry["key"],
                    entry["proto"],
                    entry["local_ip"],
                    entry["local_port"],
                    entry["remote_ip"],
                    entry["remote_port"],
                    entry["service"],
                    entry["scope"],
                    entry["pid"],
                    entry["app_name"],
                    entry["raw_proc"],
                    entry["category"],
                    entry["bytes_sent"],
                    entry["bytes_received"],
                    entry["first_seen"],
                    entry["last_seen"],
                    entry["state"],
                ))
            for (day_str, app_name), (cat, d_sent, d_recv) in list(self.pending_app_usage.items()):
                if d_sent > 0 or d_recv > 0:
                    usage_deltas.append((day_str, app_name, cat, d_sent, d_recv))
            self.pending_app_usage.clear()

        if not rows and not usage_deltas:
            return
        try:
            with _db_connect(self.ip_intel.db_path, timeout=15.0) as conn:
                if rows:
                    conn.executemany(
                        """INSERT OR REPLACE INTO connection_history
                           (conn_key, proto, local_ip, local_port, remote_ip, remote_port,
                            service, scope, pid, app_name, raw_proc, category,
                            bytes_sent, bytes_received, first_seen, last_seen, state)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        rows,
                    )
                for day_str, app_name, cat, d_sent, d_recv in usage_deltas:
                    conn.execute(
                        """INSERT INTO daily_app_usage (date_str, app_name, category, bytes_sent, bytes_received)
                           VALUES (?, ?, ?, ?, ?)
                           ON CONFLICT(date_str, app_name) DO UPDATE SET
                               bytes_sent = bytes_sent + excluded.bytes_sent,
                               bytes_received = bytes_received + excluded.bytes_received""",
                        (day_str, app_name, cat, d_sent, d_recv),
                    )
                now_ts = time.time()
                if now_ts - getattr(self, "_last_db_prune_ts", 0.0) > 3600.0:
                    self._last_db_prune_ts = now_ts
                    self._last_threat_alert_ts = {
                        k: v for k, v in self._last_threat_alert_ts.items() if now_ts - v < 3600.0
                    }
                    conn.execute("DELETE FROM dns_query_log WHERE timestamp < ?", (now_ts - 7 * 86400,))
                    conn.execute("DELETE FROM connection_history WHERE last_seen < ?", (now_ts - 30 * 86400,))
                    conn.execute("DELETE FROM device_presence_log WHERE timestamp < ?", (now_ts - 30 * 86400,))
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass

    def get_usage_ledger(self) -> dict:
        self._flush_to_db()
        today_str = datetime.date.today().isoformat()
        week_ago_str = (datetime.date.today() - datetime.timedelta(days=7)).isoformat()
        month_ago_str = (datetime.date.today() - datetime.timedelta(days=30)).isoformat()

        daily_totals = []
        app_totals_today = []
        app_totals_30d = []
        try:
            with _db_connect(self.ip_intel.db_path) as conn:
                # Backfill today from connection_history if daily_app_usage is brand new
                cur_chk = conn.execute("SELECT COUNT(*) FROM daily_app_usage")
                if (cur_chk.fetchone()[0] or 0) == 0:
                    conn.execute(
                        """INSERT OR IGNORE INTO daily_app_usage (date_str, app_name, category, bytes_sent, bytes_received)
                           SELECT date(last_seen, 'unixepoch', 'localtime') as d_str,
                                  app_name,
                                  category,
                                  SUM(bytes_sent),
                                  SUM(bytes_received)
                           FROM connection_history
                           GROUP BY d_str, app_name"""
                    )

                cur_d = conn.execute(
                    """SELECT date_str, SUM(bytes_sent), SUM(bytes_received)
                       FROM daily_app_usage
                       WHERE date_str >= ?
                       GROUP BY date_str
                       ORDER BY date_str DESC
                       LIMIT 30""",
                    (month_ago_str,),
                )
                for d_str, s_b, r_b in cur_d.fetchall():
                    daily_totals.append({
                        "date": d_str,
                        "bytes_sent": s_b or 0,
                        "bytes_received": r_b or 0,
                        "total_bytes": (s_b or 0) + (r_b or 0),
                    })

                cur_t = conn.execute(
                    """SELECT app_name, category, SUM(bytes_sent), SUM(bytes_received)
                       FROM daily_app_usage
                       WHERE date_str = ?
                       GROUP BY app_name
                       ORDER BY (SUM(bytes_sent) + SUM(bytes_received)) DESC""",
                    (today_str,),
                )
                for app, cat, s_b, r_b in cur_t.fetchall():
                    app_totals_today.append({
                        "app_name": app,
                        "category": cat or "app",
                        "bytes_sent": s_b or 0,
                        "bytes_received": r_b or 0,
                        "total_bytes": (s_b or 0) + (r_b or 0),
                    })

                cur_m = conn.execute(
                    """SELECT app_name, category, SUM(bytes_sent), SUM(bytes_received)
                       FROM daily_app_usage
                       WHERE date_str >= ?
                       GROUP BY app_name
                       ORDER BY (SUM(bytes_sent) + SUM(bytes_received)) DESC""",
                    (month_ago_str,),
                )
                for app, cat, s_b, r_b in cur_m.fetchall():
                    app_totals_30d.append({
                        "app_name": app,
                        "category": cat or "app",
                        "bytes_sent": s_b or 0,
                        "bytes_received": r_b or 0,
                        "total_bytes": (s_b or 0) + (r_b or 0),
                    })
        except sqlite3.Error:
            pass

        today_sent = sum(x["bytes_sent"] for x in app_totals_today)
        today_recv = sum(x["bytes_received"] for x in app_totals_today)
        week_sent = sum(x["bytes_sent"] for x in daily_totals if x["date"] >= week_ago_str)
        week_recv = sum(x["bytes_received"] for x in daily_totals if x["date"] >= week_ago_str)
        month_sent = sum(x["bytes_sent"] for x in daily_totals)
        month_recv = sum(x["bytes_received"] for x in daily_totals)

        today_total = today_sent + today_recv
        month_total = month_sent + month_recv
        daily_cap_bytes = self.daily_data_cap_mb * 1024 * 1024
        monthly_cap_bytes = self.monthly_data_cap_mb * 1024 * 1024

        if daily_cap_bytes > 0 and today_total >= daily_cap_bytes * 0.8 and self._last_cap_alert_day != today_str:
            self._last_cap_alert_day = today_str
            pct = round((today_total / daily_cap_bytes) * 100)
            try:
                subprocess.Popen(
                    [
                        "notify-send",
                        "-a",
                        "NetWatch",
                        f"⚠️ Daily Data Cap Alert ({pct}%)",
                        f"Today's usage reached {round(today_total / (1024*1024), 1)} MB of {self.daily_data_cap_mb} MB cap.",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except Exception:
                pass

        if monthly_cap_bytes > 0 and month_total >= monthly_cap_bytes * 0.8 and getattr(self, "_last_monthly_cap_alert_day", "") != today_str:
            self._last_monthly_cap_alert_day = today_str
            pct = round((month_total / monthly_cap_bytes) * 100)
            try:
                subprocess.Popen(
                    [
                        "notify-send",
                        "-a",
                        "NetWatch",
                        f"⚠️ 30-Day Data Cap Alert ({pct}%)",
                        f"30-day usage reached {round(month_total / (1024*1024), 1)} MB of {self.monthly_data_cap_mb} MB cap.",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except Exception:
                pass

        return {
            "today": {"sent": today_sent, "recv": today_recv, "total": today_total},
            "last_7d": {"sent": week_sent, "recv": week_recv, "total": week_sent + week_recv},
            "last_30d": {"sent": month_sent, "recv": month_recv, "total": month_total},
            "daily_cap_mb": self.daily_data_cap_mb,
            "monthly_cap_mb": self.monthly_data_cap_mb,
            "daily_cap_pct": round((today_total / daily_cap_bytes) * 100, 1) if daily_cap_bytes > 0 else 0.0,
            "monthly_cap_pct": round((month_total / monthly_cap_bytes) * 100, 1) if monthly_cap_bytes > 0 else 0.0,
            "daily_breakdown": daily_totals,
            "apps_today": app_totals_today,
            "apps_30d": app_totals_30d,
        }

    def scan_listening_ports(self) -> list:
        try:
            res = subprocess.run(
                ["ss", "-tulnp"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            output = res.stdout
        except Exception:
            return []

        listeners = []
        seen = set()
        for line in output.splitlines():
            if not line.strip() or line.startswith("Netid"):
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            proto = parts[0].upper()
            state = parts[1].upper()
            local_addr, local_port = self._parse_addr_port(parts[4])
            if local_port == 0:
                continue
            rest = " ".join(parts[6:]) if len(parts) > 6 else ""
            users = self.USER_RE.findall(rest)
            chosen_comm = "System / Kernel"
            chosen_pid = 0
            if users:
                chosen_comm, pid_str, _ = users[0]
                chosen_pid = int(pid_str)
                for comm, pid_s, _ in users:
                    if comm.lower() != "wineserver":
                        chosen_comm = comm
                        chosen_pid = int(pid_s)
                        break

            friendly_app, raw_proc, category, _ = (
                self.proc_resolver.resolve(chosen_pid, chosen_comm)
                if chosen_pid > 0
                else ("System Service", chosen_comm, "system", "")
            )

            is_localhost = local_addr.startswith("127.") or local_addr == "::1"
            is_multicast = local_addr.startswith("224.") or local_addr.lower().startswith("ff")
            if is_localhost:
                exposure = "Localhost Only (Safe)"
                risk = "low"
            elif is_multicast:
                exposure = "LAN Multicast (mDNS/UPnP)"
                risk = "low"
            elif local_addr in ("0.0.0.0", "::", "*"):
                exposure = "Exposed to Wi-Fi / LAN (All Interfaces)"
                risk = "medium"
            else:
                exposure = f"LAN Interface ({local_addr})"
                risk = "medium"

            dedup = (proto, local_addr, local_port, chosen_pid)
            if dedup in seen:
                continue
            seen.add(dedup)
            listeners.append({
                "proto": proto,
                "state": state,
                "local_ip": local_addr,
                "port": local_port,
                "service": get_port_service(local_port, proto),
                "pid": chosen_pid,
                "app_name": friendly_app,
                "raw_proc": raw_proc,
                "category": category,
                "exposure": exposure,
                "risk": risk,
            })

        listeners.sort(key=lambda x: (x["risk"] == "low", x["port"], x["proto"]))
        return listeners

    def kill_process(self, pid: int) -> tuple:
        if not pid or pid <= 1 or pid == os.getpid():
            return False, "Cannot terminate protected or NetWatch process."
        try:
            os.kill(pid, signal.SIGTERM)
            return True, f"Sent SIGTERM to PID {pid}."
        except ProcessLookupError:
            return False, f"Process {pid} is no longer running."
        except PermissionError:
            return False, f"Permission denied to terminate system process {pid}."
        except Exception as e:
            return False, str(e)

    def get_snapshot(self, include_loopback: bool = False, is_background: bool = False):
        now = time.time()
        if not is_background:
            self.last_client_poll = now
        with self.lock:
            if include_loopback in self._cached_snapshots:
                return self._cached_snapshots[include_loopback]
            res = self._build_snapshot_locked(now, include_loopback=include_loopback)
            self._cached_snapshots[include_loopback] = res
            return res

    def _build_snapshot_locked(self, now: float, include_loopback: bool = False) -> dict:
            conns = []
            apps_map = {}
            dest_map = {}

            for entry in self.connections.values():
                if not include_loopback and entry["scope"] == "loopback":
                    continue

                c = dict(entry)
                c["age_sec"] = round(now - entry["first_seen"], 1)
                c["idle_sec"] = round(now - entry["last_active"], 1)
                c["throttle_pct"] = self.throttled_pids.get(entry.get("pid"), 0)
                conns.append(c)

                # Aggregate by application
                app_key = entry["app_name"]
                if app_key not in apps_map:
                    apps_map[app_key] = {
                        "app_name": app_key,
                        "raw_proc": entry["raw_proc"],
                        "category": entry["category"],
                        "pids": set(),
                        "active_connections": 0,
                        "total_connections": 0,
                        "up_bps": 0.0,
                        "down_bps": 0.0,
                        "bytes_sent": 0,
                        "bytes_received": 0,
                        "destinations": {},
                    }
                app_agg = apps_map[app_key]
                if entry["pid"]:
                    app_agg["pids"].add(entry["pid"])
                app_agg["total_connections"] += 1
                if entry["active"]:
                    app_agg["active_connections"] += 1
                app_agg["up_bps"] = round(app_agg["up_bps"] + entry["up_bps"], 1)
                app_agg["down_bps"] = round(app_agg["down_bps"] + entry["down_bps"], 1)
                app_agg["bytes_sent"] += entry["bytes_sent"]
                app_agg["bytes_received"] += entry["bytes_received"]

                ip_info = entry["ip_info"]
                dest_label = ip_info.get("org") or ip_info.get("hostname") or entry["remote_ip"]
                if dest_label in ("Resolving...", "Looking up provider..."):
                    dest_label = entry["remote_ip"]
                app_agg["destinations"][dest_label] = app_agg["destinations"].get(dest_label, 0) + (
                    entry["bytes_sent"] + entry["bytes_received"]
                )

                # Aggregate by remote organization / destination IP
                remote_ip = entry["remote_ip"]
                if remote_ip not in dest_map:
                    dest_map[remote_ip] = {
                        "remote_ip": remote_ip,
                        "hostname": ip_info.get("hostname", ""),
                        "org": ip_info.get("org", ""),
                        "country": ip_info.get("country", ""),
                        "countryCode": ip_info.get("countryCode", ""),
                        "city": ip_info.get("city", ""),
                        "asName": ip_info.get("asName", ""),
                        "scope": entry["scope"],
                        "apps": set(),
                        "ports": set(),
                        "active_connections": 0,
                        "up_bps": 0.0,
                        "down_bps": 0.0,
                        "bytes_sent": 0,
                        "bytes_received": 0,
                        "min_rtt_ms": None,
                    }
                d_agg = dest_map[remote_ip]
                d_agg["apps"].add(entry["app_name"])
                d_agg["ports"].add(f"{entry['service']} ({entry['remote_port']})")
                if entry["active"]:
                    d_agg["active_connections"] += 1
                d_agg["up_bps"] = round(d_agg["up_bps"] + entry["up_bps"], 1)
                d_agg["down_bps"] = round(d_agg["down_bps"] + entry["down_bps"], 1)
                d_agg["bytes_sent"] += entry["bytes_sent"]
                d_agg["bytes_received"] += entry["bytes_received"]
                if entry["rtt_ms"] is not None:
                    if d_agg["min_rtt_ms"] is None or entry["rtt_ms"] < d_agg["min_rtt_ms"]:
                        d_agg["min_rtt_ms"] = entry["rtt_ms"]

            # Ensure blocked apps are always listed even when they have no active/recent connections
            for blocked_name in self.blocked_apps:
                if blocked_name not in apps_map:
                    apps_map[blocked_name] = {
                        "app_name": blocked_name,
                        "raw_proc": "",
                        "category": "other",
                        "pids": set(),
                        "active_connections": 0,
                        "total_connections": 0,
                        "up_bps": 0.0,
                        "down_bps": 0.0,
                        "bytes_sent": 0,
                        "bytes_received": 0,
                        "destinations": {},
                    }

            # Format apps list
            apps_list = []
            for a in apps_map.values():
                a["pids"] = sorted(list(a["pids"]))
                a["throttle_pct"] = next((self.throttled_pids[p] for p in a["pids"] if p in self.throttled_pids), 0)
                a["is_blocked"] = a["app_name"] in self.blocked_apps
                top_dests = sorted(a["destinations"].items(), key=lambda x: x[1], reverse=True)[:4]
                a["top_destinations"] = [d[0] for d in top_dests]
                del a["destinations"]
                apps_list.append(a)
            # Stable sort: blocked apps first, then total bytes transferred (and app name tie-breaker) so UI rows don't jump around
            apps_list.sort(
                key=lambda x: (x["is_blocked"], x["bytes_sent"] + x["bytes_received"], x["app_name"]),
                reverse=True,
            )

            # Format destinations list (stable sort by total bytes) and build Geo-IP country breakdown
            dest_list = []
            country_stats = {}
            for d in dest_map.values():
                d["apps"] = sorted(list(d["apps"]))
                d["ports"] = sorted(list(d["ports"]))
                cc = (d.get("countryCode") or "").upper()
                d["country_blocked"] = cc in self.blocked_countries if cc else False
                dest_list.append(d)
                if cc and cc not in ("LO", "LAN"):
                    if cc not in country_stats:
                        country_stats[cc] = {
                            "countryCode": cc,
                            "country": d.get("country") or cc,
                            "connections": 0,
                            "bytes": 0,
                            "blocked": cc in self.blocked_countries,
                        }
                    country_stats[cc]["connections"] += d["active_connections"]
                    country_stats[cc]["bytes"] += d["bytes_sent"] + d["bytes_received"]
            dest_list.sort(
                key=lambda x: (x["bytes_sent"] + x["bytes_received"], x["remote_ip"]),
                reverse=True,
            )
            geo_countries = sorted(country_stats.values(), key=lambda x: x["bytes"], reverse=True)
            threat_events = list(self.recent_threats)

            # Stable sort connections: active state first, then total bytes transferred
            conns.sort(
                key=lambda x: (
                    x["active"],
                    x["bytes_sent"] + x["bytes_received"],
                    x["key"],
                ),
                reverse=True,
            )

            active_conns = [c for c in conns if c["active"]]
            rtts = [c["rtt_ms"] for c in active_conns if c["rtt_ms"] is not None and c["scope"] == "internet"]
            avg_rtt = round(sum(rtts) / len(rtts), 1) if rtts else None
            min_rtt = round(min(rtts), 1) if rtts else None

            browser_websites = (self.browser_inspector._cache or {}) if self.browser_inspector else {}

            result = {
                "frontend_version": 35,
                "timestamp": now,
                "uptime_sec": round(now - self.session_start, 1),
                "summary": {
                    "up_bps": self.current_up_bps,
                    "down_bps": self.current_down_bps,
                    "total_sent": self.total_session_sent,
                    "total_recv": self.total_session_recv,
                    "active_connections": len(active_conns),
                    "active_apps": len([a for a in apps_list if a["active_connections"] > 0]),
                    "unique_destinations": len(dest_list),
                    "avg_rtt_ms": avg_rtt,
                    "min_rtt_ms": min_rtt,
                    "threat_shield_enabled": self.threat_shield_enabled,
                    "blocked_apps": sorted(list(self.blocked_apps)),
                    "blocked_countries": sorted(list(self.blocked_countries)),
                },
                "timeline": list(self.bandwidth_timeline),
                "apps": apps_list,
                "destinations": dest_list,
                "geo_countries": geo_countries,
                "threat_alerts": threat_events,
                "connections": conns,
                "browser_websites": browser_websites,
            }
            self._cached_snapshots[include_loopback] = result
            return result

    def get_history(self, limit: int = 150):
        rows = []
        try:
            with _db_connect(self.ip_intel.db_path) as conn:
                cur = conn.execute(
                    """SELECT conn_key, proto, local_ip, local_port, remote_ip, remote_port,
                              service, scope, pid, app_name, raw_proc, category,
                              bytes_sent, bytes_received, first_seen, last_seen, state
                       FROM connection_history
                       ORDER BY last_seen DESC
                       LIMIT ?""",
                    (limit,),
                )
                for r in cur.fetchall():
                    ip_info = self.ip_intel.get_info(r[4])
                    rows.append({
                        "key": r[0],
                        "proto": r[1],
                        "local_ip": r[2],
                        "local_port": r[3],
                        "remote_ip": r[4],
                        "remote_port": r[5],
                        "service": r[6],
                        "scope": r[7],
                        "pid": r[8],
                        "app_name": r[9],
                        "raw_proc": r[10],
                        "category": r[11],
                        "bytes_sent": r[12],
                        "bytes_received": r[13],
                        "first_seen": r[14],
                        "last_seen": r[15],
                        "state": r[16],
                        "ip_info": ip_info,
                    })
        except sqlite3.Error:
            pass
        return {"history": rows}


class SpeedtestRunner:
    """Runs an on-demand multi-stream internet speedtest (Ping, Jitter, Download, Upload)."""

    HEADERS = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) NetWatch/1.0",
        "Referer": "https://speed.cloudflare.com/",
    }

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.lock = threading.Lock()
        self.state = {
            "running": False,
            "phase": "idle",  # idle, ping, download, upload, done, error
            "progress": 0,
            "live_mbps": 0.0,
            "ping_ms": None,
            "jitter_ms": None,
            "download_mbps": None,
            "upload_mbps": None,
            "isp": "",
            "client_ip": "",
            "server_location": "",
            "error": "",
            "timestamp": None,
        }

    def start(self) -> bool:
        with self.lock:
            if self.state["running"]:
                return False
            self.state = {
                "running": True,
                "phase": "ping",
                "progress": 5,
                "live_mbps": 0.0,
                "ping_ms": None,
                "jitter_ms": None,
                "download_mbps": None,
                "upload_mbps": None,
                "isp": "Detecting ISP...",
                "client_ip": "",
                "server_location": "Finding closest server...",
                "error": "",
                "timestamp": time.time(),
            }
        t = threading.Thread(target=self._run_test, daemon=True)
        t.start()
        return True

    def get_status(self) -> dict:
        with self.lock:
            status_copy = dict(self.state)
        status_copy["history"] = self.get_history(limit=20)
        return status_copy

    def get_history(self, limit: int = 20) -> list:
        rows = []
        try:
            with _db_connect(self.db_path) as conn:
                cur = conn.execute(
                    """SELECT id, timestamp, ping_ms, jitter_ms, download_mbps, upload_mbps,
                              isp, client_ip, server_location
                       FROM speedtest_history
                       ORDER BY timestamp DESC
                       LIMIT ?""",
                    (limit,),
                )
                for r in cur.fetchall():
                    rows.append({
                        "id": r[0],
                        "timestamp": r[1],
                        "ping_ms": r[2],
                        "jitter_ms": r[3],
                        "download_mbps": r[4],
                        "upload_mbps": r[5],
                        "isp": r[6],
                        "client_ip": r[7],
                        "server_location": r[8],
                    })
        except sqlite3.Error:
            pass
        return rows

    def _run_test(self):
        try:
            # 1. Fetch metadata & measure Ping / Jitter
            req_meta = urllib.request.Request("https://speed.cloudflare.com/meta", headers=self.HEADERS)
            with urllib.request.urlopen(req_meta, timeout=6.0) as resp:
                meta = json.loads(resp.read().decode("utf-8"))

            isp = meta.get("asOrganization") or "Unknown ISP"
            client_ip = meta.get("clientIp") or ""
            colo = meta.get("colo") or {}
            server_city = colo.get("city") or meta.get("city") or "Edge"
            server_iata = colo.get("iata") or ""
            server_loc = f"{server_city} ({server_iata})" if server_iata else server_city

            with self.lock:
                self.state["isp"] = isp
                self.state["client_ip"] = client_ip
                self.state["server_location"] = server_loc
                self.state["progress"] = 10

            pings = []
            # Measure pure 1-RTT network latency via raw TCP SYN-ACK handshake to local edge (1.1.1.1:443)
            # (Avoids 3-4x inflation from TLS cryptographic handshakes and HTTP Worker script execution time)
            for i in range(10):
                t0 = time.perf_counter()
                sock = socket.create_connection(("1.1.1.1", 443), timeout=2.0)
                rtt = (time.perf_counter() - t0) * 1000.0
                sock.close()
                pings.append(rtt)
                with self.lock:
                    self.state["progress"] = 10 + int((i + 1) * 1.5)
                    self.state["ping_ms"] = round(min(pings), 1)

            # Discard first cold sample if >1 sample
            valid_pings = pings[1:] if len(pings) > 1 else pings
            min_ping = round(min(valid_pings), 1)
            diffs = [abs(valid_pings[i] - valid_pings[i - 1]) for i in range(1, len(valid_pings))]
            jitter = round(sum(diffs) / len(diffs), 1) if diffs else 0.5

            with self.lock:
                self.state["ping_ms"] = min_ping
                self.state["jitter_ms"] = jitter
                self.state["phase"] = "download"
                self.state["progress"] = 25

            # 2. Multi-stream Download Test (~4.2 seconds, 4 threads)
            dl_duration = 4.2
            dl_start = time.perf_counter()
            dl_bytes = [0]
            dl_stop = threading.Event()
            dl_lock = threading.Lock()

            def dl_worker(worker_id: int):
                while not dl_stop.is_set() and (time.perf_counter() - dl_start) < dl_duration:
                    try:
                        req_d = urllib.request.Request(
                            f"https://speed.cloudflare.com/__down?bytes=25000000&w={worker_id}_{time.time()}",
                            headers=self.HEADERS,
                        )
                        with urllib.request.urlopen(req_d, timeout=6.0) as r:
                            while not dl_stop.is_set():
                                chunk = r.read(65536)
                                if not chunk:
                                    break
                                with dl_lock:
                                    dl_bytes[0] += len(chunk)
                                if (time.perf_counter() - dl_start) >= dl_duration:
                                    break
                    except Exception:
                        break

            workers = [threading.Thread(target=dl_worker, args=(i,), daemon=True) for i in range(4)]
            for w in workers:
                w.start()

            while (time.perf_counter() - dl_start) < dl_duration:
                time.sleep(0.18)
                elapsed = max(0.05, time.perf_counter() - dl_start)
                with dl_lock:
                    b = dl_bytes[0]
                mbps = round((b * 8) / (elapsed * 1_000_000), 1)
                prog = min(65, 25 + int((elapsed / dl_duration) * 40))
                with self.lock:
                    self.state["live_mbps"] = mbps
                    self.state["download_mbps"] = mbps
                    self.state["progress"] = prog

            dl_stop.set()
            for w in workers:
                w.join(timeout=1.0)

            dl_elapsed = max(0.1, time.perf_counter() - dl_start)
            final_dl_mbps = round((dl_bytes[0] * 8) / (dl_elapsed * 1_000_000), 1)

            with self.lock:
                self.state["download_mbps"] = final_dl_mbps
                self.state["phase"] = "upload"
                self.state["live_mbps"] = 0.0
                self.state["progress"] = 66

            # 3. Multi-stream Upload Test (~3.8 seconds, 3 threads)
            ul_duration = 3.8
            ul_start = time.perf_counter()
            ul_bytes = [0]
            ul_stop = threading.Event()
            ul_lock = threading.Lock()
            chunk_payload = b"0" * 2_000_000  # 2 MB per POST request

            def ul_worker():
                while not ul_stop.is_set() and (time.perf_counter() - ul_start) < ul_duration:
                    try:
                        req_u = urllib.request.Request(
                            "https://speed.cloudflare.com/__up",
                            data=chunk_payload,
                            headers=self.HEADERS,
                            method="POST",
                        )
                        with urllib.request.urlopen(req_u, timeout=6.0) as r:
                            r.read()
                        with ul_lock:
                            ul_bytes[0] += len(chunk_payload)
                    except Exception:
                        break

            u_workers = [threading.Thread(target=ul_worker, daemon=True) for _ in range(3)]
            for w in u_workers:
                w.start()

            while (time.perf_counter() - ul_start) < ul_duration:
                time.sleep(0.18)
                elapsed = max(0.05, time.perf_counter() - ul_start)
                with ul_lock:
                    b = ul_bytes[0]
                mbps = round((b * 8) / (elapsed * 1_000_000), 1)
                prog = min(98, 66 + int((elapsed / ul_duration) * 32))
                with self.lock:
                    self.state["live_mbps"] = mbps
                    self.state["upload_mbps"] = mbps
                    self.state["progress"] = prog

            ul_stop.set()
            for w in u_workers:
                w.join(timeout=1.5)

            ul_elapsed = max(0.1, time.perf_counter() - ul_start)
            final_ul_mbps = round((ul_bytes[0] * 8) / (ul_elapsed * 1_000_000), 1)
            now_ts = time.time()

            with self.lock:
                self.state["upload_mbps"] = final_ul_mbps
                self.state["live_mbps"] = final_ul_mbps
                self.state["phase"] = "done"
                self.state["progress"] = 100
                self.state["running"] = False
                self.state["timestamp"] = now_ts

            # Save to SQLite
            try:
                with _db_connect(self.db_path) as conn:
                    conn.execute(
                        """INSERT INTO speedtest_history
                           (timestamp, ping_ms, jitter_ms, download_mbps, upload_mbps, isp, client_ip, server_location)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                        (now_ts, min_ping, jitter, final_dl_mbps, final_ul_mbps, isp, client_ip, server_loc),
                    )
            except sqlite3.Error:
                pass

        except Exception as e:
            with self.lock:
                self.state["running"] = False
                self.state["phase"] = "error"
                self.state["error"] = str(e)


class ParentalDNSControl:
    """
    Lightweight DNS Parental Control & Website Activity Logger.
    Logs which domains each Wi-Fi/LAN device visits, blocks restricted domains,
    supports Pause Internet (kill switch), Bedtime & Homework schedules, SafeSearch enforcement,
    PIN lock protection, and forwards through Cloudflare Family Safe DNS (1.1.1.3) to block 18+ sites.
    """

    PRESET_SERVICES = {
        "tiktok": ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly", "byteoversea.com"],
        "youtube": [
            "youtube.com",
            "youtu.be",
            "googlevideo.com",
            "ytimg.com",
            "i.ytimg.com",
            "s.ytimg.com",
            "yt3.ggpht.com",
            "youtubei.googleapis.com",
            "youtube.googleapis.com",
            "youtube-nocookie.com",
        ],
        "roblox": ["roblox.com", "rbxcdn.com", "robloxlabs.com"],
        "instagram": ["instagram.com", "cdninstagram.com"],
        "facebook": ["facebook.com", "fbcdn.net", "messenger.com"],
        "discord": ["discord.com", "discordapp.com", "discord.gg", "discordapp.net"],
        "twitter": ["twitter.com", "x.com", "twimg.com"],
        "snapchat": ["snapchat.com", "sc-cdn.net", "snap.com"],
        "reddit": ["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"],
        "whatsapp": ["whatsapp.com", "whatsapp.net"],
        "telegram": ["telegram.org", "t.me", "tdesktop.com"],
        "twitch": ["twitch.tv", "ttvnw.net", "jtvnw.net"],
        "steam": ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamserver.net"],
        "fortnite": ["epicgames.com", "fortnite.com", "unrealengine.com"],
        "riot": ["riotgames.com", "leagueoflegends.com", "playvalorant.com", "pvp.net"],
        "minecraft": ["minecraft.net", "mojang.com", "xboxlive.com"],
        "netflix": ["netflix.com", "nflxvideo.net", "nflxso.net", "nflxext.com"],
        "disney": ["disneyplus.com", "bamgrid.com", "dssott.com"],
        "jellyfin": ["jellyfin.org", "jellyfin.server", "plex.tv", "plex.direct"],
        "chatgpt": ["chatgpt.com", "openai.com", "oaistatic.com", "claude.ai", "character.ai"],
        "gambling": ["bet365.com", "betano.pt", "betclic.pt", "bwin.com", "pokerstars.com", "stake.com", "888casino.com"],
    }

    HOMEWORK_BLOCKED_PRESETS = (
        "tiktok",
        "youtube",
        "roblox",
        "instagram",
        "facebook",
        "discord",
        "twitter",
        "snapchat",
        "reddit",
        "twitch",
        "steam",
        "fortnite",
        "riot",
        "minecraft",
        "netflix",
        "disney",
        "jellyfin",
    )

    SAFESEARCH_VIPS = {
        "google": "216.239.38.120",       # forcesafesearch.google.com
        "youtube": "216.239.38.120",      # restrict.youtube.com
        "bing": "204.79.197.220",         # strict.bing.com
        "duckduckgo": "52.149.246.39",    # safe.duckduckgo.com
    }

    ADBLOCK_DOMAINS = {
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "google-analytics.com",
        "googletagmanager.com",
        "googletagservices.com",
        "adnxs.com",
        "adsrvr.org",
        "criteo.com",
        "criteo.net",
        "outbrain.com",
        "taboola.com",
        "rubiconproject.com",
        "pubmatic.com",
        "openx.net",
        "casalemedia.com",
        "moatads.com",
        "scorecardresearch.com",
        "quantserve.com",
        "hotjar.com",
        "mixpanel.com",
        "amplitude.com",
        "segment.io",
        "segment.com",
        "appsflyer.com",
        "adjust.com",
        "branch.io",
        "bugsnag.com",
        "omtrdc.net",
        "demdex.net",
        "adform.net",
        "smartadserver.com",
        "teads.tv",
        "sharethrough.com",
        "advertising.com",
        "ads-twitter.com",
        "analytics.tiktok.com",
        "ads.tiktok.com",
        "ads.linkedin.com",
        "ads.pinterest.com",
        "log.pinterest.com",
        "events.redditmedia.com",
        "alb.reddit.com",
        "amazon-adsystem.com",
        "aax.amazon-adsystem.com",
        "unityads.unity3d.com",
        "applovin.com",
        "vungle.com",
        "chartboost.com",
        "ironsrc.com",
        "inmobi.com",
        "samsungads.com",
        "smetrics.samsung.com",
        "lgad.cjpowercast.com",
        "ngfts.lge.com",
        "ads.roku.com",
        "logs.roku.com",
    }

    VPN_DOH_BYPASS_DOMAINS = {
        "use-application-dns.net",
        "dns.google",
        "dns.google.com",
        "8888.google",
        "cloudflare-dns.com",
        "one.one.one.one",
        "1dot1dot1dot1.cloudflare-dns.com",
        "family.cloudflare-dns.com",
        "security.cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "dns9.quad9.net",
        "doh.opendns.com",
        "doh.familyshield.opendns.com",
        "dns.adguard.com",
        "dns.adguard-dns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "doh.mullvad.net",
        "nordvpn.com",
        "expressvpn.com",
        "surfshark.com",
        "protonvpn.com",
        "protonvpn.ch",
        "windscribe.com",
        "hide.me",
        "hidemyass.com",
        "cyberghostvpn.com",
        "privateinternetaccess.com",
        "psiphon.ca",
        "psiphon3.com",
        " CroxyProxy.com".strip().lower(),
        "blockaway.net",
        "proxysite.com",
        "kproxy.com",
        "hidester.com",
    }

    STUDY_WHITELIST_DEFAULT = {
        "wikipedia.org",
        "wikimedia.org",
        "wiktionary.org",
        "khanacademy.org",
        "duolingo.com",
        "coursera.org",
        "edx.org",
        "udemy.com",
        "quizlet.com",
        "wolframalpha.com",
        "desmos.com",
        "geogebra.org",
        "britannica.com",
        "scholar.google.com",
        "docs.google.com",
        "drive.google.com",
        "classroom.google.com",
        "accounts.google.com",
        "gstatic.com",
        "googleapis.com",
        "googleusercontent.com",
        "office.com",
        "office365.com",
        "microsoft.com",
        "live.com",
        "canvas.instructure.com",
        "instructure.com",
        "moodle.org",
        "blackboard.com",
        "stackoverflow.com",
        "github.com",
        "python.org",
        "mdn.mozilla.org",
        "mozilla.org",
        "archive.org",
    }

    SAFETY_DEFAULT_KEYWORDS = [
        ("gambling", ("casino", "bet365", "betano", "poker", "roulette", "slots", "sportsbook", "stake.com")),
        ("adult_18+", ("porn", "xvideos", "xnxx", "pornhub", "redtube", "onlyfans", "chaturbate", "nsfw", "xxx")),
        ("vpn_bypass", ("proxysite", "croxyproxy", "unblock", "ultrasurf", "psiphon", "torproject")),
        ("unsafe_chat", ("omegle", "chatroulette", "monkey.app", "yubo")),
    ]

    # Ignore noisy background OS telemetry/service discovery domains so the website feed is clean
    NOISE_SUFFIXES = (
        ".in-addr.arpa",
        ".ip6.arpa",
        ".local",
        "_tcp.local",
        "_udp.local",
    )

    def __init__(self, db_path: Path, lan_scanner_ref, scanner_ref=None):
        self.db_path = db_path
        self.lan_scanner = lan_scanner_ref
        self.scanner_ref = scanner_ref
        self.local_ip_getter = lambda: self.lan_scanner.local_ip
        self.lock = threading.Lock()
        self.blocked_domains = set()  # global blocked domains
        self.device_blocked_domains = collections.defaultdict(set)  # client_ip -> set of blocked domains
        self.timed_blocks = {}  # (domain, client_ip) -> float expires_at (0 or missing = permanent)
        self.family_safe_mode = False  # Global True -> upstream 1.1.1.3
        self.device_family_safe = {}  # client_ip -> bool
        self.safesearch_mode = False
        self.device_safesearch = {}  # client_ip -> bool
        self.adblock_mode = False
        self.block_vpn_doh = False
        self.study_mode = False
        self.device_study_mode = {}  # client_ip -> bool
        self.custom_whitelist = set()
        self.custom_watch_keywords = set()
        self.daily_limit_mins = 0
        self.bonus_mins_today = 0
        self.bonus_date = ""
        self.screen_time_paused = False
        self.device_daily_limit_mins = {}  # client_ip -> int
        self.device_bonus_mins = {}        # client_ip -> (date_str, int)
        self.device_screen_time_paused = {}  # client_ip -> bool
        self.device_profiles = {}          # client_ip -> profile_name
        self.family_profiles = {}          # profile_name -> dict
        self.temp_unblocks = {}            # (domain, client_ip) -> expires_at
        self.temp_unblocks_paused = {}     # (domain, client_ip) -> float paused_rem_sec
        self.webhook_url = ""
        self.screen_time_today = collections.defaultdict(int)  # (date_str, client_ip) -> minutes_used
        self._last_screen_tick = {}        # (date_str, client_ip) -> epoch_minute
        self._last_safety_alert_ts = {}    # (client_ip, kw) -> float
        self.paused_until = 0.0  # Global pause epoch (0 = not paused)
        self.device_paused_until = {}  # client_ip -> float epoch
        self.bedtime_schedule = {
            "enabled": False,
            "start": "22:00",
            "end": "07:00",
            "weekend_start": "23:30",
            "weekend_end": "08:30",
        }
        self.homework_schedule = {
            "enabled": False,
            "start": "15:00",
            "end": "17:30",
            "weekend_enabled": False,
        }
        self.device_schedules = {}  # client_ip -> dict
        self.pin_hash = ""
        self.dns_port = None
        self.dns_active = False
        self.local_pc_linked = False
        self.dns_error = ""
        # Recent queries in memory per client IP: ip -> deque of dicts
        self.recent_by_ip = collections.defaultdict(lambda: collections.deque(maxlen=150))
        self.recent_global = collections.deque(maxlen=250)
        self.domain_ip_map = collections.defaultdict(set)  # domain -> set of resolved IPv4/IPv6 strings
        self.ip_domain_map = {}                            # ip_str -> most recent queried domain
        self.dns_pool = concurrent.futures.ThreadPoolExecutor(max_workers=16, thread_name_prefix="nw_dns")
        self.pending_dns_logs = collections.deque()
        self.pending_screen_ticks = {}  # (date_str, client_ip) -> cur_epoch_min
        self._status_cache = {}         # client_ip -> (ts, status_dict)
        self._last_resolvectl_check = 0.0

        self._homework_domains = set()
        for p in self.HOMEWORK_BLOCKED_PRESETS:
            self._homework_domains.update(self.PRESET_SERVICES.get(p, []))

        self._load_state()
        self._start_dns_listener()
        threading.Thread(target=self._dns_db_flush_loop, daemon=True).start()

    @staticmethod
    def _domain_matches_set(domain: str, rule_set: set) -> bool:
        """O(k) label suffix lookup against a set of domains (where k <= 5 labels), replacing O(N) linear scans."""
        if not rule_set:
            return False
        if domain in rule_set:
            return True
        idx = domain.find(".")
        while idx != -1:
            sub = domain[idx + 1 :]
            if sub in rule_set:
                return True
            idx = domain.find(".", idx + 1)
        return False

    def _invalidate_status_cache(self):
        with self.lock:
            self._status_cache.clear()
        if self.scanner_ref:
            threading.Thread(target=self.scanner_ref.sync_kernel_firewall, daemon=True).start()

    def _dns_db_flush_loop(self):
        last_tick_epoch_min = int(time.time() // 60)
        while True:
            time.sleep(10.0)
            now_ts = time.time()
            cur_epoch_min = int(now_ts // 60)
            if cur_epoch_min > last_tick_epoch_min:
                last_tick_epoch_min = cur_epoch_min
                self._tick_active_screen_time(now_ts, cur_epoch_min)
            self._prune_expired_blocks(now_ts)
            self._flush_pending_dns_logs()

    def _tick_active_screen_time(self, now_ts: float, cur_epoch_min: int):
        """Increment daily screen time once per minute for online devices that have a daily quota or profile limit configured (when not paused/bedtime)."""
        today_str = datetime.date.today().isoformat()
        local_ip = self.local_ip_getter() or ""
        online_ips = set()
        if local_ip:
            online_ips.add(local_ip)
        if self.lan_scanner:
            with self.lan_scanner.lock:
                for d in self.lan_scanner.online_devices.values():
                    if d.get("online") and d.get("ip"):
                        online_ips.add(d["ip"])

        newly_exceeded_ips = []
        with self.lock:
            has_global_limit = self.daily_limit_mins > 0
            tracked_ips = set(online_ips) if has_global_limit else set()
            for cip, lim in self.device_daily_limit_mins.items():
                if lim > 0 and cip in online_ips:
                    tracked_ips.add(cip)
            for cip, p_name in self.device_profiles.items():
                prof = self.family_profiles.get(p_name)
                if prof and prof.get("daily_limit_mins", 0) > 0 and cip in online_ips:
                    tracked_ips.add(cip)

        for cip in tracked_ips:
            if self.is_internet_paused(cip):
                continue
            st_before = self.get_device_screen_time_status(cip)
            if st_before.get("exceeded") or st_before.get("paused"):
                continue
            with self.lock:
                last_min = self._last_screen_tick.get((today_str, cip), 0)
                if cur_epoch_min > last_min:
                    self._last_screen_tick[(today_str, cip)] = cur_epoch_min
                    self.screen_time_today[(today_str, cip)] += 1
                    self.pending_screen_ticks[(today_str, cip)] = cur_epoch_min
            st_after = self.get_device_screen_time_status(cip)
            if st_after.get("exceeded"):
                newly_exceeded_ips.append(cip)

        if newly_exceeded_ips:
            self._invalidate_status_cache()
            if self.scanner_ref:
                for eip in newly_exceeded_ips:
                    threading.Thread(
                        target=self.scanner_ref.kill_connections_matching,
                        kwargs={"target_ip": eip},
                        daemon=True,
                    ).start()

    def _prune_expired_blocks(self, now_ts: float = 0.0) -> bool:
        if not now_ts:
            now_ts = time.time()
        expired_items = []
        expired_unblocks = []
        with self.lock:
            for (dom, cip), exp_ts in list(self.timed_blocks.items()):
                if 0 < exp_ts <= now_ts:
                    del self.timed_blocks[(dom, cip)]
                    if cip:
                        self.device_blocked_domains[cip].discard(dom)
                    else:
                        self.blocked_domains.discard(dom)
                    expired_items.append((dom, cip))
            for (tu_dom, tu_ip), exp_ts in list(self.temp_unblocks.items()):
                if (tu_dom, tu_ip) in self.temp_unblocks_paused:
                    continue
                if exp_ts <= now_ts:
                    del self.temp_unblocks[(tu_dom, tu_ip)]
                    expired_unblocks.append((tu_dom, tu_ip))
        if not expired_items and not expired_unblocks:
            return False
        try:
            with _db_connect(self.db_path) as conn:
                for dom, cip in expired_items:
                    if cip:
                        conn.execute("DELETE FROM device_parental_rules WHERE client_ip = ? AND domain = ?", (cip, dom))
                    else:
                        conn.execute("DELETE FROM parental_rules WHERE domain = ?", (dom,))
                if expired_unblocks:
                    conn.executemany(
                        "DELETE FROM temp_unblocks WHERE domain = ? AND client_ip = ?",
                        expired_unblocks,
                    )
        except sqlite3.Error:
            pass
        self._flush_os_dns_cache()
        if expired_unblocks and self.scanner_ref:
            doms_to_sever = list({d for d, _ in expired_unblocks})
            threading.Thread(
                target=self.scanner_ref.kill_connections_matching,
                kwargs={"domain_suffixes": doms_to_sever},
                daemon=True,
            ).start()
        self._invalidate_status_cache()
        return True

    def _flush_pending_dns_logs(self):
        with self.lock:
            if not self.pending_dns_logs and not self.pending_screen_ticks:
                return
            logs_batch = list(self.pending_dns_logs)
            self.pending_dns_logs.clear()
            ticks_batch = list(self.pending_screen_ticks.items())
            self.pending_screen_ticks.clear()
        try:
            with _db_connect(self.db_path) as conn:
                if logs_batch:
                    conn.executemany(
                        "INSERT INTO dns_query_log (timestamp, client_ip, domain, blocked) VALUES (?, ?, ?, ?)",
                        logs_batch,
                    )
                for (day_str, cip), last_min in ticks_batch:
                    used_m = self.screen_time_today.get((day_str, cip), 1)
                    conn.execute(
                        """INSERT INTO screen_time_usage (date_str, client_ip, preset, minutes_used, last_tick_min)
                           VALUES (?, ?, 'entertainment', ?, ?)
                           ON CONFLICT(date_str, client_ip, preset) DO UPDATE SET
                               minutes_used = excluded.minutes_used,
                               last_tick_min = excluded.last_tick_min""",
                        (day_str, cip, used_m, last_min),
                    )
        except sqlite3.Error:
            pass

    def _default_dev_schedule(self) -> dict:
        return {
            "bedtime_enabled": False,
            "bedtime_start": "22:00",
            "bedtime_end": "07:00",
            "bedtime_weekend_start": "23:30",
            "bedtime_weekend_end": "08:30",
            "homework_enabled": False,
            "homework_start": "15:00",
            "homework_end": "17:30",
            "homework_weekend_enabled": False,
        }

    def _load_state(self):
        today_str = datetime.date.today().isoformat()
        now_ts = time.time()
        try:
            with _db_connect(self.db_path) as conn:
                conn.execute("DELETE FROM parental_rules WHERE expires_at > 0 AND expires_at <= ?", (now_ts,))
                cur = conn.execute("SELECT domain, expires_at FROM parental_rules")
                for dom_val, exp_val in cur.fetchall():
                    d_low = dom_val.lower()
                    self.blocked_domains.add(d_low)
                    if exp_val and float(exp_val) > now_ts:
                        self.timed_blocks[(d_low, "")] = float(exp_val)

                conn.execute("DELETE FROM device_parental_rules WHERE expires_at > 0 AND expires_at <= ?", (now_ts,))
                cur_d = conn.execute("SELECT client_ip, domain, expires_at FROM device_parental_rules")
                for cip, dom, exp_val in cur_d.fetchall():
                    d_low = dom.lower()
                    self.device_blocked_domains[cip].add(d_low)
                    if exp_val and float(exp_val) > now_ts:
                        self.timed_blocks[(d_low, cip)] = float(exp_val)

                cur_s = conn.execute("SELECT key, value FROM parental_settings")
                settings_map = dict(cur_s.fetchall())
                self.family_safe_mode = settings_map.get("family_safe_mode") == "1"
                self.safesearch_mode = settings_map.get("safesearch_mode") == "1"
                self.adblock_mode = settings_map.get("adblock_mode") == "1"
                self.block_vpn_doh = settings_map.get("block_vpn_doh") == "1"
                self.study_mode = settings_map.get("study_mode") == "1"
                self.webhook_url = settings_map.get("webhook_url") or ""
                self.daily_limit_mins = int(float(settings_map.get("daily_limit_mins") or 0))
                self.screen_time_paused = settings_map.get("screen_time_paused") == "1"
                self.bonus_date = settings_map.get("bonus_date") or ""
                self.bonus_mins_today = int(float(settings_map.get("bonus_mins_today") or 0)) if self.bonus_date == today_str else 0
                if "custom_whitelist" in settings_map:
                    try:
                        self.custom_whitelist = set(json.loads(settings_map["custom_whitelist"]))
                    except Exception:
                        pass
                if "custom_watch_keywords" in settings_map:
                    try:
                        self.custom_watch_keywords = set(json.loads(settings_map["custom_watch_keywords"]))
                    except Exception:
                        pass
                try:
                    self.paused_until = float(settings_map.get("paused_until") or 0.0)
                except ValueError:
                    self.paused_until = 0.0
                self.pin_hash = settings_map.get("pin_hash") or ""
                if "bedtime_schedule" in settings_map:
                    try:
                        self.bedtime_schedule.update(json.loads(settings_map["bedtime_schedule"]))
                    except Exception:
                        pass
                if "homework_schedule" in settings_map:
                    try:
                        self.homework_schedule.update(json.loads(settings_map["homework_schedule"]))
                    except Exception:
                        pass

                cur_ds = conn.execute(
                    """SELECT client_ip, family_safe, safesearch, paused_until,
                              bedtime_enabled, bedtime_start, bedtime_end,
                              homework_enabled, homework_start, homework_end,
                              bedtime_weekend_start, bedtime_weekend_end,
                              homework_weekend_enabled, study_mode,
                              daily_limit_mins, bonus_mins_today, bonus_date, profile_name,
                              screen_time_paused
                       FROM device_parental_settings"""
                )
                for row in cur_ds.fetchall():
                    cip = row[0]
                    self.device_family_safe[cip] = bool(row[1])
                    self.device_safesearch[cip] = bool(row[2])
                    self.device_paused_until[cip] = float(row[3] or 0.0)
                    self.device_schedules[cip] = {
                        "bedtime_enabled": bool(row[4]),
                        "bedtime_start": row[5] or "22:00",
                        "bedtime_end": row[6] or "07:00",
                        "homework_enabled": bool(row[7]),
                        "homework_start": row[8] or "15:00",
                        "homework_end": row[9] or "17:30",
                        "bedtime_weekend_start": row[10] or "23:30",
                        "bedtime_weekend_end": row[11] or "08:30",
                        "homework_weekend_enabled": bool(row[12]),
                    }
                    self.device_study_mode[cip] = bool(row[13])
                    self.device_daily_limit_mins[cip] = int(row[14] or 0)
                    b_date = row[16] or ""
                    b_mins = int(row[15] or 0) if b_date == today_str else 0
                    self.device_bonus_mins[cip] = (today_str, b_mins)
                    if row[17]:
                        self.device_profiles[cip] = row[17]
                    self.device_screen_time_paused[cip] = bool(row[18]) if len(row) > 18 else False

                cur_fp = conn.execute(
                    """SELECT profile_name, daily_limit_mins, bonus_mins_today, bonus_date,
                              study_mode, paused_until, bedtime_enabled, bedtime_start, bedtime_end,
                              bedtime_weekend_start, bedtime_weekend_end,
                              homework_enabled, homework_start, homework_end
                       FROM family_profiles"""
                )
                for r in cur_fp.fetchall():
                    p_name = r[0]
                    self.family_profiles[p_name] = {
                        "profile_name": p_name,
                        "daily_limit_mins": int(r[1] or 0),
                        "bonus_mins_today": int(r[2] or 0) if (r[3] or "") == today_str else 0,
                        "bonus_date": today_str,
                        "study_mode": bool(r[4]),
                        "paused_until": float(r[5] or 0.0),
                        "bedtime_enabled": bool(r[6]),
                        "bedtime_start": r[7] or "22:00",
                        "bedtime_end": r[8] or "07:00",
                        "bedtime_weekend_start": r[9] or "23:30",
                        "bedtime_weekend_end": r[10] or "08:30",
                        "homework_enabled": bool(r[11]),
                        "homework_start": r[12] or "15:00",
                        "homework_end": r[13] or "17:30",
                    }

                cur_st = conn.execute(
                    "SELECT client_ip, SUM(minutes_used), MAX(last_tick_min) FROM screen_time_usage WHERE date_str = ? GROUP BY client_ip",
                    (today_str,),
                )
                for cip, mins, ltick in cur_st.fetchall():
                    self.screen_time_today[(today_str, cip)] = int(mins or 0)
                    if ltick:
                        self._last_screen_tick[(today_str, cip)] = int(ltick)

                now_ts = time.time()
                conn.execute("DELETE FROM temp_unblocks WHERE (paused_rem_sec IS NULL OR paused_rem_sec <= 0) AND expires_at <= ?", (now_ts,))
                cur_tu = conn.execute("SELECT domain, client_ip, expires_at, paused_rem_sec FROM temp_unblocks")
                for dom, cip, exp, prem in cur_tu.fetchall():
                    self.temp_unblocks[(dom, cip)] = float(exp)
                    if prem and float(prem) > 0:
                        self.temp_unblocks_paused[(dom, cip)] = float(prem)

                cur_l = conn.execute(
                    "SELECT timestamp, client_ip, domain, blocked FROM dns_query_log ORDER BY timestamp DESC LIMIT 250"
                )
                rows = cur_l.fetchall()
                for ts, cip, dom, blk in reversed(rows):
                    item = {"timestamp": ts, "client_ip": cip, "domain": dom, "blocked": bool(blk)}
                    self.recent_by_ip[cip].appendleft(item)
                    self.recent_global.appendleft(item)
        except sqlite3.Error:
            pass

    def migrate_device_ip(self, old_ip: str, new_ip: str):
        """Migrate per-device parental rules, schedules, and pause state when a device's DHCP IP changes."""
        if not old_ip or not new_ip or old_ip == new_ip:
            return
        migrated = False
        with self.lock:
            if old_ip in self.device_blocked_domains:
                self.device_blocked_domains[new_ip].update(self.device_blocked_domains.pop(old_ip))
                migrated = True
            for (tb_dom, tb_ip), exp_ts in list(self.timed_blocks.items()):
                if tb_ip == old_ip:
                    self.timed_blocks[(tb_dom, new_ip)] = self.timed_blocks.pop((tb_dom, old_ip))
                    migrated = True
            for dmap in (
                self.device_family_safe,
                self.device_safesearch,
                self.device_study_mode,
                self.device_daily_limit_mins,
                self.device_bonus_mins,
                self.device_profiles,
                self.device_paused_until,
                self.device_schedules,
            ):
                if old_ip in dmap:
                    dmap[new_ip] = dmap.pop(old_ip)
                    migrated = True
        if migrated:
            try:
                with _db_connect(self.db_path) as conn:
                    conn.execute("UPDATE OR REPLACE device_parental_rules SET client_ip = ? WHERE client_ip = ?", (new_ip, old_ip))
                    conn.execute("UPDATE OR REPLACE device_parental_settings SET client_ip = ? WHERE client_ip = ?", (new_ip, old_ip))
                    conn.execute("UPDATE OR REPLACE screen_time_usage SET client_ip = ? WHERE client_ip = ?", (new_ip, old_ip))
                    conn.execute("UPDATE OR REPLACE temp_unblocks SET client_ip = ? WHERE client_ip = ?", (new_ip, old_ip))
            except sqlite3.Error:
                pass
            self._invalidate_status_cache()

    def _save_global_setting(self, key: str, value: str):
        try:
            with _db_connect(self.db_path) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO parental_settings (key, value) VALUES (?, ?)",
                    (key, str(value)),
                )
        except sqlite3.Error:
            pass

    def _save_device_settings(self, client_ip: str):
        if not client_ip:
            return
        today_str = datetime.date.today().isoformat()
        with self.lock:
            fs = 1 if self.device_family_safe.get(client_ip, False) else 0
            ss = 1 if self.device_safesearch.get(client_ip, False) else 0
            pu = float(self.device_paused_until.get(client_ip, 0.0))
            sch = self.device_schedules.get(client_ip) or self._default_dev_schedule()
            sm = 1 if self.device_study_mode.get(client_ip, False) else 0
            dl = int(self.device_daily_limit_mins.get(client_ip, 0))
            b_date, b_mins = self.device_bonus_mins.get(client_ip, (today_str, 0))
            prof = self.device_profiles.get(client_ip, "")
            stp = 1 if self.device_screen_time_paused.get(client_ip, False) else 0
        try:
            with _db_connect(self.db_path) as conn:
                conn.execute(
                    """INSERT OR REPLACE INTO device_parental_settings
                       (client_ip, family_safe, safesearch, paused_until,
                        bedtime_enabled, bedtime_start, bedtime_end,
                        homework_enabled, homework_start, homework_end,
                        bedtime_weekend_start, bedtime_weekend_end,
                        homework_weekend_enabled, study_mode,
                        daily_limit_mins, bonus_mins_today, bonus_date, profile_name,
                        screen_time_paused)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        client_ip,
                        fs,
                        ss,
                        pu,
                        1 if sch.get("bedtime_enabled") else 0,
                        sch.get("bedtime_start", "22:00"),
                        sch.get("bedtime_end", "07:00"),
                        1 if sch.get("homework_enabled") else 0,
                        sch.get("homework_start", "15:00"),
                        sch.get("homework_end", "17:30"),
                        sch.get("bedtime_weekend_start", "23:30"),
                        sch.get("bedtime_weekend_end", "08:30"),
                        1 if sch.get("homework_weekend_enabled") else 0,
                        sm,
                        dl,
                        b_mins if b_date == today_str else 0,
                        today_str,
                        prof,
                        stp,
                    ),
                )
        except sqlite3.Error:
            pass

    @staticmethod
    def _is_weekend_night() -> bool:
        # Friday (4) or Saturday (5) nights use weekend bedtime
        return datetime.datetime.now().weekday() in (4, 5)

    @staticmethod
    def _is_weekend_day() -> bool:
        # Saturday (5) or Sunday (6) daytime
        return datetime.datetime.now().weekday() in (5, 6)

    @staticmethod
    def _is_time_in_window(start_hhmm: str, end_hhmm: str) -> bool:
        try:
            now_dt = datetime.datetime.now()
            cur_mins = now_dt.hour * 60 + now_dt.minute
            sh, sm = [int(x) for x in start_hhmm.split(":")[:2]]
            eh, em = [int(x) for x in end_hhmm.split(":")[:2]]
            s_mins = sh * 60 + sm
            e_mins = eh * 60 + em
            if s_mins <= e_mins:
                return s_mins <= cur_mins < e_mins
            else:
                # Overnight window e.g. 22:00 -> 07:00
                return cur_mins >= s_mins or cur_mins < e_mins
        except Exception:
            return False

    def _is_bedtime_for_schedule(self, start_wk: str, end_wk: str, start_we: str, end_we: str) -> bool:
        if self._is_weekend_night() and start_we and end_we:
            return self._is_time_in_window(start_we, end_we)
        return self._is_time_in_window(start_wk, end_wk)

    def get_device_screen_time_status(self, client_ip: str = "") -> dict:
        today_str = datetime.date.today().isoformat()
        local_ip = self.local_ip_getter() or "192.168.50.111"
        cip = client_ip or local_ip
        with self.lock:
            prof_name = self.device_profiles.get(cip, "")
            prof = self.family_profiles.get(prof_name) if prof_name else None
            if prof_name and prof:
                member_ips = [ip for ip, pn in self.device_profiles.items() if pn == prof_name]
                if cip not in member_ips:
                    member_ips.append(cip)
                used_mins = sum(self.screen_time_today.get((today_str, mip), 0) for mip in member_ips)
            else:
                used_mins = self.screen_time_today.get((today_str, cip), 0)
            dev_limit = self.device_daily_limit_mins.get(cip, 0)
            b_date, dev_bonus = self.device_bonus_mins.get(cip, (today_str, 0))
            if b_date != today_str:
                dev_bonus = 0
            prof_bonus = prof.get("bonus_mins_today", 0) if (prof and prof.get("bonus_date") == today_str) else 0
            limit_mins = dev_limit or (prof["daily_limit_mins"] if prof else 0) or self.daily_limit_mins
            bonus_mins = dev_bonus + prof_bonus + (self.bonus_mins_today if self.bonus_date == today_str else 0)
            effective_limit = (limit_mins + bonus_mins) if limit_mins > 0 else 0
            exceeded = bool(effective_limit > 0 and used_mins >= effective_limit)
            is_st_paused = bool(self.device_screen_time_paused.get(cip, False) if client_ip else self.screen_time_paused)
            return {
                "used_mins": used_mins,
                "limit_mins": limit_mins,
                "bonus_mins": bonus_mins,
                "effective_limit_mins": effective_limit,
                "exceeded": exceeded,
                "paused": is_st_paused,
                "remaining_mins": max(0, effective_limit - used_mins) if effective_limit > 0 else None,
            }

    def _get_client_ip_aliases(self, client_ip: str) -> list:
        """Return [client_ip] plus any historical IP associated with the same MAC address in lan_devices."""
        if not client_ip:
            return []
        aliases = [client_ip]
        if not self.lan_scanner:
            return aliases
        mac = None
        with self.lan_scanner.lock:
            devices_snap = list(self.lan_scanner.online_devices.items())
            mac_ip_snap = dict(getattr(self.lan_scanner, "mac_last_ip", {}))
        for m, d in devices_snap:
            if d.get("ip") == client_ip:
                mac = m
                break
        if mac:
            old_ip = mac_ip_snap.get(mac)
            if old_ip and old_ip not in aliases:
                aliases.append(old_ip)
        return aliases

    def is_internet_paused(self, client_ip: str = "") -> bool:
        now = time.time()
        aliases = self._get_client_ip_aliases(client_ip) if client_ip else [""]
        with self.lock:
            if self.paused_until > now:
                return True
            if self.bedtime_schedule.get("enabled") and self._is_bedtime_for_schedule(
                self.bedtime_schedule.get("start", "22:00"),
                self.bedtime_schedule.get("end", "07:00"),
                self.bedtime_schedule.get("weekend_start", "23:30"),
                self.bedtime_schedule.get("weekend_end", "08:30"),
            ):
                return True
            for cip in aliases:
                if not cip:
                    continue
                if self.device_paused_until.get(cip, 0.0) > now:
                    return True
                prof_name = self.device_profiles.get(cip, "")
                prof = self.family_profiles.get(prof_name) if prof_name else None
                if prof and prof.get("paused_until", 0.0) > now:
                    return True
                if prof and prof.get("bedtime_enabled") and self._is_bedtime_for_schedule(
                    prof.get("bedtime_start", "22:00"),
                    prof.get("bedtime_end", "07:00"),
                    prof.get("bedtime_weekend_start", "23:30"),
                    prof.get("bedtime_weekend_end", "08:30"),
                ):
                    return True
                if cip in self.device_schedules:
                    sch = self.device_schedules[cip]
                    if sch.get("bedtime_enabled") and self._is_bedtime_for_schedule(
                        sch.get("bedtime_start", "22:00"),
                        sch.get("bedtime_end", "07:00"),
                        sch.get("bedtime_weekend_start", "23:30"),
                        sch.get("bedtime_weekend_end", "08:30"),
                    ):
                        return True
        return False

    def is_homework_active(self, client_ip: str = "") -> bool:
        is_we = self._is_weekend_day()
        aliases = self._get_client_ip_aliases(client_ip) if client_ip else [""]
        with self.lock:
            if self.homework_schedule.get("enabled"):
                if not is_we or self.homework_schedule.get("weekend_enabled", False):
                    if self._is_time_in_window(
                        self.homework_schedule.get("start", "15:00"),
                        self.homework_schedule.get("end", "17:30"),
                    ):
                        return True
            for cip in aliases:
                if not cip:
                    continue
                prof_name = self.device_profiles.get(cip, "")
                prof = self.family_profiles.get(prof_name) if prof_name else None
                if prof and prof.get("homework_enabled") and not is_we:
                    if self._is_time_in_window(prof.get("homework_start", "15:00"), prof.get("homework_end", "17:30")):
                        return True
                if cip in self.device_schedules:
                    sch = self.device_schedules[cip]
                    if sch.get("homework_enabled"):
                        if not is_we or sch.get("homework_weekend_enabled", False):
                            if self._is_time_in_window(
                                sch.get("homework_start", "15:00"),
                                sch.get("homework_end", "17:30"),
                            ):
                                return True
        return False

    def is_study_mode_active(self, client_ip: str = "") -> bool:
        aliases = self._get_client_ip_aliases(client_ip) if client_ip else [""]
        with self.lock:
            if self.study_mode:
                return True
            for cip in aliases:
                if not cip:
                    continue
                if self.device_study_mode.get(cip, False):
                    return True
                prof_name = self.device_profiles.get(cip, "")
                prof = self.family_profiles.get(prof_name) if prof_name else None
                if prof and prof.get("study_mode"):
                    return True
        return False

    def _start_dns_listener(self):
        # Always run backup UDP listener on 5354 so local PC link never drops during port 53 transitions
        t_backup = threading.Thread(target=self._dns_backup_loop, daemon=True)
        t_backup.start()
        t_tcp_backup = threading.Thread(target=self._dns_tcp_loop, args=("0.0.0.0", 5354), daemon=True)
        t_tcp_backup.start()
        t = threading.Thread(target=self._dns_server_loop, daemon=True)
        t.start()

    def _dns_tcp_loop(self, bind_ip: str, bind_port: int, stop_event: threading.Event = None):
        """Handle DNS-over-TCP (RFC 1035 2-byte length prefix) so clients falling back to TCP cannot bypass parental rules."""
        srv = None
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((bind_ip, bind_port))
            srv.listen(32)
            srv.settimeout(2.0)
            while not (stop_event and stop_event.is_set()):
                try:
                    conn, client_addr = srv.accept()
                    self.dns_pool.submit(self._handle_dns_tcp_client, conn, client_addr)
                except socket.timeout:
                    continue
                except OSError:
                    if stop_event and stop_event.is_set():
                        break
                    time.sleep(1.0)
        except OSError:
            pass
        finally:
            if srv is not None:
                try:
                    srv.close()
                except OSError:
                    pass

    def _handle_dns_tcp_client(self, conn: socket.socket, client_addr: tuple):
        try:
            conn.settimeout(2.5)
            hdr = conn.recv(2)
            if len(hdr) < 2:
                return
            msg_len = struct.unpack("!H", hdr)[0]
            data = b""
            while len(data) < msg_len:
                chunk = conn.recv(msg_len - len(data))
                if not chunk:
                    break
                data += chunk
            if not data:
                return
            reply = self._process_dns_query_bytes(data, client_addr[0])
            if reply:
                conn.sendall(struct.pack("!H", len(reply)) + reply)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _dns_backup_loop(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", 5354))
            while True:
                try:
                    data, client_addr = sock.recvfrom(2048)
                    self.dns_pool.submit(self._handle_dns_Packet, sock, data, client_addr)
                except OSError:
                    time.sleep(1.0)
        except OSError:
            pass

    @staticmethod
    def _parse_dns_question(packet: bytes) -> tuple:
        if len(packet) < 13:
            return "", 0, 12
        idx = 12
        labels = []
        while idx < len(packet):
            length = packet[idx]
            if length == 0:
                idx += 1
                break
            if (length & 0xC0) == 0xC0:
                idx += 2
                break
            idx += 1
            if idx + length > len(packet):
                return "", 0, len(packet)
            labels.append(packet[idx : idx + length].decode("ascii", errors="ignore"))
            idx += length
        qtype = 1
        if idx + 4 <= len(packet):
            qtype = struct.unpack("!H", packet[idx : idx + 2])[0]
            idx += 4
        return ".".join(labels).lower(), qtype, idx

    @classmethod
    def _parse_dns_qname(cls, packet: bytes) -> str:
        qname, _, _ = cls._parse_dns_question(packet)
        return qname

    @classmethod
    def _build_blocked_dns_response(cls, query: bytes) -> bytes:
        """Return 0.0.0.0 (A), :: (AAAA), or empty NOERROR (other types like HTTPS/SVCB) with short TTL (10s) so clients with a secondary fallback DNS do not bypass the block."""
        if len(query) < 12:
            return b""
        _, qtype, q_end = cls._parse_dns_question(query)
        tid = query[:2]
        question_section = query[12:q_end]
        if qtype == 1:  # A -> 0.0.0.0 (TTL 10s)
            answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x0a\x00\x04\x00\x00\x00\x00"
            return tid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question_section + answer
        if qtype == 28:  # AAAA -> :: (TTL 10s)
            answer = b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x0a\x00\x10" + (b"\x00" * 16)
            return tid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question_section + answer
        # Other RR types (HTTPS/65, SVCB/64, etc.) -> NOERROR NODATA
        return tid + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + question_section

    @classmethod
    def _build_nxdomain_response(cls, query: bytes) -> bytes:
        if len(query) < 12:
            return b""
        _, _, q_end = cls._parse_dns_question(query)
        # Transaction ID + standard response flags with RCODE=3 (NXDOMAIN), QDCOUNT=1, AN/NS/AR=0
        tid = query[:2]
        flags = b"\x81\x83"
        counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"
        return tid + flags + counts + query[12:q_end]

    @classmethod
    def _build_a_record_response(cls, query: bytes, ipv4_str: str) -> bytes:
        _, qtype, q_end = cls._parse_dns_question(query)
        tid = query[:2]
        question_section = query[12:q_end]
        if qtype == 28:  # AAAA query: return empty NOERROR so client uses the IPv4 SafeSearch VIP
            return tid + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + question_section
        if qtype != 1:
            return b""
        ip_bytes = socket.inet_aton(ipv4_str)
        # Name pointer 0xC00C, Type A (1), Class IN (1), TTL 15s, RDLENGTH 4
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x0f\x00\x04" + ip_bytes
        return tid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question_section + answer

    @staticmethod
    def _skip_dns_name(packet: bytes, idx: int) -> int:
        while idx < len(packet):
            length = packet[idx]
            if length == 0:
                return idx + 1
            if (length & 0xC0) == 0xC0:
                return idx + 2
            idx += 1 + length
        return len(packet)

    def _extract_and_clamp_dns_response(self, domain: str, packet: bytes, max_ttl: int = 20) -> bytes:
        """Record A/AAAA IPs resolved for `domain` and clamp record TTLs so clients re-validate DNS frequently."""
        if len(packet) < 12:
            return packet
        try:
            qdcount, ancount, nscount, arcount = struct.unpack("!HHHH", packet[4:12])
            if ancount == 0:
                return packet
            buf = bytearray(packet)
            idx = 12
            for _ in range(qdcount):
                idx = self._skip_dns_name(packet, idx)
                idx += 4
            resolved_v4_v6 = []
            total_rrs = ancount + nscount + arcount
            for rr_i in range(total_rrs):
                idx = self._skip_dns_name(packet, idx)
                if idx + 10 > len(packet):
                    break
                rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", packet[idx : idx + 10])
                if ttl > max_ttl and rtype in (1, 5, 28, 65):
                    struct.pack_into("!I", buf, idx + 4, max_ttl)
                rdata_start = idx + 10
                rdata_end = rdata_start + rdlen
                if rdata_end > len(packet):
                    break
                if rr_i < ancount and rclass == 1:
                    if rtype == 1 and rdlen == 4:
                        ip_s = socket.inet_ntoa(packet[rdata_start:rdata_end])
                        resolved_v4_v6.append(ip_s)
                    elif rtype == 28 and rdlen == 16:
                        ip_s = socket.inet_ntop(socket.AF_INET6, packet[rdata_start:rdata_end])
                        resolved_v4_v6.append(ip_s)
                idx = rdata_end
            if domain and resolved_v4_v6:
                d_clean = domain.lower().strip(".")
                with self.lock:
                    ip_set = self.domain_ip_map[d_clean]
                    for ip_s in resolved_v4_v6:
                        ip_set.add(ip_s)
                        self.ip_domain_map[ip_s] = d_clean
                    if len(ip_set) > 48:
                        self.domain_ip_map[d_clean] = set(list(ip_set)[-48:])
                    if len(self.ip_domain_map) > 4096:
                        # Keep most recent 2048 entries
                        keys = list(self.ip_domain_map.keys())[-2048:]
                        self.ip_domain_map = {k: self.ip_domain_map[k] for k in keys}
            return bytes(buf)
        except Exception:
            return packet

    def get_ips_for_domains(self, domains) -> set:
        """Return all known resolved IPs matching any domain or suffix in `domains`."""
        if not domains:
            return set()
        dom_set = {d.lower().strip(".") for d in domains if d}
        matched_ips = set()
        with self.lock:
            items = list(self.domain_ip_map.items())
        for qdom, ips in items:
            if self._domain_matches_set(qdom, dom_set):
                matched_ips.update(ips)
        return matched_ips

    def _get_safesearch_vip(self, domain: str, client_ip: str = "") -> str:
        d = domain.lower().strip(".")
        if not d:
            return ""
        aliases = self._get_client_ip_aliases(client_ip) if client_ip else []
        with self.lock:
            enabled = self.safesearch_mode or any(self.device_safesearch.get(cip, False) for cip in aliases)
        if not enabled:
            return ""
        if d in ("www.google.com", "google.com", "www.google.pt", "google.pt", "www.google.co.uk", "www.google.es"):
            return self.SAFESEARCH_VIPS["google"]
        if d in ("www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com"):
            return self.SAFESEARCH_VIPS["youtube"]
        if d in ("www.bing.com", "bing.com"):
            return self.SAFESEARCH_VIPS["bing"]
        if d in ("duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com"):
            return self.SAFESEARCH_VIPS["duckduckgo"]
        return ""

    def is_domain_blocked(self, domain: str, client_ip: str = "") -> bool:
        d = domain.lower().strip(".")
        if not d:
            return False
        # Do not block local router or local LAN lookups
        if d.endswith(".in-addr.arpa") or d.endswith(".local") or "." not in d:
            return False

        # Check active Temporary Timed Unblocks (e.g. "Allow for 30m / 1h") and prune expired timed blocks
        now_ts = time.time()
        with self.lock:
            for (tb_dom, tb_ip), exp_ts in list(self.timed_blocks.items()):
                if 0 < exp_ts <= now_ts:
                    del self.timed_blocks[(tb_dom, tb_ip)]
                    if tb_ip:
                        self.device_blocked_domains[tb_ip].discard(tb_dom)
                    else:
                        self.blocked_domains.discard(tb_dom)
            for (tu_dom, tu_ip), exp_ts in list(self.temp_unblocks.items()):
                is_paused_tu = (tu_dom, tu_ip) in self.temp_unblocks_paused
                if not is_paused_tu and exp_ts <= now_ts:
                    del self.temp_unblocks[(tu_dom, tu_ip)]
                    continue
                if (not tu_ip or tu_ip == client_ip) and (d == tu_dom or d.endswith("." + tu_dom)):
                    return False

        if self.is_internet_paused(client_ip):
            return True

        # Check Study-Only Whitelist Mode
        if self.is_study_mode_active(client_ip):
            if d.endswith(".edu") or d.endswith(".gov") or d.endswith(".ac.uk"):
                return False
            with self.lock:
                if self._domain_matches_set(d, self.STUDY_WHITELIST_DEFAULT) or self._domain_matches_set(d, self.custom_whitelist):
                    return False
            return True

        # Check Screen-Time Quota Exceeded (blocks homework/entertainment domains once daily quota is reached)
        st_status = self.get_device_screen_time_status(client_ip)
        screen_limit_exceeded = st_status["exceeded"]
        hw_active = self.is_homework_active(client_ip)
        aliases = self._get_client_ip_aliases(client_ip) if client_ip else []

        with self.lock:
            dev_rules = set()
            dev_fs = False
            dev_ss = False
            for cip in aliases:
                dev_rules.update(self.device_blocked_domains.get(cip, set()))
                if self.device_family_safe.get(cip, False):
                    dev_fs = True
                if self.device_safesearch.get(cip, False):
                    dev_ss = True
            has_any_rules = bool(
                self.blocked_domains
                or dev_rules
                or self.family_safe_mode
                or dev_fs
                or self.safesearch_mode
                or dev_ss
                or hw_active
                or self.block_vpn_doh
                or screen_limit_exceeded
            )
            # Block Mozilla DoH canary domain when rules are active so Firefox respects Parental Control DNS
            if has_any_rules and d == "use-application-dns.net":
                return True
            if self.block_vpn_doh and self._domain_matches_set(d, self.VPN_DOH_BYPASS_DOMAINS):
                return True
            if self._domain_matches_set(d, self.blocked_domains):
                return True
            if dev_rules and self._domain_matches_set(d, dev_rules):
                return True
            if self.adblock_mode and self._domain_matches_set(d, self.ADBLOCK_DOMAINS):
                return True
            if (hw_active or screen_limit_exceeded) and self._domain_matches_set(d, self._homework_domains):
                return True
        return False

    def _dns_server_loop(self):
        tcp_53_started_for_ip = None
        tcp_53_stop_event = None
        while True:
            local_ip = self.local_ip_getter() or "0.0.0.0"
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            bound_port = None

            # Try binding port 53 on LAN IP first; if unprivileged port start is >53, bind 5354 and report status
            for candidate_ip, candidate_port in [(local_ip, 53), ("0.0.0.0", 5354)]:
                try:
                    sock.bind((candidate_ip, candidate_port))
                    bound_port = candidate_port
                    if candidate_port == 53 and tcp_53_started_for_ip != candidate_ip:
                        if tcp_53_stop_event is not None:
                            tcp_53_stop_event.set()
                        tcp_53_started_for_ip = candidate_ip
                        tcp_53_stop_event = threading.Event()
                        threading.Thread(
                            target=self._dns_tcp_loop,
                            args=(candidate_ip, 53, tcp_53_stop_event),
                            daemon=True,
                        ).start()
                    break
                except OSError as e:
                    if candidate_port == 53:
                        self.dns_error = str(e)

            with self.lock:
                self.dns_port = bound_port
                self.dns_active = bound_port == 53

            if not bound_port:
                sock.close()
                time.sleep(5.0)
                continue

            sock.settimeout(2.0)
            last_ip_check = time.time()
            while True:
                # Check if LAN IP changed in background without blocking the DNS socket receive loop
                if time.time() - last_ip_check > 15.0:
                    last_ip_check = time.time()
                    threading.Thread(target=self.lan_scanner._detect_network_info, daemon=True).start()
                    current_ip = self.local_ip_getter() or "0.0.0.0"
                    if bound_port == 53 and current_ip != local_ip and current_ip != "0.0.0.0":
                        sock.close()
                        break

                # If we only bound 5354 earlier, check periodically if port 53 permission was unlocked
                if bound_port != 53:
                    try:
                        with open("/proc/sys/net/ipv4/ip_unprivileged_port_start", "r") as f:
                            if int(f.read().strip()) <= 53:
                                sock.close()
                                break
                    except Exception:
                        pass

                try:
                    data, client_addr = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break

                self.dns_pool.submit(self._handle_dns_Packet, sock, data, client_addr)

    def _process_dns_query_bytes(self, data: bytes, raw_client_ip: str) -> bytes:
        client_ip = raw_client_ip
        if client_ip.startswith("127.") or client_ip == "::1":
            client_ip = self.local_ip_getter() or "192.168.50.111"
        domain = self._parse_dns_qname(data)
        now = time.time()

        blocked = False
        if domain:
            blocked = self.is_domain_blocked(domain, client_ip=client_ip)
            if not any(domain.endswith(suf) for suf in self.NOISE_SUFFIXES):
                self._record_query(now, client_ip, domain, blocked)

        if blocked:
            return self._build_blocked_dns_response(data)

        # Check Enforced SafeSearch VIP rewrite (Google, YouTube Restricted, Bing Strict, DuckDuckGo Safe)
        vip = self._get_safesearch_vip(domain, client_ip=client_ip)
        if vip:
            vip_resp = self._build_a_record_response(data, vip)
            if vip_resp:
                return vip_resp

        # Forward local LAN reverse-DNS or local router queries to the router (192.168.50.1),
        # and public internet queries to Cloudflare 1.1.1.3 (Family Safe) or 1.1.1.1
        gateway_ip = self.lan_scanner.gateway_ip or "192.168.50.1"
        client_aliases = self._get_client_ip_aliases(client_ip)
        with self.lock:
            dev_fs = self.device_family_safe.get(client_ip, False) or any(
                self.device_family_safe.get(mip, False) for mip in client_aliases
            )
            use_family_dns = self.family_safe_mode or dev_fs
        if domain.endswith(".in-addr.arpa") or domain.endswith(".local") or "." not in domain:
            upstream_ip = gateway_ip
        else:
            upstream_ip = "1.1.1.3" if use_family_dns else "1.1.1.1"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
                up_sock.settimeout(2.5)
                up_sock.sendto(data, (upstream_ip, 53))
                reply, _ = up_sock.recvfrom(4096)
                return self._extract_and_clamp_dns_response(domain, reply, max_ttl=20)
        except OSError:
            return b""

    def _handle_dns_Packet(self, server_sock: socket.socket, data: bytes, client_addr: tuple):
        reply = self._process_dns_query_bytes(data, client_addr[0])
        if reply:
            try:
                server_sock.sendto(reply, client_addr)
            except OSError:
                pass

    def _link_local_pc_dns(self, local_ip: str, port: int):
        if not self.lan_scanner.local_iface:
            self.lan_scanner._detect_network_info()
        iface = self.lan_scanner.local_iface
        if not iface or not local_ip or local_ip == "0.0.0.0":
            return
        target = f"{local_ip}:{port}" if port != 53 else local_ip
        cmd = ["resolvectl", "dns", iface, target, "1.1.1.1"]
        gw = getattr(self.lan_scanner, "gateway_ip", "") or ""
        if gw and gw != local_ip:
            cmd.append(gw)
        try:
            res = subprocess.run(
                cmd,
                timeout=3.0,
                check=False,
                capture_output=True,
            )
            subprocess.run(["resolvectl", "flush-caches"], timeout=2.0, check=False, capture_output=True)
            with self.lock:
                self.local_pc_linked = res.returncode == 0
        except Exception:
            pass

    @staticmethod
    def _flush_os_dns_cache():
        try:
            subprocess.run(["resolvectl", "flush-caches"], timeout=1.5, check=False, capture_output=True)
        except Exception:
            pass

    def get_status(self, client_ip: str = "") -> dict:
        now = time.time()
        with self.lock:
            cached = self._status_cache.get(client_ip)
            if cached and (now - cached[0]) < 3.0:
                return cached[1]
        res = self._build_status(client_ip, now)
        with self.lock:
            self._status_cache[client_ip] = (now, res)
        return res

    def _record_query(self, ts: float, client_ip: str, domain: str, blocked: bool):
        today_str = datetime.date.today().isoformat()
        cur_epoch_min = int(ts // 60)
        new_minute_tick = False
        matched_safety = None
        dom_low = domain.lower()

        with self.lock:
            # 1. Screen-time minute tracking for entertainment/social/game presets or active web browsing
            is_entertainment = self._domain_matches_set(dom_low, self._homework_domains)
            st_paused_here = self.device_screen_time_paused.get(client_ip, False) or self.screen_time_paused
            if not blocked and is_entertainment and not st_paused_here:
                last_min = self._last_screen_tick.get((today_str, client_ip), 0)
                if cur_epoch_min > last_min:
                    self._last_screen_tick[(today_str, client_ip)] = cur_epoch_min
                    self.screen_time_today[(today_str, client_ip)] += 1
                    self.pending_screen_ticks[(today_str, client_ip)] = cur_epoch_min

            # 2. Safety Watchlist keyword alerts
            for cat_label, kw_tuple in self.SAFETY_DEFAULT_KEYWORDS:
                for kw in kw_tuple:
                    if kw in dom_low:
                        matched_safety = (kw, cat_label)
                        break
                if matched_safety:
                    break
            if not matched_safety:
                for c_kw in self.custom_watch_keywords:
                    if c_kw and c_kw in dom_low:
                        matched_safety = (c_kw, "custom_watchlist")
                        break

            if matched_safety:
                last_al = self._last_safety_alert_ts.get((client_ip, matched_safety[0]), 0.0)
                if (ts - last_al) >= 120.0:
                    self._last_safety_alert_ts[(client_ip, matched_safety[0])] = ts
                else:
                    matched_safety = None

            # Deduplicate identical query from same IP within 3 seconds
            recent_list = self.recent_by_ip[client_ip]
            if recent_list and recent_list[0]["domain"] == domain and (ts - recent_list[0]["timestamp"]) < 3.0:
                pass
            else:
                item = {"timestamp": ts, "client_ip": client_ip, "domain": domain, "blocked": blocked}
                recent_list.appendleft(item)
                self.recent_global.appendleft(item)
                self.pending_dns_logs.append((ts, client_ip, domain, 1 if blocked else 0))

        if len(self.pending_dns_logs) >= 40 or blocked:
            self._flush_pending_dns_logs()

        if matched_safety:
            try:
                with _db_connect(self.db_path) as conn:
                    conn.execute(
                        "INSERT INTO safety_alerts (timestamp, client_ip, domain, matched_keyword, category) VALUES (?, ?, ?, ?, ?)",
                        (ts, client_ip, domain, matched_safety[0], matched_safety[1]),
                    )
            except sqlite3.Error:
                pass
            try:
                subprocess.Popen(
                    [
                        "notify-send",
                        "-a",
                        "NetWatch",
                        f"⚠️ Parental Safety Watchlist ({matched_safety[1]})",
                        f"Device {client_ip} accessed '{domain}' (matched '{matched_safety[0]}')",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except Exception:
                pass
            self._send_webhook_notification(
                f"⚠️ Parental Safety Watchlist ({matched_safety[1]})",
                f"Device {client_ip} accessed '{domain}' (matched keyword '{matched_safety[0]}')",
            )

    def add_blocked_domain(self, domain_or_preset: str, target_ip: str = "", minutes: int = 0):
        key = domain_or_preset.lower().strip()
        if not key:
            return
        if "://" in key:
            key = urllib.parse.urlparse(key).netloc or key
        key = key.split("/")[0].strip(".")
        if key.startswith("www."):
            key = key[4:]

        for p_name, p_doms in self.PRESET_SERVICES.items():
            if key == p_name or key in p_doms:
                to_add = p_doms
                break
        else:
            to_add = [key]

        now = time.time()
        exp_ts = (now + int(minutes) * 60.0) if (minutes and int(minutes) > 0) else 0.0
        if target_ip:
            with self.lock:
                for d in to_add:
                    self.device_blocked_domains[target_ip].add(d)
                    if exp_ts > 0:
                        self.timed_blocks[(d, target_ip)] = exp_ts
                    else:
                        self.timed_blocks.pop((d, target_ip), None)
                    self.temp_unblocks.pop((d, target_ip), None)
            try:
                with _db_connect(self.db_path) as conn:
                    conn.executemany(
                        "INSERT OR REPLACE INTO device_parental_rules (client_ip, domain, created_at, expires_at) VALUES (?, ?, ?, ?)",
                        [(target_ip, d, now, exp_ts) for d in to_add],
                    )
                    conn.executemany(
                        "DELETE FROM temp_unblocks WHERE domain = ? AND client_ip = ?",
                        [(d, target_ip) for d in to_add],
                    )
            except sqlite3.Error:
                pass
        else:
            with self.lock:
                for d in to_add:
                    self.blocked_domains.add(d)
                    if exp_ts > 0:
                        self.timed_blocks[(d, "")] = exp_ts
                    else:
                        self.timed_blocks.pop((d, ""), None)
                    self.temp_unblocks.pop((d, ""), None)
            try:
                with _db_connect(self.db_path) as conn:
                    conn.executemany(
                        "INSERT OR REPLACE INTO parental_rules (domain, created_at, expires_at) VALUES (?, ?, ?)",
                        [(d, now, exp_ts) for d in to_add],
                    )
                    conn.executemany(
                        "DELETE FROM temp_unblocks WHERE domain = ? AND client_ip = ''",
                        [(d,) for d in to_add],
                    )
            except sqlite3.Error:
                pass
        self._flush_os_dns_cache()
        if self.scanner_ref:
            threading.Thread(
                target=self.scanner_ref.kill_connections_matching,
                kwargs={"domain_suffixes": to_add, "target_ip": target_ip},
                daemon=True,
            ).start()

    def remove_blocked_domain(self, domain_or_preset: str, target_ip: str = ""):
        key = domain_or_preset.lower().strip()
        if "://" in key:
            key = urllib.parse.urlparse(key).netloc or key
        key = key.split("/")[0].strip(".")
        if key.startswith("www."):
            key = key[4:]
        for p_name, p_doms in self.PRESET_SERVICES.items():
            if key == p_name or key in p_doms:
                to_remove = p_doms
                break
        else:
            to_remove = [key]

        if target_ip:
            with self.lock:
                for d in to_remove:
                    self.device_blocked_domains[target_ip].discard(d)
                    self.timed_blocks.pop((d, target_ip), None)
                    self.temp_unblocks.pop((d, target_ip), None)
            try:
                with _db_connect(self.db_path) as conn:
                    conn.executemany(
                        "DELETE FROM device_parental_rules WHERE client_ip = ? AND domain = ?",
                        [(target_ip, d) for d in to_remove],
                    )
                    conn.executemany(
                        "DELETE FROM temp_unblocks WHERE domain = ? AND client_ip = ?",
                        [(d, target_ip) for d in to_remove],
                    )
            except sqlite3.Error:
                pass
        else:
            with self.lock:
                for d in to_remove:
                    self.blocked_domains.discard(d)
                    self.timed_blocks.pop((d, ""), None)
                    self.temp_unblocks.pop((d, ""), None)
            try:
                with _db_connect(self.db_path) as conn:
                    conn.executemany("DELETE FROM parental_rules WHERE domain = ?", [(d,) for d in to_remove])
                    conn.executemany("DELETE FROM temp_unblocks WHERE domain = ? AND client_ip = ''", [(d,) for d in to_remove])
            except sqlite3.Error:
                pass
        self._flush_os_dns_cache()

    def set_family_safe(self, enabled: bool, target_ip: str = ""):
        if target_ip:
            with self.lock:
                self.device_family_safe[target_ip] = bool(enabled)
            self._save_device_settings(target_ip)
        else:
            with self.lock:
                self.family_safe_mode = bool(enabled)
            self._save_global_setting("family_safe_mode", "1" if enabled else "0")
        self._flush_os_dns_cache()

    def set_safesearch(self, enabled: bool, target_ip: str = ""):
        if target_ip:
            with self.lock:
                self.device_safesearch[target_ip] = bool(enabled)
            self._save_device_settings(target_ip)
        else:
            with self.lock:
                self.safesearch_mode = bool(enabled)
            self._save_global_setting("safesearch_mode", "1" if enabled else "0")
        self._flush_os_dns_cache()

    def set_adblock(self, enabled: bool):
        with self.lock:
            self.adblock_mode = bool(enabled)
        self._save_global_setting("adblock_mode", "1" if enabled else "0")
        self._flush_os_dns_cache()

    def set_block_vpn_doh(self, enabled: bool):
        with self.lock:
            self.block_vpn_doh = bool(enabled)
        self._save_global_setting("block_vpn_doh", "1" if enabled else "0")
        self._flush_os_dns_cache()
        if enabled and self.scanner_ref:
            threading.Thread(
                target=self.scanner_ref.kill_connections_matching,
                kwargs={"domain_suffixes": self.VPN_DOH_BYPASS_DOMAINS},
                daemon=True,
            ).start()

    def set_study_mode(self, enabled: bool, target_ip: str = ""):
        if target_ip:
            with self.lock:
                self.device_study_mode[target_ip] = bool(enabled)
            self._save_device_settings(target_ip)
        else:
            with self.lock:
                self.study_mode = bool(enabled)
            self._save_global_setting("study_mode", "1" if enabled else "0")
        self._flush_os_dns_cache()
        if enabled and self.scanner_ref:
            threading.Thread(
                target=self.scanner_ref.kill_connections_matching,
                kwargs={"kill_all_internet": not bool(target_ip), "target_ip": target_ip},
                daemon=True,
            ).start()

    def modify_whitelist(self, domain: str, add: bool = True):
        clean = domain.lower().strip().split("/")[0].strip(".")
        if clean.startswith("www."):
            clean = clean[4:]
        if not clean:
            return
        with self.lock:
            if add:
                self.custom_whitelist.add(clean)
            else:
                self.custom_whitelist.discard(clean)
            payload = json.dumps(sorted(list(self.custom_whitelist)))
        self._save_global_setting("custom_whitelist", payload)

    def modify_watch_keyword(self, keyword: str, add: bool = True):
        clean = keyword.lower().strip()
        if not clean:
            return
        with self.lock:
            if add:
                self.custom_watch_keywords.add(clean)
            else:
                self.custom_watch_keywords.discard(clean)
            payload = json.dumps(sorted(list(self.custom_watch_keywords)))
        self._save_global_setting("custom_watch_keywords", payload)

    def set_screen_time_limit(self, limit_mins: int, target_ip: str = ""):
        val = max(0, int(limit_mins))
        if target_ip:
            with self.lock:
                self.device_daily_limit_mins[target_ip] = val
            self._save_device_settings(target_ip)
        else:
            with self.lock:
                self.daily_limit_mins = val
            self._save_global_setting("daily_limit_mins", str(val))

    def add_bonus_screen_time(self, add_mins: int, target_ip: str = ""):
        today_str = datetime.date.today().isoformat()
        if target_ip:
            with self.lock:
                b_date, cur = self.device_bonus_mins.get(target_ip, (today_str, 0))
                if b_date != today_str:
                    cur = 0
                new_val = max(0, cur + int(add_mins)) if add_mins != 0 else 0
                self.device_bonus_mins[target_ip] = (today_str, new_val)
            self._save_device_settings(target_ip)
        else:
            with self.lock:
                if self.bonus_date != today_str:
                    self.bonus_mins_today = 0
                    self.bonus_date = today_str
                self.bonus_mins_today = max(0, self.bonus_mins_today + int(add_mins)) if add_mins != 0 else 0
                val = self.bonus_mins_today
            self._save_global_setting("bonus_date", today_str)
            self._save_global_setting("bonus_mins_today", str(val))

    def reset_screen_time_today(self, target_ip: str = ""):
        today_str = datetime.date.today().isoformat()
        cur_epoch_min = int(time.time() // 60)
        if target_ip:
            with self.lock:
                self.screen_time_today[(today_str, target_ip)] = 0
                self._last_screen_tick[(today_str, target_ip)] = cur_epoch_min
                self.pending_screen_ticks.pop((today_str, target_ip), None)
                self.device_bonus_mins[target_ip] = (today_str, 0)
            self._save_device_settings(target_ip)
            try:
                with _db_connect(self.db_path) as conn:
                    conn.execute(
                        "DELETE FROM screen_time_usage WHERE date_str = ? AND client_ip = ?",
                        (today_str, target_ip),
                    )
            except sqlite3.Error:
                pass
        else:
            with self.lock:
                for k in list(self.screen_time_today.keys()):
                    if k[0] == today_str:
                        self.screen_time_today[k] = 0
                self.bonus_mins_today = 0
            self._save_global_setting("bonus_mins_today", "0")
            try:
                with _db_connect(self.db_path) as conn:
                    conn.execute("DELETE FROM screen_time_usage WHERE date_str = ?", (today_str,))
            except sqlite3.Error:
                pass
        self._flush_os_dns_cache()

    def assign_device_profile(self, client_ip: str, profile_name: str):
        clean_p = (profile_name or "").strip()[:40]
        if not client_ip:
            return
        with self.lock:
            if clean_p:
                self.device_profiles[client_ip] = clean_p
                if clean_p not in self.family_profiles:
                    self.family_profiles[clean_p] = {
                        "profile_name": clean_p,
                        "daily_limit_mins": 60,
                        "bonus_mins_today": 0,
                        "bonus_date": datetime.date.today().isoformat(),
                        "study_mode": False,
                        "paused_until": 0.0,
                        "bedtime_enabled": False,
                        "bedtime_start": "22:00",
                        "bedtime_end": "07:00",
                        "bedtime_weekend_start": "23:30",
                        "bedtime_weekend_end": "08:30",
                        "homework_enabled": False,
                        "homework_start": "15:00",
                        "homework_end": "17:30",
                    }
            else:
                self.device_profiles.pop(client_ip, None)
        self._save_device_settings(client_ip)
        if clean_p:
            self._save_family_profile(clean_p)

    def _save_family_profile(self, profile_name: str):
        with self.lock:
            p = self.family_profiles.get(profile_name)
            if not p:
                return
            p_copy = dict(p)
        try:
            with _db_connect(self.db_path) as conn:
                conn.execute(
                    """INSERT OR REPLACE INTO family_profiles
                       (profile_name, daily_limit_mins, bonus_mins_today, bonus_date,
                        study_mode, paused_until, bedtime_enabled, bedtime_start, bedtime_end,
                        bedtime_weekend_start, bedtime_weekend_end,
                        homework_enabled, homework_start, homework_end)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        profile_name,
                        int(p_copy.get("daily_limit_mins", 0)),
                        int(p_copy.get("bonus_mins_today", 0)),
                        p_copy.get("bonus_date", ""),
                        1 if p_copy.get("study_mode") else 0,
                        float(p_copy.get("paused_until", 0.0)),
                        1 if p_copy.get("bedtime_enabled") else 0,
                        p_copy.get("bedtime_start", "22:00"),
                        p_copy.get("bedtime_end", "07:00"),
                        p_copy.get("bedtime_weekend_start", "23:30"),
                        p_copy.get("bedtime_weekend_end", "08:30"),
                        1 if p_copy.get("homework_enabled") else 0,
                        p_copy.get("homework_start", "15:00"),
                        p_copy.get("homework_end", "17:30"),
                    ),
                )
        except sqlite3.Error:
            pass

    def update_family_profile(self, profile_name: str, action: str, **kwargs):
        clean_p = (profile_name or "").strip()
        if not clean_p:
            return
        today_str = datetime.date.today().isoformat()
        with self.lock:
            if clean_p not in self.family_profiles:
                self.family_profiles[clean_p] = {
                    "profile_name": clean_p,
                    "daily_limit_mins": 60,
                    "bonus_mins_today": 0,
                    "bonus_date": today_str,
                    "study_mode": False,
                    "paused_until": 0.0,
                    "bedtime_enabled": False,
                    "bedtime_start": "22:00",
                    "bedtime_end": "07:00",
                    "bedtime_weekend_start": "23:30",
                    "bedtime_weekend_end": "08:30",
                    "homework_enabled": False,
                    "homework_start": "15:00",
                    "homework_end": "17:30",
                }
            prof = self.family_profiles[clean_p]
            if action == "delete":
                del self.family_profiles[clean_p]
                for cip, pn in list(self.device_profiles.items()):
                    if pn == clean_p:
                        del self.device_profiles[cip]
            elif action == "pause":
                mins = int(kwargs.get("minutes", 0))
                prof["paused_until"] = 0.0 if mins <= 0 else (time.time() + 86400 * 365 if mins >= 99999 else time.time() + mins * 60.0)
                member_ips = [ip for ip, pn in self.device_profiles.items() if pn == clean_p]
            elif action == "study_mode":
                prof["study_mode"] = bool(kwargs.get("enabled", False))
                member_ips = [ip for ip, pn in self.device_profiles.items() if pn == clean_p]
            elif action == "limit":
                prof["daily_limit_mins"] = max(0, int(kwargs.get("limit_mins", 60)))
                member_ips = []
            elif action == "bonus":
                if prof.get("bonus_date") != today_str:
                    prof["bonus_mins_today"] = 0
                prof["bonus_mins_today"] = max(0, prof.get("bonus_mins_today", 0) + int(kwargs.get("add_mins", 15)))
                prof["bonus_date"] = today_str
                member_ips = []
            else:
                member_ips = []
        if action == "delete":
            try:
                with _db_connect(self.db_path, timeout=15.0) as conn:
                    conn.execute("DELETE FROM family_profiles WHERE profile_name = ?", (clean_p,))
                    conn.execute("UPDATE device_parental_settings SET profile_name = '' WHERE profile_name = ?", (clean_p,))
            except sqlite3.Error:
                pass
            return
        self._save_family_profile(clean_p)
        self._flush_os_dns_cache()
        if self.scanner_ref and member_ips:
            if (action == "pause" and int(kwargs.get("minutes", 0)) > 0) or (action == "study_mode" and kwargs.get("enabled")):
                for mip in member_ips:
                    threading.Thread(
                        target=self.scanner_ref.kill_connections_matching,
                        kwargs={"target_ip": mip},
                        daemon=True,
                    ).start()

    def create_unlock_request(self, client_ip: str, domain: str, device_name: str = "", reason: str = "") -> dict:
        clean_dom = (domain or "").lower().strip().split("/")[0].strip(".")
        if clean_dom.startswith("www."):
            clean_dom = clean_dom[4:]
        if not clean_dom:
            return {"ok": False, "error": "Domain required"}
        now = time.time()
        dev_label = (device_name or client_ip or "Family Device").strip()[:50]
        clean_reason = (reason or "Requested access via Blocked Landing Page").strip()[:140]
        try:
            with _db_connect(self.db_path) as conn:
                conn.execute(
                    "INSERT INTO unlock_requests (timestamp, client_ip, device_name, domain, reason, status) VALUES (?, ?, ?, ?, ?, 'pending')",
                    (now, client_ip, dev_label, clean_dom, clean_reason),
                )
        except sqlite3.Error:
            pass
        try:
            subprocess.Popen(
                [
                    "notify-send",
                    "-a",
                    "NetWatch",
                    f"🙋 Unlock Request from {dev_label}",
                    f"Asking to unlock '{clean_dom}': {clean_reason}",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass
        self._send_webhook_notification(
            f"🙋 NetWatch Unlock Request ({dev_label})",
            f"Device {dev_label} ({client_ip}) is asking to unlock '{clean_dom}' — Reason: {clean_reason}",
        )
        self._invalidate_status_cache()
        return {"ok": True, "domain": clean_dom}

    def resolve_unlock_request(self, req_id: int, approve: bool, temp_minutes: int = 0):
        try:
            with _db_connect(self.db_path) as conn:
                cur = conn.execute("SELECT client_ip, domain FROM unlock_requests WHERE id = ?", (int(req_id),))
                row = cur.fetchone()
                if not row:
                    return
                cip, dom = row[0], row[1]
                new_status = "approved" if approve else "denied"
                conn.execute("UPDATE unlock_requests SET status = ? WHERE id = ?", (new_status, int(req_id)))
            if approve and dom:
                if temp_minutes > 0:
                    self.add_temp_unblock(dom, minutes=temp_minutes, target_ip=cip)
                else:
                    self.remove_blocked_domain(dom, target_ip=cip)
                    self.remove_blocked_domain(dom, target_ip="")
                    self.modify_whitelist(dom, add=True)
        except sqlite3.Error:
            pass

    def add_temp_unblock(self, domain_or_preset: str, minutes: int = 30, target_ip: str = "", ensure_blocked: bool = False):
        key = domain_or_preset.lower().strip()
        if "://" in key:
            key = urllib.parse.urlparse(key).netloc or key
        key = key.split("/")[0].strip(".")
        if key.startswith("www."):
            key = key[4:]
        if not key:
            return
        for p_name, p_doms in self.PRESET_SERVICES.items():
            if key == p_name or key in p_doms:
                doms = p_doms
                break
        else:
            doms = [key]
        now = time.time()
        exp_ts = now + max(1, int(minutes)) * 60.0
        with self.lock:
            for d in doms:
                self.temp_unblocks[(d, target_ip)] = exp_ts
                self.temp_unblocks_paused.pop((d, target_ip), None)
                if ensure_blocked:
                    if target_ip:
                        self.device_blocked_domains[target_ip].add(d)
                        self.timed_blocks.pop((d, target_ip), None)
                    else:
                        self.blocked_domains.add(d)
                        self.timed_blocks.pop((d, ""), None)
        try:
            with _db_connect(self.db_path) as conn:
                conn.executemany(
                    "INSERT OR REPLACE INTO temp_unblocks (domain, client_ip, expires_at, paused_rem_sec) VALUES (?, ?, ?, 0)",
                    [(d, target_ip, exp_ts) for d in doms],
                )
                if ensure_blocked:
                    if target_ip:
                        conn.executemany(
                            "INSERT OR REPLACE INTO device_parental_rules (client_ip, domain, created_at, expires_at) VALUES (?, ?, ?, 0)",
                            [(target_ip, d, now) for d in doms],
                        )
                    else:
                        conn.executemany(
                            "INSERT OR REPLACE INTO parental_rules (domain, created_at, expires_at) VALUES (?, ?, 0)",
                            [(d, now) for d in doms],
                        )
        except sqlite3.Error:
            pass
        self._flush_os_dns_cache()

    def set_screen_time_paused(self, paused: bool, target_ip: str = ""):
        if target_ip:
            with self.lock:
                self.device_screen_time_paused[target_ip] = bool(paused)
            self._save_device_settings(target_ip)
        else:
            with self.lock:
                self.screen_time_paused = bool(paused)
            self._save_global_setting("screen_time_paused", "1" if paused else "0")

    def toggle_pause_temp_unblock(self, domain_or_preset: str, paused: bool, target_ip: str = ""):
        key = domain_or_preset.lower().strip()
        if "://" in key:
            key = urllib.parse.urlparse(key).netloc or key
        key = key.split("/")[0].strip(".")
        if key.startswith("www."):
            key = key[4:]
        if not key:
            return
        for p_name, p_doms in self.PRESET_SERVICES.items():
            if key == p_name or key in p_doms:
                doms = p_doms
                break
        else:
            doms = [key]
        now = time.time()
        db_rows = []
        with self.lock:
            for d in doms:
                k = (d, target_ip)
                if k not in self.temp_unblocks:
                    continue
                if paused:
                    if k not in self.temp_unblocks_paused:
                        rem = max(1.0, self.temp_unblocks[k] - now)
                        self.temp_unblocks_paused[k] = rem
                        db_rows.append((d, target_ip, self.temp_unblocks[k], rem))
                else:
                    rem = self.temp_unblocks_paused.pop(k, 0.0)
                    if rem > 0:
                        new_exp = now + rem
                        self.temp_unblocks[k] = new_exp
                        db_rows.append((d, target_ip, new_exp, 0.0))
        if db_rows:
            try:
                with _db_connect(self.db_path) as conn:
                    conn.executemany(
                        "INSERT OR REPLACE INTO temp_unblocks (domain, client_ip, expires_at, paused_rem_sec) VALUES (?, ?, ?, ?)",
                        db_rows,
                    )
            except sqlite3.Error:
                pass
        self._flush_os_dns_cache()

    def set_webhook_url(self, url: str):
        clean = (url or "").strip()
        with self.lock:
            self.webhook_url = clean
        self._save_global_setting("webhook_url", clean)

    def _send_webhook_notification(self, title: str, message: str):
        with self.lock:
            url = self.webhook_url
        if not url:
            return

        def _worker():
            try:
                if "discord.com/api/webhooks" in url or "slack.com" in url:
                    payload = json.dumps({"content": f"**{title}**\n{message}", "text": f"*{title}*\n{message}"}).encode("utf-8")
                    headers = {"Content-Type": "application/json", "User-Agent": "NetWatch/2.0"}
                elif "api.telegram.org" in url:
                    payload = json.dumps({"text": f"{title}\n{message}"}).encode("utf-8")
                    headers = {"Content-Type": "application/json", "User-Agent": "NetWatch/2.0"}
                else:
                    # ntfy.sh or generic webhook
                    payload = f"{title}: {message}".encode("utf-8")
                    headers = {"Title": title, "User-Agent": "NetWatch/2.0"}
                req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
                urllib.request.urlopen(req, timeout=4.0).read()
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def generate_reward_code(self, reward_type: str = "bonus_time", minutes: int = 30, domain: str = "") -> dict:
        import random
        code = f"NW-{random.randint(100000, 999999)}"
        clean_dom = (domain or "").lower().strip().split("/")[0].strip(".")
        now = time.time()
        try:
            with _db_connect(self.db_path) as conn:
                conn.execute(
                    "INSERT INTO reward_codes (code, reward_type, minutes, domain, created_at, used) VALUES (?, ?, ?, ?, ?, 0)",
                    (code, reward_type, int(minutes), clean_dom, now),
                )
        except sqlite3.Error:
            pass
        return {"code": code, "reward_type": reward_type, "minutes": int(minutes), "domain": clean_dom}

    def redeem_reward_code(self, code: str, client_ip: str) -> dict:
        clean_code = (code or "").strip().upper()
        if not clean_code:
            return {"ok": False, "error": "Enter a reward code."}
        try:
            with _db_connect(self.db_path) as conn:
                cur = conn.execute(
                    "SELECT code, reward_type, minutes, domain, used FROM reward_codes WHERE UPPER(code) = ?",
                    (clean_code,),
                )
                row = cur.fetchone()
                if not row:
                    return {"ok": False, "error": "Invalid reward code."}
                if row[4]:
                    return {"ok": False, "error": "This reward code has already been redeemed."}
                r_type, mins, dom = row[1], int(row[2] or 30), row[3] or ""
                conn.execute(
                    "UPDATE reward_codes SET used = 1, used_by_ip = ?, used_at = ? WHERE code = ?",
                    (client_ip, time.time(), row[0]),
                )
        except sqlite3.Error as e:
            return {"ok": False, "error": str(e)}

        if r_type == "temp_unblock" and dom:
            self.add_temp_unblock(dom, minutes=mins, target_ip=client_ip)
            self.add_temp_unblock(dom, minutes=mins, target_ip="")
            msg = f"Unlocked {dom} for {mins} minutes!"
        else:
            self.add_bonus_screen_time(mins, target_ip=client_ip)
            self.add_bonus_screen_time(mins, target_ip="")
            self.set_pause_internet(0, target_ip=client_ip)
            with self.lock:
                prof_name = self.device_profiles.get(client_ip, "")
                prof = self.family_profiles.get(prof_name) if prof_name else None
                if prof and prof.get("paused_until", 0.0) > 0:
                    prof["paused_until"] = 0.0
            if prof_name:
                self._save_family_profile(prof_name)
            msg = f"Redeemed +{mins} minutes of Bonus Screen Time!"

        self._send_webhook_notification("🎁 Chore/Study Reward Redeemed", f"Device {client_ip} redeemed code {clean_code}: {msg}")
        self._invalidate_status_cache()
        return {"ok": True, "message": msg}

    def get_hourly_heatmap(self, client_ip: str = "") -> list:
        """Return 24-hour activity query counts (00..23) for today/last 24h."""
        since_ts = time.time() - 86400
        buckets = [0] * 24
        try:
            with _db_connect(self.db_path) as conn:
                if client_ip:
                    cur = conn.execute(
                        "SELECT timestamp FROM dns_query_log WHERE client_ip = ? AND timestamp >= ?",
                        (client_ip, since_ts),
                    )
                else:
                    cur = conn.execute("SELECT timestamp FROM dns_query_log WHERE timestamp >= ?", (since_ts,))
                for (ts,) in cur.fetchall():
                    hr = datetime.datetime.fromtimestamp(ts).hour
                    buckets[hr] += 1
        except sqlite3.Error:
            pass
        return [{"hour": h, "label": f"{h:02d}:00", "count": buckets[h]} for h in range(24)]

    def get_family_report_card(self) -> dict:
        since_7d = time.time() - 86400 * 7
        today_str = datetime.date.today().isoformat()
        week_ago_str = (datetime.date.today() - datetime.timedelta(days=7)).isoformat()
        top_domains = []
        top_blocked = []
        screen_time_by_device = []
        safety_count = 0
        threat_count = 0
        try:
            with _db_connect(self.db_path) as conn:
                cur_d = conn.execute(
                    "SELECT domain, COUNT(*) as cnt FROM dns_query_log WHERE blocked = 0 AND timestamp >= ? GROUP BY domain ORDER BY cnt DESC LIMIT 12",
                    (since_7d,),
                )
                top_domains = [{"domain": r[0], "queries": r[1]} for r in cur_d.fetchall()]

                cur_b = conn.execute(
                    "SELECT domain, COUNT(*) as cnt FROM dns_query_log WHERE blocked = 1 AND timestamp >= ? GROUP BY domain ORDER BY cnt DESC LIMIT 10",
                    (since_7d,),
                )
                top_blocked = [{"domain": r[0], "attempts": r[1]} for r in cur_b.fetchall()]

                cur_s = conn.execute(
                    "SELECT client_ip, SUM(minutes_used) as mins FROM screen_time_usage WHERE date_str >= ? GROUP BY client_ip ORDER BY mins DESC",
                    (week_ago_str,),
                )
                screen_time_by_device = [{"client_ip": r[0], "minutes_7d": r[1] or 0} for r in cur_s.fetchall()]

                safety_count = conn.execute("SELECT COUNT(*) FROM safety_alerts WHERE timestamp >= ?", (since_7d,)).fetchone()[0] or 0
                threat_count = conn.execute("SELECT COUNT(*) FROM threat_alerts WHERE timestamp >= ?", (since_7d,)).fetchone()[0] or 0
        except sqlite3.Error:
            pass
        return {
            "generated_at": time.time(),
            "date": today_str,
            "top_domains_7d": top_domains,
            "top_blocked_7d": top_blocked,
            "screen_time_7d": screen_time_by_device,
            "safety_alerts_7d": safety_count,
            "threat_alerts_7d": threat_count,
            "hourly_heatmap_24h": self.get_hourly_heatmap(),
        }

    def export_backup_config(self) -> dict:
        with self.lock:
            return {
                "netwatch_backup_version": 2,
                "exported_at": time.time(),
                "blocked_domains": sorted(list(self.blocked_domains)),
                "device_blocked_domains": {k: sorted(list(v)) for k, v in self.device_blocked_domains.items()},
                "family_safe_mode": self.family_safe_mode,
                "safesearch_mode": self.safesearch_mode,
                "adblock_mode": self.adblock_mode,
                "block_vpn_doh": self.block_vpn_doh,
                "study_mode": self.study_mode,
                "custom_whitelist": sorted(list(self.custom_whitelist)),
                "custom_watch_keywords": sorted(list(self.custom_watch_keywords)),
                "daily_limit_mins": self.daily_limit_mins,
                "bedtime_schedule": dict(self.bedtime_schedule),
                "homework_schedule": dict(self.homework_schedule),
                "family_profiles": dict(self.family_profiles),
                "device_profiles": dict(self.device_profiles),
                "webhook_url": self.webhook_url,
            }

    def import_backup_config(self, data: dict) -> bool:
        if not isinstance(data, dict) or "blocked_domains" not in data:
            return False
        for d in data.get("blocked_domains", []):
            self.add_blocked_domain(d)
        for cip, doms in (data.get("device_blocked_domains") or {}).items():
            for d in doms:
                self.add_blocked_domain(d, target_ip=cip)
        if "family_safe_mode" in data:
            self.set_family_safe(bool(data["family_safe_mode"]))
        if "safesearch_mode" in data:
            self.set_safesearch(bool(data["safesearch_mode"]))
        if "adblock_mode" in data:
            self.set_adblock(bool(data["adblock_mode"]))
        if "block_vpn_doh" in data:
            self.set_block_vpn_doh(bool(data["block_vpn_doh"]))
        if "study_mode" in data:
            self.set_study_mode(bool(data["study_mode"]))
        for w in data.get("custom_whitelist", []):
            self.modify_whitelist(w, add=True)
        for k in data.get("custom_watch_keywords", []):
            self.modify_watch_keyword(k, add=True)
        if "daily_limit_mins" in data:
            self.set_screen_time_limit(int(data["daily_limit_mins"]))
        if "webhook_url" in data:
            self.set_webhook_url(str(data["webhook_url"]))
        if isinstance(data.get("bedtime_schedule"), dict):
            bt = data["bedtime_schedule"]
            self.set_schedule(
                "bedtime",
                enabled=bool(bt.get("enabled", False)),
                start_time=str(bt.get("start", "22:00")),
                end_time=str(bt.get("end", "07:00")),
                weekend_start=str(bt.get("weekend_start", "23:30")),
                weekend_end=str(bt.get("weekend_end", "08:30")),
            )
        if isinstance(data.get("homework_schedule"), dict):
            hw = data["homework_schedule"]
            self.set_schedule(
                "homework",
                enabled=bool(hw.get("enabled", False)),
                start_time=str(hw.get("start", "15:00")),
                end_time=str(hw.get("end", "17:30")),
                weekend_enabled=bool(hw.get("weekend_enabled", False)),
            )
        if isinstance(data.get("family_profiles"), dict):
            for p_name, p_obj in data["family_profiles"].items():
                if isinstance(p_obj, dict):
                    with self.lock:
                        self.family_profiles[p_name] = dict(p_obj)
                    self._save_family_profile(p_name)
        if isinstance(data.get("device_profiles"), dict):
            for cip, p_name in data["device_profiles"].items():
                self.assign_device_profile(cip, str(p_name))
        self._invalidate_status_cache()
        return True

    def set_pause_internet(self, minutes: int, target_ip: str = ""):
        if minutes <= 0:
            until_ts = 0.0
        elif minutes >= 99999:
            until_ts = time.time() + 86400 * 365  # Indefinite until resumed
        else:
            until_ts = time.time() + minutes * 60.0

        if target_ip:
            with self.lock:
                self.device_paused_until[target_ip] = until_ts
                if minutes <= 0:
                    prof_name = self.device_profiles.get(target_ip, "")
                    prof = self.family_profiles.get(prof_name) if prof_name else None
                    if prof and prof.get("paused_until", 0.0) > 0:
                        prof["paused_until"] = 0.0
                    else:
                        prof_name = ""
                else:
                    prof_name = ""
            self._save_device_settings(target_ip)
            if prof_name:
                self._save_family_profile(prof_name)
        else:
            with self.lock:
                self.paused_until = until_ts
            self._save_global_setting("paused_until", str(until_ts))
        self._flush_os_dns_cache()
        if self.scanner_ref:
            def _apply_pause_fw():
                try:
                    self.scanner_ref.sync_kernel_firewall()
                    if minutes > 0:
                        self.scanner_ref.kill_connections_matching(
                            kill_all_internet=not bool(target_ip),
                            target_ip=target_ip,
                        )
                    for _ in range(3):
                        time.sleep(0.4)
                        self.scanner_ref._pulse_arp_triggers()
                except Exception:
                    pass
            threading.Thread(target=_apply_pause_fw, daemon=True).start()

    def set_schedule(
        self,
        schedule_type: str,
        enabled: bool,
        start_time: str = "",
        end_time: str = "",
        weekend_start: str = "",
        weekend_end: str = "",
        weekend_enabled: bool = None,
        target_ip: str = "",
    ):
        if target_ip:
            with self.lock:
                sch = self.device_schedules.get(target_ip) or self._default_dev_schedule()
                if schedule_type == "bedtime":
                    sch["bedtime_enabled"] = bool(enabled)
                    if start_time:
                        sch["bedtime_start"] = start_time
                    if end_time:
                        sch["bedtime_end"] = end_time
                    if weekend_start:
                        sch["bedtime_weekend_start"] = weekend_start
                    if weekend_end:
                        sch["bedtime_weekend_end"] = weekend_end
                elif schedule_type == "homework":
                    sch["homework_enabled"] = bool(enabled)
                    if start_time:
                        sch["homework_start"] = start_time
                    if end_time:
                        sch["homework_end"] = end_time
                    if weekend_enabled is not None:
                        sch["homework_weekend_enabled"] = bool(weekend_enabled)
                self.device_schedules[target_ip] = sch
            self._save_device_settings(target_ip)
        else:
            with self.lock:
                if schedule_type == "bedtime":
                    self.bedtime_schedule["enabled"] = bool(enabled)
                    if start_time:
                        self.bedtime_schedule["start"] = start_time
                    if end_time:
                        self.bedtime_schedule["end"] = end_time
                    if weekend_start:
                        self.bedtime_schedule["weekend_start"] = weekend_start
                    if weekend_end:
                        self.bedtime_schedule["weekend_end"] = weekend_end
                    payload = json.dumps(self.bedtime_schedule)
                else:
                    self.homework_schedule["enabled"] = bool(enabled)
                    if start_time:
                        self.homework_schedule["start"] = start_time
                    if end_time:
                        self.homework_schedule["end"] = end_time
                    if weekend_enabled is not None:
                        self.homework_schedule["weekend_enabled"] = bool(weekend_enabled)
                    payload = json.dumps(self.homework_schedule)
            self._save_global_setting(f"{schedule_type}_schedule", payload)
        self._flush_os_dns_cache()

    def verify_pin(self, pin: str) -> bool:
        with self.lock:
            if not self.pin_hash:
                return True
            h = hashlib.sha256((pin or "").strip().encode("utf-8")).hexdigest()
            return h == self.pin_hash

    def set_pin(self, new_pin: str, current_pin: str = "") -> bool:
        if not self.verify_pin(current_pin):
            return False
        clean = (new_pin or "").strip()
        h = hashlib.sha256(clean.encode("utf-8")).hexdigest() if clean else ""
        with self.lock:
            self.pin_hash = h
        self._save_global_setting("pin_hash", h)
        self._invalidate_status_cache()
        return True

    def get_blocked_log_summary(self, client_ip: str = "") -> dict:
        recent_blocked = []
        top_blocked = []
        total_blocked_today = 0
        since_ts = time.time() - 86400
        try:
            with _db_connect(self.db_path) as conn:
                if client_ip:
                    cur_cnt = conn.execute(
                        "SELECT COUNT(*) FROM dns_query_log WHERE blocked = 1 AND client_ip = ? AND timestamp >= ?",
                        (client_ip, since_ts),
                    )
                    total_blocked_today = cur_cnt.fetchone()[0] or 0
                    cur_rec = conn.execute(
                        "SELECT timestamp, client_ip, domain FROM dns_query_log WHERE blocked = 1 AND client_ip = ? ORDER BY timestamp DESC LIMIT 40",
                        (client_ip,),
                    )
                    cur_top = conn.execute(
                        "SELECT domain, COUNT(*) as cnt, MAX(timestamp) as last_ts FROM dns_query_log WHERE blocked = 1 AND client_ip = ? GROUP BY domain ORDER BY cnt DESC LIMIT 10",
                        (client_ip,),
                    )
                else:
                    cur_cnt = conn.execute(
                        "SELECT COUNT(*) FROM dns_query_log WHERE blocked = 1 AND timestamp >= ?",
                        (since_ts,),
                    )
                    total_blocked_today = cur_cnt.fetchone()[0] or 0
                    cur_rec = conn.execute(
                        "SELECT timestamp, client_ip, domain FROM dns_query_log WHERE blocked = 1 ORDER BY timestamp DESC LIMIT 40"
                    )
                    cur_top = conn.execute(
                        "SELECT domain, COUNT(*) as cnt, MAX(timestamp) as last_ts FROM dns_query_log WHERE blocked = 1 GROUP BY domain ORDER BY cnt DESC LIMIT 10"
                    )

                for ts, cip, dom in cur_rec.fetchall():
                    recent_blocked.append({"timestamp": ts, "client_ip": cip, "domain": dom})
                for dom, cnt, lts in cur_top.fetchall():
                    top_blocked.append({"domain": dom, "count": cnt, "last_seen": lts})
        except sqlite3.Error:
            pass
        return {
            "total_blocked_24h": total_blocked_today,
            "recent_blocked": recent_blocked,
            "top_blocked": top_blocked,
        }

    def _build_status(self, client_ip: str = "", now: float = 0.0) -> dict:
        if not now:
            now = time.time()
        self._prune_expired_blocks(now)
        today_str = datetime.date.today().isoformat()
        self._flush_pending_dns_logs()
        local_ip = self.local_ip_getter() or "192.168.50.111"
        iface = self.lan_scanner.local_iface or "eno1"
        linked = self.local_pc_linked
        if not linked and (now - self._last_resolvectl_check) > 30.0:
            self._last_resolvectl_check = now
            try:
                res = subprocess.run(["resolvectl", "status", iface], capture_output=True, text=True, timeout=1.5)
                if local_ip in res.stdout:
                    linked = True
                    self.local_pc_linked = True
            except Exception:
                pass
        blocked_summary = self.get_blocked_log_summary(client_ip=client_ip)
        is_paused_global = self.paused_until > now
        dev_prof_name = self.device_profiles.get(client_ip, "") if client_ip else ""
        dev_prof_obj = self.family_profiles.get(dev_prof_name) if dev_prof_name else None
        dev_eff_paused_until = max(
            self.device_paused_until.get(client_ip, 0.0) if client_ip else 0.0,
            dev_prof_obj.get("paused_until", 0.0) if dev_prof_obj else 0.0,
        )
        is_paused_device = bool(client_ip and dev_eff_paused_until > now)
        bedtime_now_global = bool(
            self.bedtime_schedule.get("enabled")
            and self._is_bedtime_for_schedule(
                self.bedtime_schedule.get("start", "22:00"),
                self.bedtime_schedule.get("end", "07:00"),
                self.bedtime_schedule.get("weekend_start", "23:30"),
                self.bedtime_schedule.get("weekend_end", "08:30"),
            )
        )
        homework_now_global = self.is_homework_active()
        study_now_global = self.study_mode
        global_screen_time = self.get_device_screen_time_status(local_ip)
        device_screen_time = self.get_device_screen_time_status(client_ip) if client_ip else global_screen_time

        pending_requests = []
        safety_alerts_list = []
        active_reward_codes = []
        try:
            with _db_connect(self.db_path) as conn:
                cur_req = conn.execute(
                    "SELECT id, timestamp, client_ip, device_name, domain, reason, status FROM unlock_requests WHERE status = 'pending' ORDER BY timestamp DESC LIMIT 20"
                )
                for r in cur_req.fetchall():
                    pending_requests.append({
                        "id": r[0],
                        "timestamp": r[1],
                        "client_ip": r[2],
                        "device_name": r[3],
                        "domain": r[4],
                        "reason": r[5],
                        "status": r[6],
                    })
                cur_sa = conn.execute(
                    "SELECT id, timestamp, client_ip, domain, matched_keyword, category FROM safety_alerts ORDER BY timestamp DESC LIMIT 25"
                )
                for r in cur_sa.fetchall():
                    safety_alerts_list.append({
                        "id": r[0],
                        "timestamp": r[1],
                        "client_ip": r[2],
                        "domain": r[3],
                        "keyword": r[4],
                        "category": r[5],
                    })
                cur_rc = conn.execute(
                    "SELECT code, reward_type, minutes, domain, created_at FROM reward_codes WHERE used = 0 ORDER BY created_at DESC LIMIT 12"
                )
                for r in cur_rc.fetchall():
                    active_reward_codes.append({
                        "code": r[0],
                        "reward_type": r[1],
                        "minutes": r[2],
                        "domain": r[3],
                        "created_at": r[4],
                    })
        except sqlite3.Error:
            pass

        hourly_heatmap = self.get_hourly_heatmap(client_ip=client_ip)

        with self.lock:
            rules = sorted(list(self.blocked_domains))
            active_presets = [
                p for p, doms in self.PRESET_SERVICES.items() if any(d in self.blocked_domains for d in doms)
            ]
            dev_rules = sorted(list(self.device_blocked_domains.get(client_ip, set()))) if client_ip else []
            dev_presets = (
                [p for p, doms in self.PRESET_SERVICES.items() if any(d in dev_rules for d in doms)]
                if client_ip
                else []
            )
            dev_family_safe = bool(self.device_family_safe.get(client_ip, False)) if client_ip else False
            dev_safesearch = bool(self.device_safesearch.get(client_ip, False)) if client_ip else False
            dev_study_mode = bool(self.device_study_mode.get(client_ip, False)) if client_ip else False
            dev_profile = self.device_profiles.get(client_ip, "") if client_ip else ""
            dev_paused_until = dev_eff_paused_until if client_ip else 0.0
            dev_schedule = dict(self.device_schedules.get(client_ip) or self._default_dev_schedule()) if client_ip else self._default_dev_schedule()

            per_device_counts = {}
            per_device_paused = {}
            per_device_profiles = dict(self.device_profiles)
            all_ips = (
                set(self.device_blocked_domains.keys())
                | set(self.device_family_safe.keys())
                | set(self.device_safesearch.keys())
                | set(self.device_paused_until.keys())
                | set(self.device_schedules.keys())
                | set(self.device_study_mode.keys())
                | set(self.device_daily_limit_mins.keys())
                | set(self.device_profiles.keys())
            )
            for ip in all_ips:
                cnt = len(self.device_blocked_domains.get(ip, set()))
                if self.device_family_safe.get(ip):
                    cnt += 1
                if self.device_safesearch.get(ip):
                    cnt += 1
                if self.device_study_mode.get(ip):
                    cnt += 1
                if self.device_daily_limit_mins.get(ip, 0) > 0:
                    cnt += 1
                sch_i = self.device_schedules.get(ip) or {}
                if sch_i.get("bedtime_enabled"):
                    cnt += 1
                if sch_i.get("homework_enabled"):
                    cnt += 1
                ip_prof_name = self.device_profiles.get(ip, "")
                ip_prof_obj = self.family_profiles.get(ip_prof_name) if ip_prof_name else None
                p_until = max(
                    self.device_paused_until.get(ip, 0.0),
                    ip_prof_obj.get("paused_until", 0.0) if ip_prof_obj else 0.0,
                )
                if p_until > now:
                    cnt += 1
                    per_device_paused[ip] = p_until
                if cnt > 0:
                    per_device_counts[ip] = cnt

            profiles_list = []
            for p_name, p_obj in sorted(self.family_profiles.items()):
                members = [ip for ip, pn in self.device_profiles.items() if pn == p_name]
                p_copy = dict(p_obj)
                p_copy["member_ips"] = members
                p_copy["is_paused"] = p_copy.get("paused_until", 0.0) > now
                p_copy["used_mins_today"] = sum(self.screen_time_today.get((today_str, mip), 0) for mip in members)
                profiles_list.append(p_copy)

            active_temp_unblocks = []
            active_allowed_presets = {}
            device_allowed_presets = {}
            all_device_allowed_presets = collections.defaultdict(dict)
            for (tu_dom, tu_ip), exp_ts in sorted(self.temp_unblocks.items()):
                paused_rem = self.temp_unblocks_paused.get((tu_dom, tu_ip), 0.0)
                is_paused_tu = paused_rem > 0
                eff_exp_ts = (now + paused_rem) if is_paused_tu else exp_ts
                if (is_paused_tu or exp_ts > now) and (not client_ip or not tu_ip or tu_ip == client_ip):
                    active_temp_unblocks.append({
                        "domain": tu_dom,
                        "client_ip": tu_ip,
                        "expires_at": eff_exp_ts,
                        "paused": is_paused_tu,
                        "paused_rem_sec": paused_rem if is_paused_tu else 0.0,
                    })
                if is_paused_tu or exp_ts > now:
                    for p_name, p_doms in self.PRESET_SERVICES.items():
                        if tu_dom in p_doms:
                            if not tu_ip:
                                active_allowed_presets[p_name] = max(active_allowed_presets.get(p_name, 0.0), eff_exp_ts)
                            else:
                                all_device_allowed_presets[tu_ip][p_name] = max(
                                    all_device_allowed_presets[tu_ip].get(p_name, 0.0), eff_exp_ts
                                )
                                if client_ip and tu_ip == client_ip:
                                    device_allowed_presets[p_name] = max(device_allowed_presets.get(p_name, 0.0), eff_exp_ts)

            active_timed_blocks = {}
            device_timed_blocks = {}
            all_device_timed_blocks = collections.defaultdict(dict)
            for (tb_dom, tb_ip), exp_ts in sorted(self.timed_blocks.items()):
                if exp_ts > now:
                    if not tb_ip:
                        active_timed_blocks[tb_dom] = exp_ts
                    else:
                        all_device_timed_blocks[tb_ip][tb_dom] = exp_ts
                        if client_ip and tb_ip == client_ip:
                            device_timed_blocks[tb_dom] = exp_ts

            all_device_blocked_domains = {
                cip: sorted(list(doms)) for cip, doms in self.device_blocked_domains.items() if doms
            }
            all_device_active_presets = {
                cip: [p for p, doms in self.PRESET_SERVICES.items() if any(d in dset for d in doms)]
                for cip, dset in self.device_blocked_domains.items()
                if dset
            }

            queries = list(self.recent_by_ip[client_ip]) if client_ip else list(self.recent_global)
            return {
                "dns_active": self.dns_active,
                "local_pc_linked": linked,
                "dns_port": self.dns_port,
                "dns_server_ip": local_ip,
                "remote_url": f"http://{local_ip}:{PORT}/remote",
                "family_safe_mode": self.family_safe_mode,
                "safesearch_mode": self.safesearch_mode,
                "adblock_mode": self.adblock_mode,
                "block_vpn_doh": self.block_vpn_doh,
                "study_mode": self.study_mode,
                "study_active_now": study_now_global,
                "webhook_url": self.webhook_url,
                "reward_codes": active_reward_codes,
                "temp_unblocks": active_temp_unblocks,
                "allowed_presets": active_allowed_presets,
                "device_allowed_presets": device_allowed_presets,
                "all_device_allowed_presets": dict(all_device_allowed_presets),
                "timed_blocks": active_timed_blocks,
                "device_timed_blocks": device_timed_blocks,
                "all_device_timed_blocks": dict(all_device_timed_blocks),
                "all_device_blocked_domains": all_device_blocked_domains,
                "all_device_active_presets": all_device_active_presets,
                "hourly_heatmap": hourly_heatmap,
                "custom_whitelist": sorted(list(self.custom_whitelist)),
                "custom_watch_keywords": sorted(list(self.custom_watch_keywords)),
                "screen_time": global_screen_time,
                "device_screen_time": device_screen_time,
                "family_profiles": profiles_list,
                "per_device_profiles": per_device_profiles,
                "unlock_requests": pending_requests,
                "safety_alerts": safety_alerts_list,
                "paused_until": self.paused_until if is_paused_global else 0.0,
                "is_paused": is_paused_global,
                "bedtime_schedule": dict(self.bedtime_schedule),
                "bedtime_active_now": bedtime_now_global,
                "homework_schedule": dict(self.homework_schedule),
                "homework_active_now": homework_now_global,
                "pin_enabled": bool(self.pin_hash),
                "blocked_domains": rules,
                "active_presets": active_presets,
                "device_blocked_domains": dev_rules,
                "device_active_presets": dev_presets,
                "device_family_safe": dev_family_safe,
                "device_safesearch": dev_safesearch,
                "device_study_mode": dev_study_mode,
                "device_profile": dev_profile,
                "device_paused_until": dev_paused_until if is_paused_device else 0.0,
                "device_is_paused": is_paused_device,
                "device_schedule": dev_schedule,
                "per_device_counts": per_device_counts,
                "per_device_paused": per_device_paused,
                "blocked_summary": blocked_summary,
                "queries": queries[:100],
            }


class LANScanner:
    """Discovers and monitors all devices connected to the local router/Wi-Fi network."""

    KNOWN_OUIS = {
        "10:71:00": "Huawei Technologies Co., Ltd.",
        "D8:78:7F": "Sagemcom Broadband SAS (Fiber Gateway)",
        "24:4B:FE": "ASUSTek Computer Inc.",
        "04:D4:C4": "ASUSTek Computer Inc.",
        "50:EB:F6": "ASUSTek Computer Inc.",
        "D8:D6:68": "Tuya Smart Inc. (Smart Home / IoT)",
        "CC:AF:E3": "Smart Device / Wi-Fi Client",
        "DC:A6:32": "Raspberry Pi",
        "B8:27:EB": "Raspberry Pi",
        "00:1A:11": "Google LLC",
        "3C:5A:B4": "Google LLC",
        "F4:F5:D8": "Google LLC",
        "28:CF:E9": "Apple, Inc.",
        "AC:BC:32": "Apple, Inc.",
        "F0:18:98": "Apple, Inc.",
        "F0:B3:EC": "Apple, Inc.",
        "A4:83:E7": "Apple, Inc.",
        "00:16:32": "Samsung Electronics",
        "5C:49:7D": "Samsung Electronics",
        "64:E7:D8": "Samsung Electronics",
        "8C:F5:A3": "Samsung Electronics",
        "FC:64:BA": "Xiaomi Communications",
        "64:09:80": "Xiaomi Communications",
        "50:EC:50": "Xiaomi Communications",
        "B0:BE:76": "TP-Link Systems",
        "50:C7:BF": "TP-Link Systems",
        "74:FE:CE": "TP-Link Systems",
        "E4:5F:01": "Raspberry Pi",
        "00:04:4B": "NVIDIA Corporation",
        "00:15:5D": "Microsoft Corporation",
    }

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.lock = threading.Lock()
        self.scanning = False
        self.last_scan_time = 0.0
        self.subnet_cidr = ""
        self.gateway_ip = ""
        self.local_ip = ""
        self.local_mac = ""
        self.local_iface = ""
        self.vendor_cache = {}
        self.online_devices = {}  # mac -> dict of live info
        self.mac_last_ip = {}     # mac -> last persisted IP for DHCP change migration
        self.parental_ref = None
        self.expected_gateway_ip = ""
        self.expected_gateway_mac = ""
        self.arp_spoof_alert = ""
        self.router_nodes = {}        # ip -> dict of router/AP config & sync status
        self.router_client_map = {}   # mac -> {"router_name": str, "router_ip": str, "interface": str, "source": str}
        self.sagemcom_api_lock = threading.Lock()
        self.sagemcom_last_clients = {}
        self.sagemcom_denied_macs = set()
        self.force_huawei_pending = {}      # mac -> bool while applying on Sagemcom radio
        self.sagemcom_desired_queue = {}    # mac -> bool queued desired state
        self.sagemcom_worker_active = False

        self._detect_network_info()
        self._load_saved_devices()
        self._seed_initial_arp_devices()
        # Populate known ARP neighbors immediately, then do a full subnet sweep in background
        threading.Thread(target=self._startup_scan, daemon=True).start()

    def _startup_scan(self):
        self.run_scan(full_sweep=False)
        self.run_scan(full_sweep=True)

    def _seed_initial_arp_devices(self):
        """Immediately seed self.online_devices from kernel ARP table + saved DB metadata so t=0s status is never blank."""
        now = time.time()
        seeded = {}
        if self.local_ip and self.local_mac:
            seeded[self.local_mac] = {
                "mac": self.local_mac,
                "ip": self.local_ip,
                "state": "ONLINE",
                "online": True,
                "ping_ms": 0.1,
                "hostname": socket.gethostname(),
                "vendor": self._lookup_vendor(self.local_mac),
                "device_type": "this_pc",
                "custom_name": "",
                "first_seen": now,
                "last_seen": now,
                "trusted": True,
            }
        try:
            neigh_res = subprocess.run(
                ["ip", "-4", "neigh", "show"],
                capture_output=True,
                text=True,
                timeout=1.0,
                check=False,
            )
            for line in neigh_res.stdout.splitlines():
                parts = line.split()
                if not parts or "lladdr" not in parts:
                    continue
                ip = parts[0]
                mac = parts[parts.index("lladdr") + 1].upper()
                state = parts[-1].upper()
                if state in ("REACHABLE", "DELAY", "PROBE", "PERMANENT", "STALE"):
                    seeded[mac] = {
                        "mac": mac,
                        "ip": ip,
                        "state": "ONLINE",
                        "online": True,
                        "ping_ms": None,
                        "hostname": "",
                        "vendor": self._lookup_vendor(mac),
                        "custom_name": "",
                        "device_type": "router" if ip == self.gateway_ip else "device",
                        "first_seen": now,
                        "last_seen": now,
                        "trusted": True,
                        "connected_router": "",
                        "connected_interface": "",
                        "router_manual": False,
                        "force_huawei": False,
                        "force_huawei_pending": False,
                    }
        except Exception:
            pass
        if seeded:
            with self.lock:
                for m, d in seeded.items():
                    if m not in self.online_devices:
                        self.online_devices[m] = d

    def _detect_network_info(self):
        try:
            # Find default gateway
            res = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=2.0)
            for line in res.stdout.splitlines():
                parts = line.split()
                if "via" in parts and "dev" in parts:
                    self.gateway_ip = parts[parts.index("via") + 1]
                    self.local_iface = parts[parts.index("dev") + 1]
                    break

            if self.local_iface:
                res_addr = subprocess.run(
                    ["ip", "addr", "show", "dev", self.local_iface],
                    capture_output=True,
                    text=True,
                    timeout=2.0,
                )
                for line in res_addr.stdout.splitlines():
                    s = line.strip()
                    if s.startswith("link/ether "):
                        self.local_mac = s.split()[1].upper()
                    elif s.startswith("inet "):
                        cidr = s.split()[1]
                        self.local_ip = cidr.split("/")[0]
                        net = ipaddress.ip_interface(cidr).network
                        self.subnet_cidr = str(net)
        except Exception:
            pass

    def _load_saved_devices(self):
        try:
            with _db_connect(self.db_path) as conn:
                cur = conn.execute(
                    "SELECT mac, ip, hostname, vendor, custom_name, device_type, first_seen, last_seen FROM lan_devices"
                )
                for r in cur.fetchall():
                    if r[0] and r[1]:
                        self.mac_last_ip[r[0]] = r[1]
                    if r[3] and r[3] != "Network Device":
                        self.vendor_cache[r[0]] = r[3]
                cur_rn = conn.execute(
                    "SELECT ip, mac, name, router_type, role, username, password, last_sync, last_status, client_count FROM router_nodes"
                )
                for r in cur_rn.fetchall():
                    self.router_nodes[r[0]] = {
                        "ip": r[0],
                        "mac": r[1] or "",
                        "name": r[2] or "",
                        "router_type": r[3] or "auto",
                        "role": r[4] or "router",
                        "username": r[5] or "admin",
                        "password": r[6] or "",
                        "last_sync": r[7] or 0.0,
                        "last_status": r[8] or "",
                        "client_count": r[9] or 0,
                    }
        except sqlite3.Error:
            pass

    def _lookup_vendor(self, mac: str) -> str:
        mac_u = mac.upper()
        prefix = mac_u[:8]
        if mac_u in self.vendor_cache and self.vendor_cache[mac_u]:
            return self.vendor_cache[mac_u]
        if prefix in self.KNOWN_OUIS:
            self.vendor_cache[mac_u] = self.KNOWN_OUIS[prefix]
            return self.KNOWN_OUIS[prefix]

        # Query api.macvendors.com once and cache
        try:
            req = urllib.request.Request(
                f"https://api.macvendors.com/{urllib.parse.quote(prefix)}",
                headers={"User-Agent": "NetWatch-LocalScanner/1.0"},
            )
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                vendor = resp.read().decode("utf-8", errors="ignore").strip()
                if vendor and "errors" not in vendor.lower():
                    self.vendor_cache[mac_u] = vendor
                    return vendor
        except Exception:
            pass

        # Check locally administered / randomized MAC bit (second hex digit is 2, 6, A, or E)
        if len(mac_u) >= 2 and mac_u[1] in ("2", "6", "A", "E"):
            return "Private Wi-Fi Address (Phone / Tablet / Laptop)"
        return "Network Device"

    @staticmethod
    def _infer_device_type(ip: str, gateway_ip: str, local_ip: str, hostname: str, vendor: str, custom_name: str = "") -> str:
        if ip == gateway_ip:
            return "router"
        if ip == local_ip:
            return "this_pc"
        h = (hostname or "").lower()
        v = (vendor or "").lower()
        c = (custom_name or "").lower()
        if (
            "(ap)" in c
            or "router" in c
            or "repeater" in c
            or "extender" in c
            or "mesh" in c
            or "wifi be" in c
            or "wifi ax" in c
            or "rt-ax" in h
            or "rt-ac" in h
            or "re505" in h
            or "re605" in h
            or "re705" in h
        ):
            return "router"
        if "tuya" in v or "ty_" in h or "esp" in v or "shelly" in h or "sonoff" in h or "smart" in v:
            return "iot"
        if "apple" in v or "samsung" in v or "xiaomi" in v or "pixel" in h or "iphone" in h or "ipad" in h or "android" in h or "private wi-fi" in v:
            return "phone"
        if "tv" in h or "chromecast" in h or "roku" in h or "lg" in v or "sony" in v or "stremio" in h or "sagemcom" in v:
            return "tv"
        if "playstation" in h or "xbox" in h or "nintendo" in v or "steamdeck" in h:
            return "console"
        return "device"

    @staticmethod
    def _probe_huawei_deviceinfo(ip: str) -> dict:
        """Unauthenticated probe for Huawei HiLink / HarmonyOS Mesh routers (e.g. HUAWEI WiFi BE3)."""
        ctx = ssl._create_unverified_context()
        for proto in ("https", "http"):
            try:
                req = urllib.request.Request(
                    f"{proto}://{ip}/api/system/deviceinfo",
                    headers={"User-Agent": "Mozilla/5.0", "X-Requested-With": "XMLHttpRequest"},
                )
                with urllib.request.urlopen(req, context=ctx if proto == "https" else None, timeout=1.5) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    if isinstance(data, dict) and (data.get("FriendlyName") or data.get("DeviceName")):
                        return data
            except Exception:
                pass
        return {}

    @staticmethod
    def _fetch_huawei_clients(ip: str, password: str, username: str = "admin") -> tuple:
        """
        Authenticate via Huawei SCRAM-SHA256 (/api/system/user_login_nonce -> /api/system/user_login_proof)
        and fetch live connected clients from /api/system/HostInfo.
        Returns (ok: bool, message: str, clients: dict[mac, dict]).
        """
        if not password:
            return False, "Admin password not configured", {}
        ctx = ssl._create_unverified_context()
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj),
            urllib.request.HTTPSHandler(context=ctx),
        )
        base_url = f"https://{ip}"
        try:
            r1 = opener.open(f"{base_url}/html/index.html", timeout=3.0)
            html_body = r1.read().decode("utf-8", errors="ignore")
        except Exception:
            base_url = f"http://{ip}"
            try:
                r1 = opener.open(f"{base_url}/html/index.html", timeout=3.0)
                html_body = r1.read().decode("utf-8", errors="ignore")
            except Exception as e:
                return False, f"Cannot reach Huawei router at {ip}: {e}", {}

        m_param = re.search(r'name="csrf_param"\s+content="([^"]+)"', html_body)
        m_token = re.search(r'name="csrf_token"\s+content="([^"]+)"', html_body)
        csrf_param = m_param.group(1) if m_param else ""
        csrf_token = m_token.group(1) if m_token else ""

        firstnonce = secrets.token_hex(32)
        nonce_payload = json.dumps({
            "data": {"username": username or "admin", "firstnonce": firstnonce},
            "csrf": {"csrf_param": csrf_param, "csrf_token": csrf_token},
        }).encode("utf-8")
        try:
            req_n = urllib.request.Request(
                f"{base_url}/api/system/user_login_nonce",
                data=nonce_payload,
                headers={
                    "Content-Type": "application/json; charset=utf-8",
                    "X-Requested-With": "XMLHttpRequest",
                    "_ResponseFormat": "JSON",
                },
                method="POST",
            )
            with opener.open(req_n, timeout=3.0) as rn:
                n_data = json.loads(rn.read().decode("utf-8", errors="ignore"))
        except Exception as e:
            return False, f"Login nonce error: {e}", {}

        if n_data.get("err") != 0 or not n_data.get("salt") or not n_data.get("servernonce"):
            return False, f"Router rejected nonce request (err={n_data.get('err')})", {}

        salt_bytes = bytes.fromhex(n_data["salt"])
        iterations = int(n_data.get("iterations", 100))
        servernonce = n_data["servernonce"]
        csrf_param = n_data.get("csrf_param", csrf_param)
        csrf_token = n_data.get("csrf_token", csrf_token)
        auth_msg = f"{firstnonce},{servernonce},{servernonce}".encode("utf-8")

        # Huawei SCRAMJS uses CryptoJS.HmacSHA256(message, key) where the first argument is message and second is key!
        salted_pwd = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, iterations, dklen=32)
        client_key = hmac.new(b"Client Key", salted_pwd, hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        client_sig = hmac.new(auth_msg, stored_key, hashlib.sha256).digest()
        client_proof = bytes(a ^ b for a, b in zip(client_key, client_sig)).hex()

        proof_payload = json.dumps({
            "data": {"clientproof": client_proof, "finalnonce": servernonce},
            "csrf": {"csrf_param": csrf_param, "csrf_token": csrf_token},
        }).encode("utf-8")
        try:
            req_p = urllib.request.Request(
                f"{base_url}/api/system/user_login_proof",
                data=proof_payload,
                headers={
                    "Content-Type": "application/json; charset=utf-8",
                    "X-Requested-With": "XMLHttpRequest",
                    "_ResponseFormat": "JSON",
                },
                method="POST",
            )
            with opener.open(req_p, timeout=3.5) as rp:
                p_data = json.loads(rp.read().decode("utf-8", errors="ignore"))
        except Exception as e:
            return False, f"Login proof error: {e}", {}

        if p_data.get("err") != 0:
            rem = 3 - int(p_data.get("count", 0) or 0)
            return False, f"Incorrect router password ({max(0, rem)} attempts remaining)", {}

        # Fetch /api/system/HostInfo
        try:
            req_h = urllib.request.Request(
                f"{base_url}/api/system/HostInfo",
                headers={
                    "X-Requested-With": "XMLHttpRequest",
                    "_ResponseFormat": "JSON",
                    "Accept": "application/json, text/javascript, */*; q=0.01",
                },
            )
            with opener.open(req_h, timeout=3.5) as rh:
                hosts = json.loads(rh.read().decode("utf-8", errors="ignore"))
        except Exception as e:
            return False, f"Logged in, but HostInfo failed: {e}", {}

        if not isinstance(hosts, list):
            return False, "Unexpected HostInfo response format", {}

        clients = {}
        for item in hosts:
            if not isinstance(item, dict):
                continue
            mac_raw = (item.get("MACAddress") or "").upper().strip()
            if not mac_raw:
                continue
            is_active = bool(item.get("Active46", item.get("Active", True)))
            if not is_active:
                continue
            iface = (item.get("InterfaceType") or "").strip()
            # On a bridged Huawei AP, only Wi-Fi clients (2.4GHz, 5GHz, wifi7-mld, DC) are directly connected to this AP's radios;
            # 'LAN' entries on a bridged AP can include upstream wired hosts seen on the bridge port.
            is_wifi = iface in ("2.4GHz", "5GHz", "5GHz_1", "5GHz_2", "DC", "wifi7-mld") or "ghz" in iface.lower() or "wifi" in iface.lower()
            iface_label = "Wi-Fi 7 MLO" if iface in ("DC", "wifi7-mld") else (f"Wi-Fi {iface}" if is_wifi else (iface or "Connected"))
            clients[mac_raw] = {
                "mac": mac_raw,
                "ip": item.get("IPAddress") or "",
                "name": item.get("ActualName") or item.get("HostName") or "",
                "interface": iface_label,
                "is_wifi": is_wifi,
                "rssi": item.get("Rssi"),
                "rate": item.get("NegotiatedRate") or item.get("rate"),
            }
        return True, f"Synced {len(clients)} active device(s)", clients

    @staticmethod
    def _sagemcom_open_session(ip: str, password: str, username: str = "meo") -> tuple:
        """
        Authenticate via Sagemcom/Altice Fiber Gateway HMAC-SHA256 Digest (/ss-json/fgw.nonce.json -> /index.html).
        Returns (ok: bool, err_msg: str, opener, base_url: str, xsrf_token: str).
        """
        if not password:
            return False, "Router password not configured", None, "", ""
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        base_url = f"http://{ip}"
        user = (username or "meo").strip()
        xsrf_token = ""
        last_err = ""

        for _attempt in range(3):
            try:
                with opener.open(f"{base_url}/ss-json/fgw.nonce.json", timeout=2.5) as rn:
                    nonce_obj = json.loads(rn.read().decode("utf-8", errors="ignore"))
                    nonce = nonce_obj.get("nonce") or ""
            except Exception as e:
                return False, f"Cannot reach Sagemcom gateway at {ip}: {e}", None, "", ""

            if not nonce:
                return False, "Gateway did not return a login nonce", None, "", ""

            u_sha = hashlib.sha256(user.encode("utf-8")).hexdigest()
            u_hmac = hmac.new(nonce.encode("utf-8"), u_sha.encode("utf-8"), hashlib.sha256).hexdigest()
            p_sha = hashlib.sha256(password.encode("utf-8")).hexdigest()
            p_hmac = hmac.new(nonce.encode("utf-8"), p_sha.encode("utf-8"), hashlib.sha256).hexdigest()
            creds = hashlib.sha256((u_hmac + p_hmac).encode("utf-8")).hexdigest()

            try:
                req_l = urllib.request.Request(
                    f"{base_url}/index.html",
                    headers={
                        "Authorization": f"Digest {creds}",
                        "Referer": f"{base_url}/",
                        "Accept": "application/json, text/plain, */*",
                    },
                )
                with opener.open(req_l, timeout=3.0) as rl:
                    rl.read()
                    xsrf_token = rl.headers.get("X-XSRF-TOKEN") or ""
                if xsrf_token:
                    break
            except urllib.error.HTTPError as he:
                try:
                    he.read()
                except Exception:
                    pass
                last_err = f"Incorrect gateway username or password (HTTP {he.code})"
            except Exception as e:
                last_err = f"Gateway login failed: {e}"

        if not xsrf_token:
            return False, last_err or "Gateway authentication failed", None, "", ""
        return True, "", opener, base_url, xsrf_token

    @classmethod
    def _fetch_sagemcom_clients(cls, ip: str, password: str, username: str = "meo") -> tuple:
        """
        Authenticate via Sagemcom/Altice Fiber Gateway HMAC-SHA256 Digest (/ss-json/fgw.nonce.json -> /index.html)
        and fetch live connected clients from /ss-json/fgw.common/fgw.common.devicesAll.json plus Wi-Fi MAC deny list.
        Returns (ok: bool, message: str, clients: dict[mac, dict], denied_macs: set[str]|None).
        """
        ok, err_msg, opener, base_url, xsrf_token = cls._sagemcom_open_session(ip, password, username)
        if not ok:
            return False, err_msg, {}, None

        headers = {"Accept": "application/json, text/plain, */*", "X-XSRF-TOKEN": xsrf_token}
        denied_macs = None

        try:
            req_d = urllib.request.Request(
                f"{base_url}/ss-json/fgw.common/fgw.common.devicesAll.json",
                headers=headers,
            )
            with opener.open(req_d, timeout=4.0) as rd:
                raw_text = rd.read().decode("utf-8", errors="ignore")
                d_obj = json.loads(raw_text)
            try:
                req_mf = urllib.request.Request(
                    f"{base_url}/fwmngt.cmd?request=mac-filtering",
                    headers=headers,
                )
                with opener.open(req_mf, timeout=2.5) as rmf:
                    mf_obj = json.loads(rmf.read().decode("utf-8", errors="ignore"))
                    if isinstance(mf_obj, dict):
                        m24 = int(mf_obj.get("mode_2_4", 0) or 0)
                        m5 = int(mf_obj.get("mode_5", 0) or 0)
                        denied_macs = set()
                        if m24 != 1 and m5 != 1:
                            for entry in mf_obj.get("macFltList") or []:
                                if isinstance(entry, dict) and entry.get("mac"):
                                    denied_macs.add(entry["mac"].upper().strip())
            except Exception:
                pass
        except Exception as e:
            return False, f"Failed to query devicesAll.json: {e}", {}, None
        finally:
            try:
                req_out = urllib.request.Request(f"{base_url}/logout.cmd", headers=headers)
                with opener.open(req_out, timeout=2.0) as ro:
                    ro.read()
            except Exception:
                pass

        devices = d_obj.get("devices") if isinstance(d_obj, dict) else None
        if not isinstance(devices, list):
            return False, "Gateway session not authorized (check username/password)", {}, None

        port_map = {
            "wl0": "Wi-Fi 2.4GHz",
            "wl0.3": "Wi-Fi 2.4GHz",
            "wl1": "Wi-Fi 5GHz",
            "wl1.3": "Wi-Fi 5GHz",
            "wl2": "Wi-Fi 6GHz",
            "wl2.3": "Wi-Fi 6GHz",
            "ext": "Extender",
            "eth0.0": "Ethernet LAN 1",
            "eth1.0": "Ethernet LAN 2",
            "eth2.0": "Ethernet LAN 3",
            "eth3.0": "Ethernet LAN 4",
            "eth4.0": "Ethernet LAN 5 / 10G",
        }
        clients = {}
        for item in devices:
            if not isinstance(item, dict):
                continue
            mac_raw = (item.get("mac") or "").upper().strip()
            if not mac_raw or item.get("status") != 1:
                continue
            intf = (item.get("intf") or "").strip()
            iface_label = port_map.get(intf, intf or "Connected")
            if item.get("ssid"):
                iface_label = f"{iface_label} ({item['ssid']})"
            clients[mac_raw] = {
                "mac": mac_raw,
                "ip": item.get("ipv4") or "",
                "name": item.get("name") or "",
                "interface": iface_label,
                "raw_intf": intf,
                "is_wifi": intf.startswith("wl"),
            }
        return True, f"Synced {len(clients)} active device(s)", clients, denied_macs

    @staticmethod
    def _ping_host(ip: str):
        """
        Ping a single IP with 1 packet and return (reachable: bool, rtt_ms: float|None).
        If ICMP is silently dropped by Windows Defender Firewall / Android Doze, check whether
        the kernel Layer-2 ARP neighbor state transitioned to REACHABLE/DELAY during the probe.
        """
        t0 = time.perf_counter()
        try:
            res = subprocess.run(
                ["ping", "-c", "1", "-W", "1", ip],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if res.returncode == 0:
                m = re.search(r"time=([0-9.]+)\s*ms", res.stdout)
                rtt = round(float(m.group(1)), 1) if m else round((time.perf_counter() - t0) * 1000, 1)
                return True, rtt
            neigh = subprocess.run(
                ["ip", "-4", "neigh", "show", ip],
                capture_output=True,
                text=True,
                timeout=0.5,
                check=False,
            )
            for line in neigh.stdout.splitlines():
                parts = line.split()
                if parts and parts[0] == ip and "lladdr" in parts:
                    st = parts[-1].upper()
                    if st in ("REACHABLE", "DELAY", "PERMANENT"):
                        return True, None
        except Exception:
            pass
        return False, None

    @staticmethod
    def _resolve_local_hostname(ip: str) -> str:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host
        except Exception:
            return ""

    @staticmethod
    def _pick_best_hostname(*candidates: str) -> str:
        """
        Choose the most human-friendly hostname among candidates, preferring specific device names
        (e.g. 'Pixel-10-Pro') over generic Android mDNS strings ('Android_QMQ984O6.local', 'Android.local').
        """
        valid = [c.strip() for c in candidates if c and c.strip()]
        if not valid:
            return ""
        def _is_generic(h: str) -> bool:
            hl = h.lower()
            if hl in ("android.local", "android", "localhost"):
                return True
            if hl.startswith("android_") and (hl.endswith(".local") or len(hl) >= 14):
                return True
            return False
        for c in valid:
            if not _is_generic(c):
                return c
        return valid[0]

    def run_scan(self, full_sweep: bool = True):
        with self.lock:
            if self.scanning:
                return False
            self.scanning = True

        try:
            self._detect_network_info()
            now = time.time()

            # 1. If full_sweep is requested, ping all hosts in the /24 subnet concurrently to populate ARP table
            subnet_net = None
            if self.subnet_cidr:
                try:
                    subnet_net = ipaddress.IPv4Network(self.subnet_cidr, strict=False)
                except ValueError:
                    subnet_net = None
            ping_results = {}
            if full_sweep and self.local_ip:
                base_parts = self.local_ip.split(".")
                if len(base_parts) == 4:
                    prefix = ".".join(base_parts[:3])
                    all_ips = [f"{prefix}.{i}" for i in range(1, 255) if f"{prefix}.{i}" != self.local_ip]
                    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pool:
                        future_to_ip = {pool.submit(self._ping_host, ip): ip for ip in all_ips}
                        for fut in concurrent.futures.as_completed(future_to_ip):
                            ip = future_to_ip[fut]
                            try:
                                ok, rtt = fut.result()
                                if ok:
                                    ping_results[ip] = rtt
                            except Exception:
                                pass

            # 2. Read kernel neighbor table (`ip neigh show`)
            neigh_res = subprocess.run(
                ["ip", "-4", "neigh", "show"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )

            discovered = {}
            # Always include this PC itself
            if self.local_ip and self.local_mac:
                local_host = socket.gethostname()
                discovered[self.local_mac] = {
                    "mac": self.local_mac,
                    "ip": self.local_ip,
                    "state": "ONLINE",
                    "online": True,
                    "ping_ms": 0.1,
                    "hostname": local_host,
                }

            for line in neigh_res.stdout.splitlines():
                parts = line.split()
                if not parts:
                    continue
                ip = parts[0]
                if "lladdr" not in parts:
                    continue
                # Ignore stale ARP neighbor entries from outside the active subnet (e.g., after a router/subnet change)
                if subnet_net is not None:
                    try:
                        if ipaddress.ip_address(ip) not in subnet_net:
                            continue
                    except ValueError:
                        continue
                mac = parts[parts.index("lladdr") + 1].upper()
                state = parts[-1].upper()  # REACHABLE, STALE, DELAY, PROBE, PERMANENT

                # Verify if online via recent ping or quick ping check
                rtt = ping_results.get(ip)
                is_online = ip in ping_results or state in ("REACHABLE", "DELAY", "PROBE", "PERMANENT")
                if rtt is None:
                    ok, ping_rtt = self._ping_host(ip)
                    if ok:
                        is_online = True
                        rtt = ping_rtt

                # Prefer an entry that is actively online if the same MAC has a stale secondary IP
                existing_d = discovered.get(mac)
                if existing_d and existing_d.get("online") and not is_online:
                    continue

                discovered[mac] = {
                    "mac": mac,
                    "ip": ip,
                    "state": "ONLINE" if is_online else "IDLE / RECENT",
                    "online": is_online,
                    "ping_ms": rtt,
                    "hostname": "",
                }

            # 3. Enrich with hostnames, MAC vendors, and merge with SQLite database
            db_existing = {}
            try:
                with _db_connect(self.db_path) as conn:
                    cur = conn.execute(
                        "SELECT mac, ip, hostname, vendor, custom_name, device_type, first_seen, last_seen, trusted, connected_router, connected_interface, router_manual, force_huawei FROM lan_devices"
                    )
                    for r in cur.fetchall():
                        db_existing[r[0]] = {
                            "mac": r[0],
                            "ip": r[1],
                            "hostname": r[2] or "",
                            "vendor": r[3] or "",
                            "custom_name": r[4] or "",
                            "device_type": r[5] or "device",
                            "first_seen": r[6] or now,
                            "last_seen": r[7] or now,
                            "trusted": bool(r[8]) if r[8] is not None else True,
                            "connected_router": r[9] or "",
                            "connected_interface": r[10] or "",
                            "router_manual": bool(r[11]) if r[11] is not None else False,
                            "force_huawei": bool(r[12]) if len(r) > 12 and r[12] is not None else False,
                        }
            except sqlite3.Error:
                pass

            # Resolve hostnames in parallel so timeouts don't stack sequentially
            ips_to_resolve = [d["ip"] for d in discovered.values() if not d["hostname"]]
            resolved_hosts = {}
            if ips_to_resolve:
                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    fut_map = {pool.submit(self._resolve_local_hostname, ip): ip for ip in ips_to_resolve}
                    for fut in concurrent.futures.as_completed(fut_map):
                        ip = fut_map[fut]
                        try:
                            resolved_hosts[ip] = fut.result()
                        except Exception:
                            resolved_hosts[ip] = ""

            rows_to_upsert = []
            presence_events = []
            had_existing_devices = len(db_existing) > 0
            prev_online_map = {m: info.get("online", False) for m, info in self.online_devices.items()}

            # Check ARP Spoofing / MitM on Gateway Router MAC (reset expected MAC if gateway IP / subnet changed)
            gw_macs = [m for m, d in discovered.items() if d.get("ip") == self.gateway_ip]
            if gw_macs:
                cur_gw_mac = gw_macs[0]
                if not self.expected_gateway_mac or self.expected_gateway_ip != self.gateway_ip:
                    self.expected_gateway_ip = self.gateway_ip
                    self.expected_gateway_mac = cur_gw_mac
                    self.arp_spoof_alert = ""
                elif cur_gw_mac != self.expected_gateway_mac:
                    self.arp_spoof_alert = (
                        f"CRITICAL: Gateway {self.gateway_ip} MAC changed from {self.expected_gateway_mac} to {cur_gw_mac} (Possible ARP Spoofing / MitM Attack!)"
                    )
                    try:
                        subprocess.Popen(
                            ["notify-send", "-a", "NetWatch", "🚨 ARP Spoofing / MitM Alert!", self.arp_spoof_alert],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                    except Exception:
                        pass
                else:
                    self.arp_spoof_alert = ""

            for mac, d in discovered.items():
                is_brand_new = mac not in db_existing
                prev = db_existing.get(mac, {})
                prev_ip = prev.get("ip") or self.mac_last_ip.get(mac)
                if prev_ip and d["ip"] and prev_ip != d["ip"] and self.parental_ref:
                    self.parental_ref.migrate_device_ip(prev_ip, d["ip"])
                if d["ip"]:
                    self.mac_last_ip[mac] = d["ip"]
                hostname = self._pick_best_hostname(
                    d["hostname"], resolved_hosts.get(d["ip"], ""), prev.get("hostname", "")
                )
                vendor = self._lookup_vendor(mac) or prev.get("vendor", "Network Device")
                custom_name = prev.get("custom_name", "")
                dev_type = self._infer_device_type(d["ip"], self.gateway_ip, self.local_ip, hostname, vendor, custom_name)
                first_seen = prev.get("first_seen", now)
                last_seen = now if d["online"] else prev.get("last_seen", now)
                if is_brand_new:
                    trusted = dev_type in ("router", "this_pc") or not had_existing_devices
                else:
                    trusted = prev.get("trusted", True)

                d["hostname"] = hostname
                d["vendor"] = vendor
                d["device_type"] = dev_type
                d["custom_name"] = custom_name
                d["first_seen"] = first_seen
                d["last_seen"] = last_seen
                d["trusted"] = trusted
                d["connected_router"] = prev.get("connected_router", "")
                d["connected_interface"] = prev.get("connected_interface", "")
                d["router_manual"] = prev.get("router_manual", False)
                d["force_huawei"] = prev.get("force_huawei", False)

                if is_brand_new and not trusted:
                    try:
                        subprocess.Popen(
                            [
                                "notify-send",
                                "-a",
                                "NetWatch",
                                "🚨 New Device Joined Your Wi-Fi / LAN",
                                f"{hostname or vendor} ({d['ip']} • {mac})",
                            ],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                    except Exception:
                        pass

            # 4. Sync router topology (Main Gateway + Bridged Routers/APs) and assign connected_router for each device
            self._sync_router_topology_Internal(discovered, db_existing, now)

            for mac, d in discovered.items():
                is_brand_new = mac not in db_existing
                dev_display = d.get("custom_name") or d.get("hostname") or d.get("vendor") or d.get("ip") or mac
                was_online = prev_online_map.get(mac)
                if is_brand_new:
                    presence_events.append((now, mac, d["ip"], dev_display, "joined_new"))
                elif was_online is not None and was_online != d["online"]:
                    presence_events.append((now, mac, d["ip"], dev_display, "arrived_online" if d["online"] else "went_offline"))
                rows_to_upsert.append(
                    (
                        mac,
                        d["ip"],
                        d["hostname"],
                        d["vendor"],
                        d["custom_name"],
                        d["device_type"],
                        d["first_seen"],
                        d["last_seen"],
                        1 if d["trusted"] else 0,
                        d.get("connected_router", ""),
                        d.get("connected_interface", ""),
                        1 if d.get("router_manual") else 0,
                        1 if d.get("force_huawei") else 0,
                    )
                )

            if rows_to_upsert or presence_events:
                try:
                    with _db_connect(self.db_path) as conn:
                        if rows_to_upsert:
                            conn.executemany(
                                """INSERT OR REPLACE INTO lan_devices
                                   (mac, ip, hostname, vendor, custom_name, device_type, first_seen, last_seen, trusted, connected_router, connected_interface, router_manual, force_huawei)
                                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                                rows_to_upsert,
                            )
                        if presence_events:
                            conn.executemany(
                                "INSERT INTO device_presence_log (timestamp, mac, ip, device_name, event_type) VALUES (?, ?, ?, ?, ?)",
                                presence_events,
                            )
                except sqlite3.Error:
                    pass

            with self.lock:
                self.online_devices = discovered
                self.last_scan_time = now
        finally:
            with self.lock:
                self.scanning = False
        return True

    def _sync_router_topology_Internal(self, discovered: dict, db_existing: dict, now: float):
        """
        Discover all router/AP nodes on the subnet (Main Gateway + Bridged APs like HUAWEI WiFi BE3),
        query configured router APIs for live connected clients, and populate d['connected_router']
        and d['connected_interface'] for every device.
        """
        gw_ip = self.gateway_ip or ""
        gw_dev = next((d for d in discovered.values() if d.get("ip") == gw_ip), None)
        gw_name = "Main Router"
        if gw_dev:
            gw_name = gw_dev.get("custom_name") or gw_dev.get("hostname") or gw_dev.get("vendor") or f"Router ({gw_ip})"

        # Identify all router / bridged AP nodes among discovered or saved devices
        candidate_nodes = {}
        for mac, d in discovered.items():
            dip = d.get("ip") or ""
            if not dip:
                continue
            is_gw = dip == gw_ip
            is_router_dev = d.get("device_type") == "router" or dip in self.router_nodes
            v_low = (d.get("vendor") or "").lower()
            c_low = (d.get("custom_name") or "").lower()
            h_low = (d.get("hostname") or "").lower()
            if not is_router_dev and ("huawei" in v_low or "(ap)" in c_low or "wifi" in c_low or "re505" in h_low):
                is_router_dev = True
                d["device_type"] = "router"

            if is_gw or is_router_dev:
                saved_node = self.router_nodes.get(dip, {})
                r_type = saved_node.get("router_type") or "auto"
                friendly = saved_node.get("name") or d.get("custom_name") or d.get("hostname") or d.get("vendor") or dip
                if r_type == "auto" or not saved_node.get("name"):
                    if "sagemcom" in v_low or h_low == "gen8" or is_gw:
                        if r_type == "auto":
                            r_type = "sagemcom"
                    if "huawei" in v_low or r_type == "huawei":
                        hw_info = self._probe_huawei_deviceinfo(dip)
                        if hw_info:
                            r_type = "huawei"
                            hw_friendly = hw_info.get("FriendlyName") or hw_info.get("DeviceName") or ""
                            if hw_friendly and (not d.get("custom_name")):
                                friendly = f"{hw_friendly} (AP)" if not is_gw else hw_friendly
                                d["custom_name"] = friendly
                            d["device_type"] = "router"
                role = "gateway" if is_gw else "bridged_ap"
                default_user = "meo" if r_type == "sagemcom" else "admin"
                candidate_nodes[dip] = {
                    "ip": dip,
                    "mac": mac,
                    "name": friendly,
                    "router_type": r_type,
                    "role": role,
                    "username": saved_node.get("username") or default_user,
                    "password": saved_node.get("password") or "",
                    "last_sync": saved_node.get("last_sync") or 0.0,
                    "last_status": saved_node.get("last_status") or ("Password required for live Wi-Fi client list" if r_type in ("huawei", "sagemcom") else "Active"),
                    "client_count": saved_node.get("client_count") or 0,
                }
                if is_gw:
                    gw_name = friendly

        # Also preserve any manually configured router_nodes in the current subnet (deduplicated by MAC if DHCP IP changed)
        active_router_macs = {rn.get("mac"): rip for rip, rn in candidate_nodes.items() if rn.get("mac")}
        stale_router_ips = []
        for rip, rnode in list(self.router_nodes.items()):
            if rip not in candidate_nodes:
                rmac = rnode.get("mac") or ""
                if rmac and rmac in active_router_macs:
                    # Migrate any saved credentials to the new IP and drop the old IP
                    new_ip = active_router_macs[rmac]
                    if rnode.get("password") and not candidate_nodes[new_ip].get("password"):
                        candidate_nodes[new_ip]["password"] = rnode["password"]
                        candidate_nodes[new_ip]["username"] = rnode.get("username") or candidate_nodes[new_ip]["username"]
                    stale_router_ips.append(rip)
                else:
                    offline_node = dict(rnode)
                    offline_node["client_count"] = 0
                    if offline_node.get("last_status") == "Active":
                        offline_node["last_status"] = "Offline"
                    candidate_nodes[rip] = offline_node
        if stale_router_ips:
            try:
                with _db_connect(self.db_path) as conn:
                    conn.executemany("DELETE FROM router_nodes WHERE ip = ?", [(sip,) for sip in stale_router_ips])
            except sqlite3.Error:
                pass

        # Query live client lists from any router node that has a password configured
        bridged_wifi_clients = {}   # mac -> (router_name, interface_label)
        gateway_clients = {}        # mac -> (router_name, interface_label, is_wifi)
        router_seen_clients = {}    # mac -> {"ip": str, "name": str}
        bridged_router_names = []

        for rip, rnode in candidate_nodes.items():
            if rnode["role"] == "bridged_ap":
                bridged_router_names.append(rnode["name"])
            pwd = rnode.get("password") or ""
            rtype = rnode.get("router_type") or "auto"
            if not pwd:
                if rtype in ("huawei", "sagemcom"):
                    rnode["last_status"] = "Set admin password in Routers Setup to auto-sync Wi-Fi clients"
                continue
            if rtype == "huawei":
                ok, msg, clients = self._fetch_huawei_clients(rip, pwd, rnode.get("username") or "admin")
                rnode["last_sync"] = now
                rnode["last_status"] = msg if ok else f"Auth error: {msg}"
                if ok:
                    wifi_cnt = 0
                    for cmac, cinfo in clients.items():
                        # On a bridged AP, devices on its Wi-Fi radios (or all clients if it's the only synced router and not the gateway MAC)
                        if cinfo.get("is_wifi"):
                            bridged_wifi_clients[cmac] = (rnode["name"], cinfo.get("interface") or "Wi-Fi")
                            router_seen_clients[cmac] = {
                                "ip": cinfo.get("ip") or "",
                                "name": cinfo.get("name") or "",
                            }
                            wifi_cnt += 1
                    rnode["client_count"] = wifi_cnt
                    rnode["last_status"] = f"Synced {wifi_cnt} Wi-Fi device(s)"
            elif rtype == "sagemcom":
                if not self.sagemcom_api_lock.acquire(blocking=False):
                    # Sagemcom is currently reloading its Wi-Fi MAC filter in the background; reuse cached client list
                    clients = dict(self.sagemcom_last_clients)
                    rnode["last_status"] = f"Applying Huawei Wi-Fi rule ({len(clients)} cached device(s))"
                    for cmac, cinfo in clients.items():
                        gateway_clients[cmac] = (
                            rnode["name"],
                            cinfo.get("interface") or "Connected",
                            bool(cinfo.get("is_wifi")),
                        )
                        router_seen_clients.setdefault(cmac, {
                            "ip": cinfo.get("ip") or "",
                            "name": cinfo.get("name") or "",
                        })
                        if cinfo.get("name") and not router_seen_clients[cmac].get("name"):
                            router_seen_clients[cmac]["name"] = cinfo["name"]
                else:
                    try:
                        ok, msg, clients, denied_macs = self._fetch_sagemcom_clients(rip, pwd, rnode.get("username") or "meo")
                    finally:
                        self.sagemcom_api_lock.release()
                    rnode["last_sync"] = now
                    rnode["last_status"] = msg if ok else f"Auth error: {msg}"
                    if ok:
                        self.sagemcom_last_clients = dict(clients)
                        if denied_macs is not None and not self.sagemcom_worker_active:
                            self.sagemcom_denied_macs = set(denied_macs)
                            for dmac, dinfo in discovered.items():
                                if dmac not in self.force_huawei_pending and dmac not in self.sagemcom_desired_queue:
                                    dinfo["force_huawei"] = dmac in self.sagemcom_denied_macs
                        rnode["client_count"] = len(clients)
                        for cmac, cinfo in clients.items():
                            gateway_clients[cmac] = (
                                rnode["name"],
                                cinfo.get("interface") or "Connected",
                                bool(cinfo.get("is_wifi")),
                            )
                            router_seen_clients.setdefault(cmac, {
                                "ip": cinfo.get("ip") or "",
                                "name": cinfo.get("name") or "",
                            })
                            if cinfo.get("name") and not router_seen_clients[cmac].get("name"):
                                router_seen_clients[cmac]["name"] = cinfo["name"]

        # Merge any active Wi-Fi/LAN clients reported by the router APIs into discovered
        # (e.g. phones in Android Doze / iOS sleep mode that ignore ICMP ping sweeps from This PC)
        for rmac, rinfo in router_seen_clients.items():
            rip_addr = (rinfo.get("ip") or "").strip()
            rname = (rinfo.get("name") or "").strip()
            if rmac in discovered:
                discovered[rmac]["online"] = True
                discovered[rmac]["state"] = "ONLINE"
                discovered[rmac]["last_seen"] = now
                if rip_addr and not discovered[rmac].get("ip"):
                    discovered[rmac]["ip"] = rip_addr
                if rname:
                    discovered[rmac]["hostname"] = self._pick_best_hostname(
                        discovered[rmac].get("hostname", ""), rname
                    )
            else:
                prev = db_existing.get(rmac, {})
                use_ip = rip_addr or prev.get("ip") or ""
                if not use_ip:
                    continue
                best_host = self._pick_best_hostname(prev.get("hostname", ""), rname)
                vendor = self._lookup_vendor(rmac) or prev.get("vendor", "Network Device")
                custom_name = prev.get("custom_name", "")
                dev_type = self._infer_device_type(use_ip, self.gateway_ip, self.local_ip, best_host, vendor, custom_name)
                discovered[rmac] = {
                    "mac": rmac,
                    "ip": use_ip,
                    "state": "ONLINE",
                    "online": True,
                    "ping_ms": None,
                    "hostname": best_host,
                    "vendor": vendor,
                    "device_type": dev_type,
                    "custom_name": custom_name,
                    "first_seen": prev.get("first_seen", now),
                    "last_seen": now,
                    "trusted": prev.get("trusted", True),
                    "connected_router": prev.get("connected_router", ""),
                    "connected_interface": prev.get("connected_interface", ""),
                    "router_manual": prev.get("router_manual", False),
                    "force_huawei": rmac in self.sagemcom_denied_macs if self.sagemcom_denied_macs else prev.get("force_huawei", False),
                }

        any_bridged_synced = any(
            r["role"] == "bridged_ap" and (r.get("password") or "") and "Synced" in (r.get("last_status") or "")
            for r in candidate_nodes.values()
        )
        single_bridged_name = bridged_router_names[0] if len(bridged_router_names) == 1 else ""

        # Assign connected_router and connected_interface to each device
        for mac, d in discovered.items():
            dip = d.get("ip") or ""

            if dip == gw_ip:
                d["connected_router"] = "Main Gateway"
                d["connected_interface"] = "WAN / Fiber Uplink"
                d["router_manual"] = False
                continue

            if dip in candidate_nodes and candidate_nodes[dip]["role"] == "bridged_ap":
                d["connected_router"] = gw_name
                # Check if gateway reported which LAN port this bridged AP is on
                gw_c = gateway_clients.get(mac)
                d["connected_interface"] = f"Bridged Mode ({gw_c[1]})" if gw_c else "Bridged Mode (Ethernet)"
                d["router_manual"] = False
                continue

            if mac in bridged_wifi_clients:
                r_lbl, iface_lbl = bridged_wifi_clients[mac]
                d["connected_router"] = r_lbl
                d["connected_interface"] = iface_lbl
                d["router_manual"] = False
                continue

            if d.get("router_manual") and d.get("connected_router"):
                if not d.get("connected_interface") and mac in gateway_clients:
                    d["connected_interface"] = gateway_clients[mac][1]
                continue

            if d.get("force_huawei"):
                huawei_ap_name = next((n for n in bridged_router_names if "huawei" in n.lower()), "")
                if huawei_ap_name:
                    d["connected_router"] = huawei_ap_name
                    if not d.get("connected_interface") or "Fibergateway" in d.get("connected_interface", ""):
                        d["connected_interface"] = "Wi-Fi (Pinned to Huawei)"
                    continue

            if mac in gateway_clients:
                r_lbl, iface_lbl, is_wifi = gateway_clients[mac]
                if is_wifi:
                    # Directly connected to the Main Gateway's Wi-Fi
                    d["connected_router"] = r_lbl
                    d["connected_interface"] = iface_lbl
                    continue
                else:
                    # Connected via Ethernet port on Main Gateway.
                    # If no bridged AP is synced yet, and this is a wireless phone/tablet/IoT device while a single bridged AP exists,
                    # check if it's This PC (wired) vs a bridged AP client
                    if dip == self.local_ip:
                        d["connected_router"] = r_lbl
                        d["connected_interface"] = iface_lbl
                        continue
                    if any_bridged_synced:
                        # Bridged AP is synced and this device wasn't on its Wi-Fi -> it's genuinely on the Main Gateway!
                        d["connected_router"] = r_lbl
                        d["connected_interface"] = iface_lbl
                        continue
                    # Bridged AP is not synced, so Sagemcom sees bridged AP clients on its Ethernet switch port
                    d["connected_router"] = r_lbl
                    d["connected_interface"] = iface_lbl
                    continue

            # Fallback when neither router's API has reported this MAC yet
            if dip == self.local_ip:
                d["connected_router"] = gw_name
                d["connected_interface"] = f"Ethernet ({self.local_iface or 'LAN'})"
            elif any_bridged_synced:
                # If the bridged AP is actively synced and didn't claim this MAC on its Wi-Fi, then it must be on the Main Gateway!
                d["connected_router"] = gw_name
                d["connected_interface"] = "Wi-Fi / LAN"
            elif len(bridged_router_names) >= 1 and not gateway_clients:
                # Multiple routers exist on the same Layer-2 subnet, but admin password hasn't been entered yet
                huawei_ap = next((n for n in bridged_router_names if "huawei" in n.lower()), bridged_router_names[0])
                d["connected_router"] = f"{gw_name} / {huawei_ap}"
                d["connected_interface"] = "Setup Router Login to auto-detect AP"
            elif not d.get("connected_router"):
                d["connected_router"] = gw_name
                d["connected_interface"] = "LAN / Wi-Fi"

        # Also update any offline devices in db_existing that weren't in discovered during a quick scan
        db_updates = []
        for mac, prev in db_existing.items():
            if mac in discovered or prev.get("router_manual"):
                continue
            dip = prev.get("ip") or ""
            new_cr = ""
            new_ci = ""
            if mac in bridged_wifi_clients:
                new_cr, new_ci = bridged_wifi_clients[mac]
            elif mac in gateway_clients:
                new_cr, new_ci, _ = gateway_clients[mac]
            elif any_bridged_synced and dip not in (gw_ip, self.local_ip):
                new_cr, new_ci = gw_name, "Wi-Fi / LAN"
            if new_cr and (new_cr != prev.get("connected_router") or new_ci != prev.get("connected_interface")):
                db_updates.append((new_cr, new_ci, mac))
        if db_updates:
            try:
                with _db_connect(self.db_path) as conn:
                    conn.executemany(
                        "UPDATE lan_devices SET connected_router = ?, connected_interface = ? WHERE mac = ? AND router_manual = 0",
                        db_updates,
                    )
            except sqlite3.Error:
                pass

        # Update client counts per router node based on assigned online devices
        counts_by_name = collections.Counter()
        for d in discovered.values():
            if d.get("online") and d.get("connected_router"):
                counts_by_name[d["connected_router"]] += 1
        for rip, rnode in candidate_nodes.items():
            if rnode["name"] in counts_by_name:
                rnode["client_count"] = counts_by_name[rnode["name"]]
                if (rnode.get("password") or "") and "Synced" in (rnode.get("last_status") or ""):
                    rnode["last_status"] = f"Synced {rnode['client_count']} connected device(s)"

        self.router_nodes = candidate_nodes
        try:
            with _db_connect(self.db_path) as conn:
                conn.executemany(
                    """INSERT OR REPLACE INTO router_nodes
                       (ip, mac, name, router_type, role, username, password, last_sync, last_status, client_count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    [
                        (
                            r["ip"],
                            r.get("mac", ""),
                            r.get("name", ""),
                            r.get("router_type", "auto"),
                            r.get("role", "router"),
                            r.get("username", "admin"),
                            r.get("password", ""),
                            float(r.get("last_sync", 0.0)),
                            r.get("last_status", ""),
                            int(r.get("client_count", 0)),
                        )
                        for r in candidate_nodes.values()
                    ],
                )
        except sqlite3.Error:
            pass

    def configure_router_node(
        self,
        ip: str,
        name: str = "",
        router_type: str = "",
        role: str = "",
        username: str = "",
        password: str = None,
    ) -> dict:
        """Save router/AP credentials or settings and immediately test/sync its client list."""
        clean_ip = (ip or "").strip()
        if not clean_ip:
            return {"ok": False, "error": "Router IP address is required."}

        with self.lock:
            existing = dict(self.router_nodes.get(clean_ip, {}))

        r_name = (name or existing.get("name") or clean_ip).strip()[:60]
        r_type = (router_type or existing.get("router_type") or "auto").strip().lower()
        r_role = (role or existing.get("role") or ("gateway" if clean_ip == self.gateway_ip else "bridged_ap")).strip()
        r_user = (username or existing.get("username") or ("meo" if r_type == "sagemcom" else "admin")).strip()
        r_pass = existing.get("password", "") if (password is None or password == "********") else password.strip()

        if r_type == "auto":
            if clean_ip == self.gateway_ip:
                r_type = "sagemcom"
            elif self._probe_huawei_deviceinfo(clean_ip):
                r_type = "huawei"

        node = {
            "ip": clean_ip,
            "mac": existing.get("mac", ""),
            "name": r_name,
            "router_type": r_type,
            "role": r_role,
            "username": r_user,
            "password": r_pass,
            "last_sync": existing.get("last_sync", 0.0),
            "last_status": existing.get("last_status", ""),
            "client_count": existing.get("client_count", 0),
        }
        with self.lock:
            self.router_nodes[clean_ip] = node

        try:
            with _db_connect(self.db_path) as conn:
                conn.execute(
                    """INSERT OR REPLACE INTO router_nodes
                       (ip, mac, name, router_type, role, username, password, last_sync, last_status, client_count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        node["ip"],
                        node["mac"],
                        node["name"],
                        node["router_type"],
                        node["role"],
                        node["username"],
                        node["password"],
                        node["last_sync"],
                        node["last_status"],
                        node["client_count"],
                    ),
                )
        except sqlite3.Error:
            pass

        # Run a quick non-sweep scan to immediately sync the router API and update device assignments
        self.run_scan(full_sweep=False)
        with self.lock:
            updated = dict(self.router_nodes.get(clean_ip, node))
        safe_node = dict(updated)
        safe_node["has_password"] = bool(safe_node.pop("password", ""))
        ok = "Auth error" not in (safe_node.get("last_status") or "")
        return {"ok": ok, "router": safe_node, "message": safe_node.get("last_status") or "Saved"}

    def set_device_router(self, mac: str, router_name: str, interface: str = "", manual: bool = True) -> bool:
        """Manually assign or reset which router/AP a device is connected to."""
        mac_u = (mac or "").upper().strip()
        if not mac_u:
            return False
        clean_router = (router_name or "").strip()[:60]
        clean_iface = (interface or "").strip()[:40]
        is_manual = 1 if (manual and clean_router) else 0
        try:
            with _db_connect(self.db_path) as conn:
                conn.execute(
                    "UPDATE lan_devices SET connected_router = ?, connected_interface = ?, router_manual = ? WHERE mac = ?",
                    (clean_router, clean_iface, is_manual, mac_u),
                )
            with self.lock:
                if mac_u in self.online_devices:
                    self.online_devices[mac_u]["connected_router"] = clean_router
                    if clean_iface or not is_manual:
                        self.online_devices[mac_u]["connected_interface"] = clean_iface
                    self.online_devices[mac_u]["router_manual"] = bool(is_manual)
            if not is_manual:
                self.run_scan(full_sweep=False)
            return True
        except sqlite3.Error:
            return False

    def set_force_huawei(self, mac: str, forced: bool) -> dict:
        """
        Force a stationary Wi-Fi device to connect to the HUAWEI WiFi BE3 AP by adding/removing
        its MAC address in the Sagemcom FiberGateway's hardware Wi-Fi MAC Deny List (2.4GHz + 5GHz).
        Because Sagemcom reloads its Broadcom wireless daemon when MAC rules change (~25s),
        the state is persisted immediately and the hardware rule is applied asynchronously.
        """
        mac_u = (mac or "").upper().strip()
        if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac_u):
            return {"ok": False, "error": "Valid device MAC address is required."}

        with self.lock:
            gw_node = None
            hw_node = None
            for rn in self.router_nodes.values():
                if rn.get("router_type") == "sagemcom" or rn.get("role") == "gateway":
                    gw_node = dict(rn)
                if rn.get("router_type") == "huawei" or "huawei" in (rn.get("name") or "").lower():
                    hw_node = dict(rn)
            router_macs = {rn.get("mac", "").upper() for rn in self.router_nodes.values() if rn.get("mac")}

        if mac_u in router_macs or mac_u == self.expected_gateway_mac:
            return {"ok": False, "error": "Cannot apply Wi-Fi steering to a router or access point."}

        if not gw_node or not gw_node.get("password"):
            return {
                "ok": False,
                "error": "Main FiberGateway password is not configured in Routers Setup.",
            }

        target_forced = bool(forced)
        hw_name = (hw_node.get("name") if hw_node else None) or "HUAWEI WiFi BE3 (AP)"
        try:
            with _db_connect(self.db_path) as conn:
                if target_forced:
                    conn.execute(
                        "UPDATE lan_devices SET force_huawei = 1, router_manual = 0 WHERE mac = ?",
                        (mac_u,),
                    )
                else:
                    conn.execute(
                        "UPDATE lan_devices SET force_huawei = 0 WHERE mac = ?",
                        (mac_u,),
                    )
        except sqlite3.Error as e:
            return {"ok": False, "error": f"Database error: {e}"}

        with self.lock:
            self.force_huawei_pending[mac_u] = target_forced
            self.sagemcom_desired_queue[mac_u] = target_forced
            if target_forced:
                self.sagemcom_denied_macs.add(mac_u)
            else:
                self.sagemcom_denied_macs.discard(mac_u)
            if mac_u in self.online_devices:
                self.online_devices[mac_u]["force_huawei"] = target_forced
                if target_forced:
                    self.online_devices[mac_u]["router_manual"] = False
                    self.online_devices[mac_u]["connected_router"] = hw_name
            should_spawn = not self.sagemcom_worker_active
            if should_spawn:
                self.sagemcom_worker_active = True

        if should_spawn:
            threading.Thread(
                target=self._apply_sagemcom_mac_deny_worker,
                args=(gw_node["ip"], gw_node.get("username") or "meo", gw_node["password"], hw_name),
                daemon=True,
            ).start()

        action_msg = (
            f"Pinned {mac_u} to {hw_name} (denying FiberGateway Wi-Fi 2.4GHz/5GHz; radio reload takes ~25s)."
            if target_forced
            else f"Unpinned {mac_u} from {hw_name} (re-allowing FiberGateway Wi-Fi; radio reload takes ~25s)."
        )
        return {"ok": True, "forced": target_forced, "pending": True, "message": action_msg}

    def _wait_sagemcom_ready(self, ip: str, max_wait: float = 45.0) -> bool:
        """Poll Sagemcom /ss-json/fgw.nonce.json until micro_httpd finishes its wireless daemon reload."""
        deadline = time.time() + max_wait
        url = f"http://{ip}/ss-json/fgw.nonce.json"
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=2.5) as r:
                    if r.status == 200:
                        return True
            except Exception:
                pass
            time.sleep(2.0)
        return False

    def _sagemcom_mutate_cmd(
        self,
        ip: str,
        username: str,
        password: str,
        method: str,
        path: str,
        payload: dict,
        on_dispatched=None,
    ) -> bool:
        """
        Execute a state-changing request (POST/PUT/DELETE) on Sagemcom fwmngt.cmd.
        Note: Sagemcom fwmngt.cmd reloads the Broadcom wireless daemon synchronously before closing
        the HTTP response, so a 1.2s request send/wait followed by _wait_sagemcom_ready cleanly completes.
        """
        self._wait_sagemcom_ready(ip, max_wait=35.0)
        ok, _, opener, base_url, xsrf_token = self._sagemcom_open_session(ip, password, username)
        if not ok or not opener:
            return False
        headers = {
            "X-XSRF-TOKEN": xsrf_token,
            "Content-Type": "application/json;charset=UTF-8",
            "Accept": "application/json, text/plain, */*",
        }
        data_bytes = json.dumps(payload).encode("utf-8")
        try:
            req = urllib.request.Request(
                f"{base_url}{path}",
                data=data_bytes,
                headers=headers,
                method=method,
            )
            with opener.open(req, timeout=1.2) as resp:
                resp.read()
        except TimeoutError:
            # Expected when fwmngt.cmd blocks micro_httpd while reloading Broadcom wl driver
            pass
        except urllib.error.URLError as ue:
            if not isinstance(getattr(ue, "reason", None), TimeoutError):
                return False
        except Exception:
            pass
        if on_dispatched:
            try:
                on_dispatched()
            except Exception:
                pass
        time.sleep(1.0)
        return self._wait_sagemcom_ready(ip, max_wait=45.0)

    def _apply_sagemcom_mac_deny_worker(
        self, ip: str, username: str, password: str, hw_name: str = "HUAWEI WiFi BE3 (AP)"
    ):
        """Serialized batch worker that coalesces all queued Sagemcom Wi-Fi MAC Filter updates."""
        try:
            with self.sagemcom_api_lock:
                while True:
                    with self.lock:
                        if not self.sagemcom_desired_queue:
                            break
                        batch = dict(self.sagemcom_desired_queue)
                        self.sagemcom_desired_queue.clear()

                    self._wait_sagemcom_ready(ip, max_wait=35.0)
                    ok, _, opener, base_url, xsrf_token = self._sagemcom_open_session(ip, password, username)
                    if not ok or not opener:
                        for bmac in batch:
                            with self.lock:
                                self.force_huawei_pending.pop(bmac, None)
                        break

                    headers = {"Accept": "application/json, text/plain, */*", "X-XSRF-TOKEN": xsrf_token}
                    mf_obj = {}
                    try:
                        req_mf = urllib.request.Request(
                            f"{base_url}/fwmngt.cmd?request=mac-filtering",
                            headers=headers,
                        )
                        with opener.open(req_mf, timeout=4.0) as rmf:
                            mf_obj = json.loads(rmf.read().decode("utf-8", errors="ignore"))
                    finally:
                        try:
                            opener.open(urllib.request.Request(f"{base_url}/logout.cmd", headers=headers), timeout=2.0).read()
                        except Exception:
                            pass

                    m24 = int(mf_obj.get("mode_2_4", 0) or 0)
                    m5 = int(mf_obj.get("mode_5", 0) or 0)
                    raw_list = mf_obj.get("macFltList") or []
                    existing_by_mac = {}
                    for item in raw_list:
                        if isinstance(item, dict) and item.get("mac"):
                            existing_by_mac[item["mac"].upper().strip()] = int(item.get("band", 3) or 3)

                    for mac_u, target_forced in batch.items():
                        def _clear_one(m=mac_u):
                            with self.lock:
                                if m not in self.sagemcom_desired_queue:
                                    self.force_huawei_pending.pop(m, None)

                        if target_forced:
                            if existing_by_mac.get(mac_u) != 3:
                                self._sagemcom_mutate_cmd(
                                    ip,
                                    username,
                                    password,
                                    "POST",
                                    "/fwmngt.cmd?request=mac-filtering-rule",
                                    {"band": 3, "mac": mac_u},
                                    on_dispatched=_clear_one,
                                )
                                existing_by_mac[mac_u] = 3
                            else:
                                _clear_one()
                        else:
                            if mac_u in existing_by_mac:
                                band_val = existing_by_mac.pop(mac_u)
                                self._sagemcom_mutate_cmd(
                                    ip,
                                    username,
                                    password,
                                    "DELETE",
                                    "/fwmngt.cmd?request=mac-filtering-rule",
                                    {"band": band_val, "mac": mac_u},
                                    on_dispatched=_clear_one,
                                )
                            else:
                                _clear_one()

                    # Adjust global filter mode once per batch
                    if existing_by_mac:
                        if (m24 != 2 or m5 != 2) and m24 != 1 and m5 != 1:
                            self._sagemcom_mutate_cmd(
                                ip,
                                username,
                                password,
                                "PUT",
                                "/fwmngt.cmd?request=mac-filtering",
                                {"mode_2_4": 2, "mode_5": 2},
                            )
                    else:
                        if m24 == 2 or m5 == 2:
                            self._sagemcom_mutate_cmd(
                                ip,
                                username,
                                password,
                                "PUT",
                                "/fwmngt.cmd?request=mac-filtering",
                                {"mode_2_4": 0, "mode_5": 0},
                            )
        finally:
            with self.lock:
                self.sagemcom_worker_active = False
                for m in list(self.force_huawei_pending.keys()):
                    if m not in self.sagemcom_desired_queue:
                        self.force_huawei_pending.pop(m, None)
            for _ in range(12):
                if not self.scanning:
                    break
                time.sleep(0.5)
            self.run_scan(full_sweep=False)

    def rename_device(self, mac: str, custom_name: str) -> bool:
        mac_u = mac.upper().strip()
        clean_name = custom_name.strip()[:60]
        try:
            with _db_connect(self.db_path) as conn:
                conn.execute("UPDATE lan_devices SET custom_name = ? WHERE mac = ?", (clean_name, mac_u))
            with self.lock:
                if mac_u in self.online_devices:
                    self.online_devices[mac_u]["custom_name"] = clean_name
            return True
        except sqlite3.Error:
            return False

    def set_device_trust(self, mac: str, trusted: bool) -> bool:
        mac_u = mac.upper().strip()
        try:
            with _db_connect(self.db_path) as conn:
                conn.execute("UPDATE lan_devices SET trusted = ? WHERE mac = ?", (1 if trusted else 0, mac_u))
            with self.lock:
                if mac_u in self.online_devices:
                    self.online_devices[mac_u]["trusted"] = bool(trusted)
            return True
        except sqlite3.Error:
            return False

    def wake_on_lan(self, mac: str) -> tuple:
        clean_hex = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
        if len(clean_hex) != 12:
            return False, "Invalid MAC address format for Wake-on-LAN."
        try:
            mac_bytes = bytes.fromhex(clean_hex)
            magic_packet = b"\xff" * 6 + mac_bytes * 16
            bcast_targets = {"255.255.255.255"}
            if self.subnet_cidr:
                try:
                    net = ipaddress.IPv4Network(self.subnet_cidr, strict=False)
                    bcast_targets.add(str(net.broadcast_address))
                except Exception:
                    pass
            if self.local_ip and "." in self.local_ip:
                bcast_targets.add(".".join(self.local_ip.split(".")[:3]) + ".255")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                for bcast_ip in bcast_targets:
                    try:
                        s.sendto(magic_packet, (bcast_ip, 9))
                    except OSError:
                        pass
            return True, f"Sent Wake-on-LAN magic packet to {mac.upper()}."
        except Exception as e:
            return False, str(e)

    def get_status(self) -> dict:
        with self.lock:
            scanning = self.scanning
            last_scan = self.last_scan_time
            live_map = dict(self.online_devices)

        all_devices = []
        seen_macs = set()
        active_ip_owner = {
            d["ip"]: m for m, d in live_map.items() if d.get("online") and d.get("ip")
        }
        subnet_net = None
        if self.subnet_cidr:
            try:
                subnet_net = ipaddress.IPv4Network(self.subnet_cidr, strict=False)
            except ValueError:
                subnet_net = None

        # Merge live devices with historical SQLite devices (filtering out stale offline ghosts from old subnets)
        try:
            with _db_connect(self.db_path) as conn:
                cur = conn.execute(
                    "SELECT mac, ip, hostname, vendor, custom_name, device_type, first_seen, last_seen, trusted, connected_router, connected_interface, router_manual, force_huawei FROM lan_devices"
                )
                for r in cur.fetchall():
                    mac = r[0]
                    live = live_map.get(mac)
                    dev_ip = (live["ip"] if live else r[1]) or ""
                    if not live and subnet_net is not None and dev_ip:
                        try:
                            if ipaddress.ip_address(dev_ip) not in subnet_net:
                                continue
                        except ValueError:
                            pass
                    seen_macs.add(mac)
                    trusted_val = bool(r[8]) if r[8] is not None else True
                    conn_router = (live.get("connected_router") if live else None) or r[9] or ""
                    conn_iface = (live.get("connected_interface") if live else None) or r[10] or ""
                    r_manual = (live.get("router_manual") if live else None) if (live and "router_manual" in live) else bool(r[11])
                    f_huawei = (
                        self.force_huawei_pending[mac]
                        if mac in self.force_huawei_pending
                        else (
                            (live.get("force_huawei") if (live and "force_huawei" in live) else None)
                            if (live and "force_huawei" in live)
                            else (bool(r[12]) if len(r) > 12 and r[12] is not None else (mac in self.sagemcom_denied_macs))
                        )
                    )
                    gw_node = self.router_nodes.get(self.gateway_ip, {})
                    gw_display_name = gw_node.get("name") or "GEN8"
                    hw_node = next((rn for rn in self.router_nodes.values() if rn.get("role") == "bridged_ap" and "huawei" in (rn.get("name") or "").lower()), None)
                    hw_synced = bool(hw_node and hw_node.get("password") and "Synced" in (hw_node.get("last_status") or ""))
                    if not r_manual and dev_ip not in (self.gateway_ip, self.local_ip):
                        if hw_synced and ("/" in conn_router or conn_router == "GEN8"):
                            conn_router = gw_display_name
                            if not conn_iface or "Setup Router Login" in conn_iface:
                                conn_iface = "Wi-Fi / LAN"
                        elif not hw_synced and hw_node and conn_router == "GEN8" and r[5] != "router":
                            conn_router = f"{gw_display_name} / {hw_node['name']}"
                            conn_iface = "Setup Router Login to auto-detect AP"
                    if not conn_router:
                        conn_router = gw_display_name
                        conn_iface = conn_iface or "LAN / Wi-Fi"
                    if f_huawei and hw_node and not r_manual:
                        conn_router = hw_node.get("name") or "HUAWEI WiFi BE3 (AP)"
                        if not conn_iface or "Fibergateway" in conn_iface or "LAN" in conn_iface:
                            conn_iface = "Wi-Fi (Pinned to Huawei)"
                    is_online_now = bool(live and live.get("online"))
                    if not is_online_now and dev_ip in active_ip_owner and active_ip_owner[dev_ip] != mac:
                        # DHCP reassigned this IP to a different currently online MAC
                        dev_ip = f"{dev_ip} (historical)"
                    all_devices.append({
                        "mac": mac,
                        "ip": dev_ip,
                        "hostname": (live.get("hostname") if live else None) or r[2] or "",
                        "vendor": (live.get("vendor") if live else None) or r[3] or "Network Device",
                        "custom_name": (live.get("custom_name") if live else None) or r[4] or "",
                        "device_type": (live.get("device_type") if live else None) or r[5] or "device",
                        "first_seen": r[6],
                        "last_seen": (live.get("last_seen") if live else None) or r[7],
                        "online": bool(live and live.get("online")),
                        "state": (live.get("state") if live else None) or "OFFLINE",
                        "ping_ms": live.get("ping_ms") if live else None,
                        "trusted": live.get("trusted", trusted_val) if live else trusted_val,
                        "connected_router": conn_router,
                        "connected_interface": conn_iface,
                        "router_manual": bool(r_manual),
                        "force_huawei": bool(f_huawei),
                        "force_huawei_pending": mac in self.force_huawei_pending,
                    })
        except sqlite3.Error:
            pass

        for mac, live in live_map.items():
            if mac not in seen_macs:
                all_devices.append({
                    "mac": mac,
                    "ip": live.get("ip", ""),
                    "hostname": live.get("hostname", ""),
                    "vendor": live.get("vendor") or self._lookup_vendor(mac) or "Network Device",
                    "custom_name": live.get("custom_name", ""),
                    "device_type": live.get("device_type") or ("router" if live.get("ip") == self.gateway_ip else "device"),
                    "first_seen": live.get("first_seen", last_scan or time.time()),
                    "last_seen": live.get("last_seen", last_scan or time.time()),
                    "online": bool(live.get("online", True)),
                    "state": live.get("state", "ONLINE"),
                    "ping_ms": live.get("ping_ms"),
                    "trusted": bool(live.get("trusted", True)),
                    "connected_router": live.get("connected_router", ""),
                    "connected_interface": live.get("connected_interface", ""),
                    "router_manual": bool(live.get("router_manual", False)),
                    "force_huawei": bool(live.get("force_huawei", False)),
                    "force_huawei_pending": mac in self.force_huawei_pending,
                })

        # Sort: Gateway Router first, Bridged Routers/APs second, This PC third, Online devices next, then by IP address number
        def sort_key(d):
            ip_parts = [int(x) for x in d["ip"].split(".") if x.isdigit()] if d.get("ip") else [999]
            if d.get("ip") == self.gateway_ip:
                role_priority = 0
            elif d.get("device_type") == "router":
                role_priority = 1
            elif d.get("device_type") == "this_pc":
                role_priority = 2
            else:
                role_priority = 3
            return (not d.get("online", False), role_priority, ip_parts)

        all_devices.sort(key=sort_key)

        presence_log = []
        try:
            with _db_connect(self.db_path) as conn:
                cur_p = conn.execute(
                    "SELECT timestamp, mac, ip, device_name, event_type FROM device_presence_log ORDER BY timestamp DESC LIMIT 25"
                )
                for r in cur_p.fetchall():
                    presence_log.append({
                        "timestamp": r[0],
                        "mac": r[1],
                        "ip": r[2],
                        "device_name": r[3],
                        "event_type": r[4],
                    })
        except sqlite3.Error:
            pass

        router_dev = next((d for d in all_devices if d.get("ip") == self.gateway_ip or d.get("device_type") == "router"), None)
        with self.lock:
            raw_nodes = [dict(v) for v in self.router_nodes.values()]
        device_ip_by_mac = {d.get("mac"): d.get("ip") for d in all_devices if d.get("mac") and d.get("ip")}
        routers_list = []
        seen_router_macs = set()
        for rn in raw_nodes:
            rip = rn.get("ip") or ""
            rmac = rn.get("mac") or ""
            if rmac and rmac in device_ip_by_mac and device_ip_by_mac[rmac] != rip:
                continue
            if rmac and rmac in seen_router_macs:
                continue
            if subnet_net is not None and rip:
                try:
                    if ipaddress.ip_address(rip) not in subnet_net:
                        continue
                except ValueError:
                    pass
            if rmac:
                seen_router_macs.add(rmac)
            rn_safe = dict(rn)
            rn_safe["has_password"] = bool(rn_safe.pop("password", ""))
            routers_list.append(rn_safe)
        routers_list.sort(key=lambda x: (x.get("role") != "gateway", x.get("ip") or ""))

        return {
            "scanning": scanning,
            "last_scan": last_scan,
            "subnet": self.subnet_cidr or "192.168.1.0/24",
            "gateway_ip": self.gateway_ip or "192.168.1.254",
            "gateway_mac": self.expected_gateway_mac,
            "arp_spoof_alert": self.arp_spoof_alert,
            "router_name": (router_dev.get("custom_name") or router_dev.get("hostname") or router_dev.get("vendor") or "Home Router") if router_dev else "Home Router",
            "local_ip": self.local_ip,
            "total_devices": len(all_devices),
            "online_count": sum(1 for d in all_devices if d.get("online")),
            "routers": routers_list,
            "devices": all_devices,
            "presence_log": presence_log,
        }

    COMMON_DEVICE_PORTS = [
        (53, "DNS Server"),
        (80, "Web Interface (HTTP)"),
        (443, "Secure Web (HTTPS)"),
        (22, "SSH Remote Access"),
        (445, "Windows/SMB File Share"),
        (554, "RTSP Camera / Video Stream"),
        (631, "IPP Network Printer"),
        (5000, "UPnP / Synology / AirPlay"),
        (6668, "Tuya Smart Home Control"),
        (7000, "Apple AirPlay / Receiver"),
        (8008, "Google Cast / Chromecast"),
        (8009, "Google Cast TLS"),
        (8080, "Web Admin Panel (8080)"),
        (8443, "HTTPS Admin Panel (8443)"),
        (62078, "Apple iOS / HomePod Sync"),
    ]

    def inspect_device(self, ip: str, mac: str, scanner_ref, parental_ref) -> dict:
        """Deep inspect a single LAN device: ping, open services/ports, and live website/domain activity."""
        mac_u = (mac or "").upper()
        status = self.get_status()
        dev = next(
            (d for d in status["devices"] if (mac_u and d["mac"] == mac_u) or (not mac_u and ip and d["ip"] == ip)),
            None,
        )
        raw_ip = (dev["ip"] if dev else ip) or ""
        target_ip = raw_ip.split()[0] if raw_ip else ""
        ip_hijacked_by_other = " (historical)" in raw_ip

        # 1. Quick live ping check (skip if this offline device's historical DHCP IP is currently owned by another online MAC)
        ok, ping_ms = (self._ping_host(target_ip) if (target_ip and not ip_hijacked_by_other) else (False, None))

        # 2. Scan common device ports concurrently (with fast 0.35s timeout)
        open_services = []
        if target_ip and not ip_hijacked_by_other:
            def check_port(port_num, label):
                try:
                    with socket.create_connection((target_ip, port_num), timeout=0.35):
                        return {"port": port_num, "service": label}
                except OSError:
                    return None

            with concurrent.futures.ThreadPoolExecutor(max_workers=15) as pool:
                futs = [pool.submit(check_port, p, lbl) for p, lbl in self.COMMON_DEVICE_PORTS]
                for f in concurrent.futures.as_completed(futs):
                    res = f.result()
                    if res:
                        open_services.append(res)
            open_services.sort(key=lambda x: x["port"])

        # 3. Collect Website / Domain Activity for this device
        parental_info = parental_ref.get_status(client_ip=target_ip)
        dns_websites = parental_info["queries"]
        browser_websites = {}
        if target_ip == self.local_ip and scanner_ref and getattr(scanner_ref, "browser_inspector", None):
            browser_websites = scanner_ref.browser_inspector.get_accessed_websites(limit=80)

        # If inspecting This PC (or if This PC has active connections to/from this LAN IP), include live socket destinations!
        live_connections = []
        if scanner_ref and target_ip:
            snap = scanner_ref.get_snapshot(include_loopback=False)
            if target_ip == self.local_ip:
                # Group active websites/servers visited by This PC
                seen_hosts = set()
                for c in snap["connections"]:
                    info = c.get("ip_info") or {}
                    host = info.get("hostname") or c["remote_ip"]
                    org = info.get("org") or ""
                    label = f"{host} ({org})" if org and org != host else host
                    if label not in seen_hosts:
                        seen_hosts.add(label)
                        live_connections.append({
                            "app_name": c["app_name"],
                            "destination": host,
                            "org": org,
                            "service": c["service"],
                            "bytes_sent": c["bytes_sent"],
                            "bytes_received": c["bytes_received"],
                            "last_seen": c["last_seen"],
                        })
            else:
                # Check if This PC has any direct traffic with that LAN device IP
                for c in snap["connections"]:
                    if c["remote_ip"] == target_ip:
                        live_connections.append({
                            "app_name": c["app_name"],
                            "destination": f"{target_ip}:{c['remote_port']}",
                            "org": "Local LAN Connection",
                            "service": c["service"],
                            "bytes_sent": c["bytes_sent"],
                            "bytes_received": c["bytes_received"],
                            "last_seen": c["last_seen"],
                        })

        return {
            "device": dev or {"ip": target_ip, "mac": mac_u, "hostname": target_ip, "vendor": "Network Device"},
            "live_online": ok or (dev.get("online", False) if dev else False),
            "live_ping_ms": ping_ms if ping_ms is not None else (dev.get("ping_ms") if dev else None),
            "open_services": open_services,
            "dns_websites": dns_websites,
            "browser_websites": browser_websites,
            "live_connections": live_connections[:40],
            "parental": parental_info,
        }


class NetworkDiagnostics:
    """
    Continuous Ping/Stability monitor (Router & Internet packet loss),
    Hop-by-Hop Visual Traceroute, and DNS Server Speed Benchmark.
    """

    DNS_PROVIDERS = [
        ("Home Router", ""),  # filled dynamically with gateway_ip
        ("Cloudflare (1.1.1.1)", "1.1.1.1"),
        ("Cloudflare Family (1.1.1.3)", "1.1.1.3"),
        ("Google DNS (8.8.8.8)", "8.8.8.8"),
        ("Quad9 Security (9.9.9.9)", "9.9.9.9"),
        ("OpenDNS (208.67.222.222)", "208.67.222.222"),
    ]

    def __init__(self, ip_intel: IPIntelligence, lan_scanner: LANScanner, scanner_ref: NetworkScanner = None):
        self.ip_intel = ip_intel
        self.lan_scanner = lan_scanner
        self.scanner_ref = scanner_ref
        self.lock = threading.Lock()
        self.stability_samples = collections.deque(maxlen=60)
        self.gateway_sent = 0
        self.gateway_lost = 0
        self.internet_sent = 0
        self.internet_lost = 0
        self.last_dns_benchmark = []
        self.last_traceroute = {"target": "", "running": False, "hops": []}

        t = threading.Thread(target=self._stability_loop, daemon=True)
        t.start()

    def _stability_loop(self):
        while True:
            is_ui_active = True
            if self.scanner_ref is not None:
                is_ui_active = (time.time() - self.scanner_ref.last_client_poll) < 20.0
            gw_ip = self.lan_scanner.gateway_ip or "192.168.1.254"
            gw_ok, gw_rtt = self.lan_scanner._ping_host(gw_ip)
            net_ok, net_rtt = self.lan_scanner._ping_host("1.1.1.1")
            now = time.time()
            with self.lock:
                self.gateway_sent += 1
                if not gw_ok:
                    self.gateway_lost += 1
                self.internet_sent += 1
                if not net_ok:
                    self.internet_lost += 1
                self.stability_samples.append({
                    "ts": round(now, 1),
                    "gateway_rtt": gw_rtt,
                    "internet_rtt": net_rtt,
                    "gateway_ok": gw_ok,
                    "internet_ok": net_ok,
                })
            time.sleep(15.0 if is_ui_active else 60.0)

    def get_stability_status(self) -> dict:
        with self.lock:
            samples = list(self.stability_samples)
            if samples:
                gw_lost_recent = sum(1 for s in samples if not s.get("gateway_ok"))
                net_lost_recent = sum(1 for s in samples if not s.get("internet_ok"))
                gw_loss_pct = round((gw_lost_recent / len(samples)) * 100.0, 1)
                net_loss_pct = round((net_lost_recent / len(samples)) * 100.0, 1)
            else:
                gw_loss_pct = 0.0
                net_loss_pct = 0.0
            gw_rtts = [s["gateway_rtt"] for s in samples if s["gateway_rtt"] is not None]
            net_rtts = [s["internet_rtt"] for s in samples if s["internet_rtt"] is not None]
            return {
                "gateway_ip": self.lan_scanner.gateway_ip or "192.168.1.254",
                "gateway_avg_ms": round(sum(gw_rtts) / len(gw_rtts), 1) if gw_rtts else None,
                "gateway_loss_pct": gw_loss_pct,
                "internet_avg_ms": round(sum(net_rtts) / len(net_rtts), 1) if net_rtts else None,
                "internet_loss_pct": net_loss_pct,
                "samples": samples,
                "dns_benchmark": list(self.last_dns_benchmark),
                "traceroute": dict(self.last_traceroute),
            }

    def run_dns_benchmark(self) -> list:
        gw_ip = self.lan_scanner.gateway_ip or "192.168.50.1"
        test_domains = ["google.com", "cloudflare.com", "wikipedia.org"]

        def build_query(domain: str) -> bytes:
            header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
            return header + qname + b"\x00\x01\x00\x01"

        def test_server(label: str, server_ip: str):
            ip_to_use = server_ip or gw_ip
            times = []
            for dom in test_domains:
                pkt = build_query(dom)
                t0 = time.perf_counter()
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.settimeout(1.5)
                        s.sendto(pkt, (ip_to_use, 53))
                        s.recvfrom(1024)
                    times.append((time.perf_counter() - t0) * 1000.0)
                except OSError:
                    pass
            if not times:
                return {"provider": label, "ip": ip_to_use, "avg_ms": None, "min_ms": None, "status": "Timeout"}
            return {
                "provider": label,
                "ip": ip_to_use,
                "avg_ms": round(sum(times) / len(times), 1),
                "min_ms": round(min(times), 1),
                "status": "OK",
            }

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(test_server, lbl, sip) for lbl, sip in self.DNS_PROVIDERS]
            for f in concurrent.futures.as_completed(futs):
                results.append(f.result())

        results.sort(key=lambda x: (x["avg_ms"] is None, x["avg_ms"] if x["avg_ms"] is not None else 9999))
        with self.lock:
            self.last_dns_benchmark = results
        return results

    def run_traceroute(self, target: str) -> dict:
        clean_target = (target or "1.1.1.1").strip()
        if "://" in clean_target:
            clean_target = urllib.parse.urlparse(clean_target).netloc or clean_target
        clean_target = clean_target.split("/")[0].split(":")[0].strip()
        if not clean_target or clean_target.startswith("-") or not re.match(r"^[A-Za-z0-9.\-_]+$", clean_target):
            return {"target": clean_target, "error": "Invalid hostname or IPv4 address.", "hops": []}
        try:
            target_ip = socket.gethostbyname(clean_target)
        except Exception:
            return {"target": clean_target, "error": f"Could not resolve hostname '{clean_target}'", "hops": []}

        def probe_ttl(ttl: int):
            t0 = time.perf_counter()
            try:
                res = subprocess.run(
                    ["ping", "-c", "1", "-W", "1", "-t", str(ttl), target_ip],
                    capture_output=True,
                    text=True,
                    timeout=1.6,
                    check=False,
                )
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                out = res.stdout
                m_from = re.search(r"From\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out)
                m_time = re.search(r"time=([0-9.]+)\s*ms", out)
                if m_from:
                    hop_ip = m_from.group(1)
                    return {"ttl": ttl, "ip": hop_ip, "rtt_ms": elapsed_ms, "reached": hop_ip == target_ip}
                if res.returncode == 0:
                    rtt = round(float(m_time.group(1)), 1) if m_time else elapsed_ms
                    return {"ttl": ttl, "ip": target_ip, "rtt_ms": rtt, "reached": True}
            except Exception:
                pass
            return {"ttl": ttl, "ip": "*", "rtt_ms": None, "reached": False}

        max_hops = 18
        raw_hops = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=18) as pool:
            fut_map = {pool.submit(probe_ttl, ttl): ttl for ttl in range(1, max_hops + 1)}
            for fut in concurrent.futures.as_completed(fut_map):
                raw_hops.append(fut.result())
        raw_hops.sort(key=lambda x: x["ttl"])

        hops = []
        for h in raw_hops:
            hop_ip = h["ip"]
            if hop_ip != "*":
                info = self.ip_intel.get_info(hop_ip)
                h["hostname"] = info.get("hostname") or ""
                h["org"] = info.get("org") or ""
                h["country"] = info.get("country") or ""
            else:
                h["hostname"] = ""
                h["org"] = "No ICMP TTL reply (Stealth Router)"
                h["country"] = ""
            hops.append(h)
            if h["reached"]:
                break

        result = {"target": clean_target, "target_ip": target_ip, "running": False, "hops": hops}
        with self.lock:
            self.last_traceroute = result
        return result


class NetWatchHTTPHandler(BaseHTTPRequestHandler):
    scanner: NetworkScanner = None
    speedtester: SpeedtestRunner = None
    lan_scanner: LANScanner = None
    parental: ParentalDNSControl = None
    diagnostics: NetworkDiagnostics = None

    def log_message(self, format, *args):
        # Silence noisy per-second poll logs
        pass

    def _send_json(self, data: dict, status: int = 200):
        raw = json.dumps(data).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _send_static(self, file_path: Path, content_type: str):
        if not file_path.exists() or not file_path.is_file():
            try:
                self.send_error(404, "File Not Found")
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return
        raw = file_path.read_bytes()
        try:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/snapshot":
            include_loopback = qs.get("loopback", ["0"])[0] == "1"
            is_bg = qs.get("bg", ["0"])[0] == "1"
            self._send_json(self.scanner.get_snapshot(include_loopback=include_loopback, is_background=is_bg))
            return
        if path == "/api/history":
            self._send_json(self.scanner.get_history(limit=200))
            return
        if path == "/api/speedtest/status":
            self._send_json(self.speedtester.get_status())
            return
        if path == "/api/lan/status":
            data = self.lan_scanner.get_status()
            data["parental"] = self.parental.get_status()
            self._send_json(data)
            return
        if path == "/api/lan/inspect":
            ip = qs.get("ip", [""])[0]
            mac = qs.get("mac", [""])[0]
            self._send_json(self.lan_scanner.inspect_device(ip, mac, self.scanner, self.parental))
            return
        if path == "/api/parental/status":
            client_ip = qs.get("ip", [""])[0]
            self._send_json(self.parental.get_status(client_ip=client_ip))
            return
        if path == "/api/browser/websites":
            self._send_json(self.scanner.browser_inspector.get_accessed_websites(limit=100))
            return
        if path == "/api/usage":
            self._send_json(self.scanner.get_usage_ledger())
            return
        if path == "/api/security/ports":
            self._send_json({"ports": self.scanner.scan_listening_ports()})
            return
        if path == "/api/diagnostics/status":
            self._send_json(self.diagnostics.get_stability_status())
            return
        if path == "/api/parental/report":
            self._send_json(self.parental.get_family_report_card())
            return
        if path == "/api/parental/backup":
            self._send_json(self.parental.export_backup_config())
            return

        if path == "/remote":
            local_ip = self.lan_scanner.local_ip or "127.0.0.1"
            remote_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>NetWatch Mobile Parent Remote</title>
<style>
  body {{ background:#070b14; color:#f1f5f9; font-family:Inter,system-ui,sans-serif; margin:0; padding:16px; }}
  .card {{ background:#101729; border:1px solid rgba(148,163,184,0.16); border-radius:14px; padding:20px; margin-bottom:12px; box-shadow:0 12px 32px rgba(0,0,0,0.45); }}
  h1 {{ font-size:19px; color:#38bdf8; margin:0 0 4px; }}
  .sub {{ font-size:12.5px; color:#7c8ea6; margin-bottom:14px; }}
  .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; }}
  button {{ background:#131c31; color:#f1f5f9; border:1px solid rgba(56,189,248,0.35); padding:11px; border-radius:9px; font-weight:700; font-size:13.5px; cursor:pointer; transition:all 0.15s; }}
  button.primary {{ background:linear-gradient(135deg,#38bdf8,#10b981); color:#04080e; border:none; }}
  input {{ width:100%; box-sizing:border-box; background:#070b14; border:1px solid rgba(148,163,184,0.2); color:#f1f5f9; padding:10px 12px; border-radius:8px; margin-bottom:12px; }}
</style>
</head>
<body>
  <div class="card" style="max-width:540px;margin:24px auto">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
      <h1>📱 NetWatch Parent Remote</h1>
      <button onclick="location.href='/'" style="padding:7px 14px;font-size:12.5px">← Back to Dashboard</button>
    </div>
    <div class="sub">To control NetWatch from your phone on Home Wi-Fi, open: <strong style="color:#34d399;font-family:monospace">http://{local_ip}:{PORT}/remote</strong></div>
    <input type="password" id="pinIn" placeholder="Enter Parental PIN (if locked)" />
    <div class="grid">
      <button class="primary" onclick="act({{action:'pause',minutes:15}})">⏸️ Pause 15m</button>
      <button class="primary" onclick="act({{action:'pause',minutes:30}})">⏸️ Pause 30m</button>
      <button onclick="act({{action:'pause',minutes:0}})">▶️ Resume All</button>
      <button onclick="act({{action:'bonus_time',add_mins:15}})">⏱️ +15m Bonus</button>
      <button onclick="act({{action:'study_mode',enabled:true}})">🎓 Study Lock ON</button>
      <button onclick="act({{action:'study_mode',enabled:false}})">🎓 Study Lock OFF</button>
      <button onclick="genCode()">🎁 Generate Reward Code</button>
      <button onclick="location.href='/'">🖥️ Full Dashboard</button>
    </div>
    <div id="outMsg" style="margin-top:12px;font-size:13.5px;color:#34d399;font-weight:600"></div>
  </div>
  <script>
    async function act(payload) {{
      const pin = document.getElementById('pinIn').value.trim();
      const r = await fetch('/api/parental/block', {{
        method:'POST', headers:{{'Content-Type':'application/json'}},
        body: JSON.stringify({{...payload, pin}})
      }});
      const d = await r.json();
      document.getElementById('outMsg').textContent = r.ok ? '✓ Action Applied!' : (d.error || 'PIN Required');
    }}
    async function genCode() {{
      const pin = document.getElementById('pinIn').value.trim();
      const r = await fetch('/api/parental/block', {{
        method:'POST', headers:{{'Content-Type':'application/json'}},
        body: JSON.stringify({{action:'generate_reward', reward_type:'bonus_time', minutes:30, pin}})
      }});
      const d = await r.json();
      if (r.ok && d.reward_codes && d.reward_codes[0]) {{
        document.getElementById('outMsg').textContent = '🎁 Give Kid Code: ' + d.reward_codes[0].code + ' (+30m)';
      }}
    }}
  </script>
</body>
</html>""".encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(remote_html)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(remote_html)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return

        if path == "/blocked":
            raw_dom = qs.get("domain", ["Restricted Website"])[0]
            dom = html.escape(raw_dom, quote=True)
            cip = self.client_address[0]
            if cip.startswith("127."):
                cip = self.lan_scanner.local_ip or "127.0.0.1"
            html_page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Blocked by NetWatch Parental Control</title>
<style>
  body {{ background:#070b14; color:#f1f5f9; font-family:Inter,system-ui,sans-serif; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; padding:20px; }}
  .card {{ background:#101729; border:1px solid rgba(56,189,248,0.4); border-radius:16px; max-width:490px; width:100%; padding:28px; text-align:center; box-shadow:0 16px 40px rgba(0,0,0,0.6); }}
  .badge {{ display:inline-block; background:rgba(244,63,94,0.16); color:#fda4af; border:1px solid #f43f5e; padding:4px 12px; border-radius:99px; font-size:11.5px; font-weight:700; margin-bottom:12px; }}
  h1 {{ font-size:22px; margin:0 0 8px; color:#f1f5f9; }}
  p {{ color:#7c8ea6; font-size:13.5px; line-height:1.5; margin-bottom:18px; }}
  .domain-box {{ font-family:monospace; font-size:16px; color:#38bdf8; background:#070b14; border:1px solid rgba(148,163,184,0.18); padding:10px; border-radius:9px; margin-bottom:18px; word-break:break-all; }}
  input {{ width:100%; box-sizing:border-box; background:#070b14; border:1px solid rgba(148,163,184,0.2); color:#f1f5f9; padding:10px 12px; border-radius:8px; margin-bottom:10px; font-size:13.5px; }}
  button {{ width:100%; background:linear-gradient(135deg,#38bdf8,#10b981); color:#04080e; border:none; padding:11px; border-radius:9px; font-weight:700; font-size:14px; cursor:pointer; margin-bottom:8px; }}
  button:hover {{ filter:brightness(1.08); }}
  .msg {{ margin-top:10px; font-size:13px; color:#10b981; }}
  .divider {{ border-top:1px solid rgba(148,163,184,0.16); margin:16px 0; padding-top:14px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">🛡️ NETWATCH PARENTAL PROTECTION</div>
    <h1>Website Restricted</h1>
    <div class="domain-box" id="domText">{dom}</div>
    <p>This website or app is currently restricted by your family's NetWatch Parental Control rules, Bedtime/Homework schedule, or Daily Screen-Time limit.</p>
    <input type="text" id="reqDomain" value="{dom}" placeholder="Website domain (e.g. youtube.com)" />
    <input type="text" id="reqName" placeholder="Your name or device (e.g. Leo's PC)" />
    <input type="text" id="reqReason" placeholder="Reason for request (e.g. Needed for school project)" />
    <button id="reqBtn" onclick="sendReq()">🙋 Ask Parent to Unlock</button>
    <div class="divider">
      <div style="font-size:12.5px;font-weight:700;color:#6ee7b7;margin-bottom:8px">🎁 Have a Chore / Study Reward Code?</div>
      <div style="display:flex;gap:6px">
        <input type="text" id="rewardCodeIn" placeholder="Enter code (e.g. NW-123456)" style="margin-bottom:0" />
        <button onclick="redeemCode()" style="width:auto;padding:10px 16px;margin-bottom:0">Redeem</button>
      </div>
    </div>
    <div id="statusMsg" class="msg"></div>
    <button onclick="location.href='/'" style="margin-top:12px;background:#111815;color:#e6f4ed;border:1px solid #1a2921">← Back to NetWatch Dashboard</button>
  </div>
  <script>
    async function sendReq() {{
      const btn = document.getElementById('reqBtn');
      const domain = document.getElementById('reqDomain').value.trim();
      const device_name = document.getElementById('reqName').value.trim();
      const reason = document.getElementById('reqReason').value.trim();
      btn.disabled = true; btn.textContent = 'Sending request...';
      const r = await fetch('/api/parental/request_unlock', {{
        method: 'POST', headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{ domain, device_name, reason }})
      }});
      if (r.ok) {{
        btn.textContent = '✓ Request Sent to Parent!';
        document.getElementById('statusMsg').textContent = 'A notification was sent to the NetWatch dashboard.';
      }} else {{
        btn.disabled = false; btn.textContent = '🙋 Ask Parent to Unlock';
      }}
    }}
    async function redeemCode() {{
      const code = document.getElementById('rewardCodeIn').value.trim();
      if (!code) return;
      const r = await fetch('/api/parental/redeem_code', {{
        method: 'POST', headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{ code }})
      }});
      const d = await r.json();
      document.getElementById('statusMsg').textContent = d.ok ? ('🎉 ' + d.message) : ('❌ ' + (d.error || 'Invalid code'));
    }}
  </script>
</body>
</html>""".encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_page)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(html_page)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return

        if path == "/" or path == "/index.html":
            self._send_static(STATIC_DIR / "index.html", "text/html; charset=utf-8")
        elif path == "/style.css":
            self._send_static(STATIC_DIR / "style.css", "text/css; charset=utf-8")
        elif path == "/app.js":
            self._send_static(STATIC_DIR / "app.js", "application/javascript; charset=utf-8")
        elif path == "/netwatch.svg":
            self._send_static(STATIC_DIR / "netwatch.svg", "image/svg+xml")
        else:
            self.send_error(404, "Not Found")

    def _read_json_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
            data = json.loads(raw_body)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/speedtest/start":
            started = self.speedtester.start()
            self._send_json({"started": started, "status": self.speedtester.get_status()})
        elif parsed.path == "/api/lan/scan":
            threading.Thread(target=self.lan_scanner.run_scan, kwargs={"full_sweep": True}, daemon=True).start()
            time.sleep(0.05)
            self._send_json(self.lan_scanner.get_status())
        elif parsed.path == "/api/lan/rename":
            body = self._read_json_body()
            ok = self.lan_scanner.rename_device(body.get("mac", ""), body.get("name", ""))
            self._send_json({"ok": ok, "status": self.lan_scanner.get_status()})
        elif parsed.path == "/api/lan/trust":
            body = self._read_json_body()
            ok = self.lan_scanner.set_device_trust(body.get("mac", ""), bool(body.get("trusted", True)))
            self._send_json({"ok": ok, "status": self.lan_scanner.get_status()})
        elif parsed.path == "/api/lan/router_config":
            body = self._read_json_body()
            res = self.lan_scanner.configure_router_node(
                ip=body.get("ip", ""),
                name=body.get("name", ""),
                router_type=body.get("router_type", ""),
                role=body.get("role", ""),
                username=body.get("username", ""),
                password=body.get("password"),
            )
            res["status"] = self.lan_scanner.get_status()
            self._send_json(res)
        elif parsed.path == "/api/lan/set_router":
            body = self._read_json_body()
            ok = self.lan_scanner.set_device_router(
                mac=body.get("mac", ""),
                router_name=body.get("router_name", ""),
                interface=body.get("interface", ""),
                manual=bool(body.get("manual", True)),
            )
            self._send_json({"ok": ok, "status": self.lan_scanner.get_status()})
        elif parsed.path == "/api/lan/force_huawei":
            body = self._read_json_body()
            res = self.lan_scanner.set_force_huawei(
                mac=body.get("mac", ""),
                forced=bool(body.get("forced", True)),
            )
            res["status"] = self.lan_scanner.get_status()
            self._send_json(res)
        elif parsed.path == "/api/lan/wol":
            body = self._read_json_body()
            ok, msg = self.lan_scanner.wake_on_lan(body.get("mac", ""))
            self._send_json({"ok": ok, "message": msg})
        elif parsed.path == "/api/process/kill":
            body = self._read_json_body()
            ok, msg = self.scanner.kill_process(int(body.get("pid", 0) or 0))
            self._send_json({"ok": ok, "message": msg})
        elif parsed.path == "/api/process/throttle":
            body = self._read_json_body()
            ok, msg = self.scanner.set_process_throttle(int(body.get("pid", 0) or 0), int(body.get("duty_pct", 0) or 0))
            self._send_json({"ok": ok, "message": msg, "throttled_pids": self.scanner.throttled_pids})
        elif parsed.path == "/api/firewall/app":
            body = self._read_json_body()
            self.scanner.set_app_blocked(body.get("app_name", ""), bool(body.get("blocked", False)))
            self._send_json({"ok": True, "blocked_apps": sorted(list(self.scanner.blocked_apps))})
        elif parsed.path == "/api/firewall/country":
            body = self._read_json_body()
            self.scanner.set_country_blocked(body.get("country_code", ""), bool(body.get("blocked", False)))
            self._send_json({"ok": True, "blocked_countries": sorted(list(self.scanner.blocked_countries))})
        elif parsed.path == "/api/firewall/threat_shield":
            body = self._read_json_body()
            self.scanner.set_threat_shield(bool(body.get("enabled", True)))
            self._send_json({"ok": True, "threat_shield_enabled": self.scanner.threat_shield_enabled})
        elif parsed.path == "/api/parental/redeem_code":
            body = self._read_json_body()
            cip = self.client_address[0]
            if cip.startswith("127."):
                cip = self.lan_scanner.local_ip or "127.0.0.1"
            self._send_json(self.parental.redeem_reward_code(body.get("code", ""), client_ip=cip))
        elif parsed.path == "/api/parental/restore":
            body = self._read_json_body()
            pin = body.get("pin", "")
            if not self.parental.verify_pin(pin):
                self._send_json({"error": "Parental Control PIN required", "pin_required": True}, status=403)
                return
            ok = self.parental.import_backup_config(body)
            self._send_json({"ok": ok, "status": self.parental.get_status()})
        elif parsed.path == "/api/usage/caps":
            body = self._read_json_body()
            self.scanner.set_data_caps(int(body.get("daily_cap_mb", 0) or 0), int(body.get("monthly_cap_mb", 0) or 0))
            self._send_json(self.scanner.get_usage_ledger())
        elif parsed.path == "/api/parental/request_unlock":
            body = self._read_json_body()
            cip = self.client_address[0]
            if cip.startswith("127."):
                cip = self.lan_scanner.local_ip or "127.0.0.1"
            res = self.parental.create_unlock_request(
                client_ip=body.get("client_ip") or cip,
                domain=body.get("domain", ""),
                device_name=body.get("device_name", ""),
                reason=body.get("reason", ""),
            )
            self._send_json(res)
        elif parsed.path == "/api/diagnostics/dns_benchmark":
            res = self.diagnostics.run_dns_benchmark()
            self._send_json({"dns_benchmark": res})
        elif parsed.path == "/api/diagnostics/traceroute":
            body = self._read_json_body()
            res = self.diagnostics.run_traceroute(body.get("target", "1.1.1.1"))
            self._send_json(res)
        elif parsed.path == "/api/parental/block":
            body = self._read_json_body()
            action = body.get("action", "add")
            domain = body.get("domain", "")
            target_ip = body.get("target_ip", "").strip()
            pin = body.get("pin", "")

            if action == "verify_pin":
                ok = self.parental.verify_pin(pin)
                self._send_json({"ok": ok, "pin_enabled": bool(self.parental.pin_hash)})
                return
            if action == "set_pin":
                ok = self.parental.set_pin(body.get("new_pin", ""), current_pin=pin)
                if not ok:
                    self._send_json({"error": "Invalid current PIN", "pin_required": True}, status=403)
                    return
                self._send_json(self.parental.get_status(client_ip=target_ip))
                return

            # Enforce PIN check for any parental control modification if PIN is enabled
            if not self.parental.verify_pin(pin):
                self._send_json({"error": "Parental Control PIN required", "pin_required": True}, status=403)
                return

            if action == "remove":
                self.parental.remove_blocked_domain(domain, target_ip=target_ip)
            elif action == "family_safe":
                self.parental.set_family_safe(bool(body.get("enabled", False)), target_ip=target_ip)
            elif action == "safesearch":
                self.parental.set_safesearch(bool(body.get("enabled", False)), target_ip=target_ip)
            elif action == "adblock":
                self.parental.set_adblock(bool(body.get("enabled", False)))
            elif action == "vpn_doh":
                self.parental.set_block_vpn_doh(bool(body.get("enabled", False)))
            elif action == "study_mode":
                self.parental.set_study_mode(bool(body.get("enabled", False)), target_ip=target_ip)
            elif action == "whitelist_add":
                self.parental.modify_whitelist(domain, add=True)
            elif action == "whitelist_remove":
                self.parental.modify_whitelist(domain, add=False)
            elif action == "watch_keyword_add":
                self.parental.modify_watch_keyword(body.get("keyword", ""), add=True)
            elif action == "watch_keyword_remove":
                self.parental.modify_watch_keyword(body.get("keyword", ""), add=False)
            elif action == "screen_limit":
                self.parental.set_screen_time_limit(int(body.get("limit_mins", 0)), target_ip=target_ip)
            elif action == "bonus_time":
                self.parental.add_bonus_screen_time(int(body.get("add_mins", 15)), target_ip=target_ip)
            elif action == "reset_screen_time":
                self.parental.reset_screen_time_today(target_ip=target_ip)
            elif action == "pause_screen_time":
                self.parental.set_screen_time_paused(bool(body.get("paused", True)), target_ip=target_ip)
            elif action == "pause_temp_unblock":
                self.parental.toggle_pause_temp_unblock(domain, bool(body.get("paused", True)), target_ip=target_ip)
            elif action == "assign_profile":
                self.parental.assign_device_profile(target_ip, body.get("profile_name", ""))
            elif action == "profile_update":
                self.parental.update_family_profile(
                    profile_name=body.get("profile_name", ""),
                    action=body.get("sub_action", "pause"),
                    minutes=body.get("minutes", 0),
                    enabled=body.get("enabled", False),
                    limit_mins=body.get("limit_mins", 60),
                    add_mins=body.get("add_mins", 15),
                )
            elif action == "resolve_request":
                self.parental.resolve_unlock_request(
                    int(body.get("request_id", 0)),
                    bool(body.get("approve", False)),
                    temp_minutes=int(body.get("temp_minutes", 0)),
                )
            elif action == "temp_unblock":
                self.parental.add_temp_unblock(
                    domain,
                    minutes=int(body.get("minutes", 30)),
                    target_ip=target_ip,
                    ensure_blocked=bool(body.get("ensure_blocked", False)),
                )
            elif action == "allow_for":
                self.parental.add_temp_unblock(
                    domain,
                    minutes=int(body.get("minutes", 30)),
                    target_ip=target_ip,
                    ensure_blocked=True,
                )
            elif action == "generate_reward":
                self.parental.generate_reward_code(
                    reward_type=body.get("reward_type", "bonus_time"),
                    minutes=int(body.get("minutes", 30)),
                    domain=domain,
                )
            elif action == "set_webhook":
                self.parental.set_webhook_url(body.get("webhook_url", ""))
                if body.get("webhook_url"):
                    self.parental._send_webhook_notification("🛡️ NetWatch Connected", "Phone / Webhook Alerts are now linked to NetWatch!")
            elif action == "clear_safety_alerts":
                try:
                    with _db_connect(self.parental.db_path) as conn:
                        conn.execute("DELETE FROM safety_alerts")
                except sqlite3.Error:
                    pass
            elif action == "restore_backup":
                backup_obj = body.get("backup") if isinstance(body.get("backup"), dict) else body
                self.parental.import_backup_config(backup_obj)
            elif action == "pause":
                minutes = int(body.get("minutes", 0))
                self.parental.set_pause_internet(minutes, target_ip=target_ip)
            elif action == "schedule":
                self.parental.set_schedule(
                    schedule_type=body.get("schedule_type", "bedtime"),
                    enabled=bool(body.get("enabled", False)),
                    start_time=body.get("start", ""),
                    end_time=body.get("end", ""),
                    weekend_start=body.get("weekend_start", ""),
                    weekend_end=body.get("weekend_end", ""),
                    weekend_enabled=body.get("weekend_enabled"),
                    target_ip=target_ip,
                )
            elif action == "enable_port53":
                subprocess.run(
                    [
                        "pkexec",
                        "sh",
                        "-c",
                        "setcap cap_net_admin,cap_sys_ptrace,cap_dac_read_search+ep $(readlink -f /usr/bin/ss) && "
                        "setcap cap_net_admin,cap_net_raw+ep $(readlink -f /usr/bin/nft) && "
                        "echo 'net.ipv4.ip_unprivileged_port_start=53' > /etc/sysctl.d/99-netwatch-dns.conf && "
                        "sysctl -w net.ipv4.ip_unprivileged_port_start=53 && "
                        "(ufw allow from 192.168.0.0/16 to any port 53 proto udp || true) && "
                        "(ufw allow from 192.168.0.0/16 to any port 53 proto tcp || true) && "
                        f"(ufw allow from 192.168.0.0/16 to any port {PORT} proto tcp || true) && "
                        "(ufw allow from 10.0.0.0/8 to any port 53 proto udp || true) && "
                        "(ufw allow from 10.0.0.0/8 to any port 53 proto tcp || true) && "
                        f"(ufw allow from 10.0.0.0/8 to any port {PORT} proto tcp || true)",
                    ],
                    timeout=30.0,
                    check=False,
                )
                time.sleep(0.5)
            else:
                self.parental.add_blocked_domain(domain, target_ip=target_ip, minutes=int(body.get("minutes", 0) or 0))
            self.parental._invalidate_status_cache()
            self._send_json(self.parental.get_status(client_ip=target_ip or body.get("client_ip", "")))
        else:
            self.send_error(404, "Not Found")


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    ip_intel = IPIntelligence(DB_PATH)
    scanner = NetworkScanner(ip_intel)
    speedtester = SpeedtestRunner(DB_PATH)
    lan_scanner = LANScanner(DB_PATH)
    parental = ParentalDNSControl(DB_PATH, lan_scanner, scanner_ref=scanner)
    lan_scanner.parental_ref = parental
    scanner.parental_ref = parental
    scanner.lan_scanner_ref = lan_scanner
    threading.Thread(target=scanner.sync_kernel_firewall, daemon=True).start()
    diagnostics = NetworkDiagnostics(ip_intel, lan_scanner, scanner_ref=scanner)
    NetWatchHTTPHandler.scanner = scanner
    NetWatchHTTPHandler.speedtester = speedtester
    NetWatchHTTPHandler.lan_scanner = lan_scanner
    NetWatchHTTPHandler.parental = parental
    NetWatchHTTPHandler.diagnostics = diagnostics

    class FastStopThreadingHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    server = FastStopThreadingHTTPServer((HOST, PORT), NetWatchHTTPHandler)

    def _handle_sigterm(signum, frame):
        os._exit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    print(f"NetWatch is running and scanning your internet connection!")
    print(f"Open your dashboard at: http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        print("\nStopping NetWatch...")
        server.server_close()


if __name__ == "__main__":
    main()
