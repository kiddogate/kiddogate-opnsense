#!/usr/local/bin/python3
"""
OPNsense Parental Control Enforcement Daemon (kiddogated.py)

Enforces all four layers of parental controls natively on OPNsense:
1. Per-child profiles (grouping multiple IPv4 & MAC addresses with automatic ARP IP tracking)
2. Time-based schedules (overnight bedtime, homework blocks, allowed windows, and temporary pause timers)
3. Daily screen-time quotas (tracks active device traffic states in pf per child profile, blocks when exceeded)
4. DNS & Application/Service blocking:
   - Unbound DNS local-zone / SafeSearch / YouTube Restricted Mode configuration
   - Built-in & custom App/Service blocking (TikTok, YouTube, Discord, Roblox, Fortnite, Instagram, Snapchat, Steam, Twitch, Netflix, Reddit, DoH resolvers) via pf anchor `kiddogate/*`
   - Optional immediate active connection termination (`pfctl -k`) when a child enters Pause or Bedtime.
"""

import argparse
import base64
import concurrent.futures
import copy
import datetime
import fcntl
import glob
import hashlib
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import syslog
import tempfile
import threading
import time
import uuid as uuid_lib
import xml.etree.ElementTree as ET
import urllib.parse
import urllib.request
from typing import Dict, List, Set, Tuple

CONFIG_XML_PATH = "/conf/config.xml"
STATE_FILE_PATH = "/var/db/kiddogate_state.json"
REQUESTS_FILE_PATH = "/var/db/kiddogate_requests.json"
BLOCK_PORTAL_PORT = 8088
HOSTNAME_CACHE_PATH = "/var/db/kiddogate_hostnames.json"
ASN_CACHE_PATH = "/var/db/kiddogate_asn_cache.json"
FEEDS_CACHE_PATH = "/var/db/kiddogate_feeds_cache.json"
DNS_IP_CACHE_PATH = "/var/db/kiddogate_dns_ip_cache.json"
DNS_IP_CACHE_TTL = 600
# IMPORTANT: Only write to /var/unbound/etc/kiddogate_dns.conf!
# OPNsense copies /usr/local/etc/unbound.opnsense.d/*.conf into /var/unbound/etc/ OR includes both,
# so writing to BOTH directories causes Unbound to load the file TWICE and fail on duplicate local-zone!
UNBOUND_CONF_DIR = "/var/unbound/etc"
UNBOUND_LEGACY_DUP_PATH = "/usr/local/etc/unbound.opnsense.d/kiddogate_dns.conf"
UNBOUND_PARENTAL_CONF = "/var/unbound/etc/kiddogate_dns.conf"
PF_ANCHOR_NAME = "kiddogate/rules"
DEFAULT_PIDFILE = "/var/run/kiddogated.pid"

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
from kiddogate.catalog import (
    PRIVATE_RELAY_DOMAINS, PRIVATE_RELAY_CIDRS, HOMEWORK_MODE_SERVICES,
    HOMEWORK_MODE_CATEGORIES, SERVICE_ASNS, COMMUNITY_FEED_URLS,
    MAX_FEED_DOMAINS_PER_CATEGORY, BUILTIN_SERVICES, BUILTIN_CATEGORIES,
    CATEGORY_TO_SERVICES, SAFESEARCH_CNAME_MAP, YOUTUBE_HOSTNAMES,
    DOH_RESOLVER_IPS, VPN_BLOCK_PORTS, DAY_MAP,
    apply_cached_catalog_overrides, refresh_remote_catalog, is_safe_public_https_url,
    classify_suspicious_domain
)
apply_cached_catalog_overrides()
from kiddogate.portal import (
    configure_portal, get_pending_access_requests, resolve_access_request,
    start_block_portal_server
)


def log_info(msg: str, enabled: bool = True) -> None:
    if enabled:
        syslog.openlog("kiddogated", syslog.LOG_PID, syslog.LOG_DAEMON)
        syslog.syslog(syslog.LOG_INFO, msg)


def parse_csv(val: str) -> List[str]:
    if not val:
        return []
    return [item.strip() for item in val.split(",") if item.strip()]


def safe_int(val, default: int = 0) -> int:
    try:
        return int(str(val or "").strip() or default)
    except (ValueError, TypeError):
        return default


def atomic_write_xml(tree: ET.ElementTree, path: str = CONFIG_XML_PATH) -> None:
    """Safely write XML with an exclusive lock + atomic temp file replace."""
    lock_path = "/var/run/kiddogate_xml.lock"
    with open(lock_path, "w") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        dir_name = os.path.dirname(path) or "/conf"
        fd, tmp_path = tempfile.mkstemp(prefix=".pc_cfg_", suffix=".tmp", dir=dir_name)
        try:
            os.close(fd)
            tree.write(tmp_path, encoding="utf-8", xml_declaration=True)
            os.chmod(tmp_path, 0o640)
            os.replace(tmp_path, path)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
            raise
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def sync_process_timezone() -> str:
    """Sync Python process timezone from OPNsense /conf/config.xml <system><timezone> so schedules always match router local time."""
    tz_val = ""
    if os.path.exists(CONFIG_XML_PATH):
        try:
            tree = ET.parse(CONFIG_XML_PATH)
            tz_val = (tree.getroot().findtext("./system/timezone") or "").strip()
        except Exception:
            pass
    if tz_val:
        try:
            os.environ["TZ"] = tz_val
            if hasattr(time, "tzset"):
                time.tzset()
        except Exception:
            pass
    return tz_val


def load_config(xml_path: str = CONFIG_XML_PATH) -> Dict:
    """Parse /conf/config.xml for OPNsense KiddoGate node."""
    sync_process_timezone()
    cfg = {
        "general": {
            "enabled": "0",
            "check_interval": 30,
            "global_safesearch": "1",
            "youtube_restricted": "moderate",
            "kill_states_on_block": "1",
            "block_doh": "1",
            "redirect_dns": "1",
            "block_private_relay": "1",
            "block_ipv6": "1",
            "suricata_l7_enabled": "1",
            "suricata_mode": "ids",
            "suricata_alert_webhook": "1",
            "behavioral_alerts": "1",
            "auto_asn_update": "1",
            "community_blocklists": "1",
            "catalog_url": "",
            "plex_servers": "",
            "jellyfin_servers": "",
            "webhook_url": "",
            "quarantine_randomized_macs": "0",
            "quarantine_default_profile": "",
            "log_blocks": "1",
            "remote_relay_enabled": "0",
            "remote_relay_url": "wss://relay.kiddogate.com/v1/router/ws",
            "kids_portal_enabled": "1",
            "kids_portal_tls_mode": "http",
            "kids_portal_certref": ""
        },
        "profiles": {},
        "devices": {},
        "schedules": {},
        "services": {},
        "feeds": []
    }

    if not os.path.exists(xml_path):
        return cfg

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
        pc_node = root.find("./OPNsense/KiddoGate")
        if pc_node is None:
            return cfg

        gen = pc_node.find("general")
        if gen is not None:
            for key in cfg["general"].keys():
                el = gen.find(key)
                if el is not None and el.text is not None:
                    if key == "check_interval":
                        try:
                            cfg["general"][key] = max(10, int(el.text.strip()))
                        except ValueError:
                            cfg["general"][key] = 30
                    else:
                        cfg["general"][key] = el.text.strip()

        profiles_node = pc_node.find("profiles")
        if profiles_node is not None:
            for prof in profiles_node.findall("profile"):
                uuid = prof.attrib.get("uuid", "")
                if not uuid:
                    continue
                cfg["profiles"][uuid] = {
                    "uuid": uuid,
                    "enabled": (prof.findtext("enabled") or "1").strip(),
                    "name": (prof.findtext("name") or "Child").strip(),
                    "paused": (prof.findtext("paused") or "0").strip(),
                    "paused_until": (prof.findtext("paused_until") or "").strip(),
                    "homework_mode": (prof.findtext("homework_mode") or "0").strip(),
                    "homework_until": (prof.findtext("homework_until") or "").strip(),
                    "daily_quota_minutes": max(0, min(1440, safe_int(prof.findtext("daily_quota_minutes"), 0))),
                    "weekend_quota_minutes": max(0, min(1440, safe_int(prof.findtext("weekend_quota_minutes"), 0))),
                    "app_quotas_raw": (prof.findtext("app_quotas") or "").strip(),
                    "app_quotas": parse_app_quotas(prof.findtext("app_quotas") or ""),
                    "safesearch": (prof.findtext("safesearch") or "1").strip(),
                    "block_private_relay": (prof.findtext("block_private_relay") or "1").strip(),
                    "blocked_categories": parse_csv(prof.findtext("blocked_categories") or ""),
                    "blocked_services": parse_csv(prof.findtext("blocked_services") or ""),
                    "custom_blocked_domains": parse_csv(prof.findtext("custom_blocked_domains") or ""),
                    "custom_allowed_domains": parse_csv(prof.findtext("custom_allowed_domains") or ""),
                    "description": (prof.findtext("description") or "").strip()
                }

        devices_node = pc_node.find("devices")
        if devices_node is not None:
            for dev in devices_node.findall("device"):
                uuid = dev.attrib.get("uuid", "")
                if not uuid:
                    continue
                cfg["devices"][uuid] = {
                    "uuid": uuid,
                    "enabled": (dev.findtext("enabled") or "1").strip(),
                    "paused": (dev.findtext("paused") or "0").strip(),
                    "name": (dev.findtext("name") or "Device").strip(),
                    "profile": (dev.findtext("profile") or "").strip(),
                    "ip_address": (dev.findtext("ip_address") or "").strip(),
                    "mac_address": (dev.findtext("mac_address") or "").strip().lower(),
                    "tracked_hostname": (dev.findtext("tracked_hostname") or "").strip(),
                    "mac_history": [m.lower() for m in parse_csv(dev.findtext("mac_history") or "")],
                    "auto_track_mac": (dev.findtext("auto_track_mac") or "1").strip(),
                    "dhcp_reservation": (dev.findtext("dhcp_reservation") or "1").strip(),
                    "count_screen_time": (dev.findtext("count_screen_time") or "1").strip(),
                    "description": (dev.findtext("description") or "").strip()
                }

        schedules_node = pc_node.find("schedules")
        if schedules_node is not None:
            for sched in schedules_node.findall("schedule"):
                uuid = sched.attrib.get("uuid", "")
                if not uuid:
                    continue
                cfg["schedules"][uuid] = {
                    "uuid": uuid,
                    "enabled": (sched.findtext("enabled") or "1").strip(),
                    "name": (sched.findtext("name") or "Schedule").strip(),
                    "profile": (sched.findtext("profile") or "").strip(),
                    "mode": (sched.findtext("mode") or "block").strip(),
                    "days": [d.lower() for d in parse_csv(sched.findtext("days") or "")],
                    "start_time": (sched.findtext("start_time") or "21:00").strip(),
                    "end_time": (sched.findtext("end_time") or "07:00").strip(),
                    "start_date": (sched.findtext("start_date") or "").strip(),
                    "end_date": (sched.findtext("end_date") or "").strip(),
                    "description": (sched.findtext("description") or "").strip()
                }

        services_node = pc_node.find("services")
        if services_node is not None:
            for svc in services_node.findall("service"):
                uuid = svc.attrib.get("uuid", "")
                if not uuid:
                    continue
                name_id = (svc.findtext("name") or "").strip().lower()
                if not name_id:
                    continue
                cfg["services"][name_id] = {
                    "uuid": uuid,
                    "enabled": (svc.findtext("enabled") or "1").strip(),
                    "name": name_id,
                    "category": (svc.findtext("category") or "custom").strip(),
                    "domains": parse_csv(svc.findtext("domains") or ""),
                    "cidrs": parse_csv(svc.findtext("cidrs") or ""),
                    "ports": parse_csv(svc.findtext("ports") or "")
                }

        feeds_node = pc_node.find("feeds")
        if feeds_node is not None:
            for fd in feeds_node.findall("feed"):
                uuid = fd.attrib.get("uuid", "")
                url_val = (fd.findtext("url") or "").strip()
                if not url_val:
                    continue
                cfg["feeds"].append({
                    "uuid": uuid,
                    "enabled": (fd.findtext("enabled") or "1").strip(),
                    "name": (fd.findtext("name") or "Feed").strip(),
                    "category": (fd.findtext("category") or "adult").strip().lower(),
                    "url": url_val,
                    "description": (fd.findtext("description") or "").strip()
                })
    except Exception as exc:
        log_info(f"Error parsing config.xml: {exc}")

    return cfg


def parse_app_quotas(raw_str: str) -> Dict[str, int]:
    """Parse comma-separated 'app=minutes' string (e.g. 'roblox=60,youtube=45') into {app_id: limit_minutes}."""
    res: Dict[str, int] = {}
    for item in parse_csv(raw_str or ""):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        app_id = k.strip().lower()
        try:
            mins = int(v.strip())
        except ValueError:
            continue
        if app_id and mins > 0:
            res[app_id] = min(1440, mins)
    return res


def load_state() -> Dict:
    sync_process_timezone()
    today = datetime.date.today().isoformat()
    default_state = {
        "date": today,
        "quota_usage_seconds": {},
        "device_usage_seconds": {},
        "hourly_usage_seconds": {},
        "app_active_seconds": {},
        "suricata_app_last_seen": {},
        "app_quota_usage_seconds": {},
        "app_last_seen": {},
        "bonus_minutes": {},
        "last_effective_state": {},
        "dns_hash": "",
        "history_7d": {},
        "device_history_7d": {},
        "activity_events": [],
        "known_randomized_macs": [],
        "last_asn_update_ts": 0,
        "state_reset_epoch": 0
    }
    if not os.path.exists(STATE_FILE_PATH):
        return default_state
    try:
        with open(STATE_FILE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            log_info("Self-healed non-dict kiddogate_state.json root and persisted default state")
            _write_state_locked(default_state)
            return default_state
        healed = False
        # Repair any top-level keys whose JSON type was corrupted (e.g., `{}` turned into `[]`)
        for k, v in default_state.items():
            has_key = k in data
            cur = data.get(k)
            if isinstance(v, int) and not isinstance(v, bool):
                if has_key and (not isinstance(cur, (int, float)) or isinstance(cur, bool)):
                    data[k] = v
                    healed = True
                elif not has_key:
                    data[k] = v
            elif not has_key:
                data[k] = v
            elif not isinstance(cur, type(v)):
                data[k] = v
                healed = True
        _dict_state_keys = (
            "unknown_mac_first_seen", "managed_device_last_online", "quarantine_notified_macs",
            "active_schedule_state", "temp_app_unlocks", "push_quota_notified", "last_paused_flag",
            "temp_bypass_until", "safesearch_ip_cache", "pf_table_hashes", "ip_to_domain_map",
            "managed_device_fp", "suricata_eve_offsets", "suricata_dynamic_blocks",
            "suricata_app_usage", "suricata_app_bandwidth", "suricata_ip_to_app",
            "suricata_webhook_rl", "suricata_device_fp", "push_dns_rl", "public_ip_ptr_cache",
            "profile_slot_map", "last_profile_policy_hash",
            "shared_cdn_ips", "shared_cdn_prefixes",
        )
        for dk in _dict_state_keys:
            if dk in data and not isinstance(data[dk], dict):
                data[dk] = {}
                healed = True
        for lk in ("suricata_l7_blocks", "suspicious_domains"):
            if lk in data and not isinstance(data[lk], list):
                data[lk] = []
                healed = True
        # Repair nested 2-level maps whose inner `{}` may have been serialized as `[]`
        _nested_dict_keys = (
            "hourly_usage_seconds", "app_active_seconds", "suricata_app_last_seen",
            "app_quota_usage_seconds", "app_last_seen", "temp_app_unlocks",
            "suricata_dynamic_blocks", "suricata_app_usage", "suricata_app_bandwidth",
            "history_7d", "device_history_7d",
        )
        for nk in _nested_dict_keys:
            outer = data.get(nk)
            if isinstance(outer, dict):
                for sub_k, sub_v in list(outer.items()):
                    if not isinstance(sub_v, dict):
                        outer[sub_k] = {}
                        healed = True
        if data.get("date") != today:
            # Archive yesterday's screen-time minutes into 7-day history before midnight rollover
            prev_date = data.get("date")
            if prev_date:
                hist = data.setdefault("history_7d", {})
                day_summary = {}
                for p_uid, secs in data.get("quota_usage_seconds", {}).items():
                    day_summary[p_uid] = round(int(secs) / 60.0, 1)
                hist[prev_date] = day_summary
                # Keep only last 7 days
                for old_d in sorted(hist.keys())[:-7]:
                    hist.pop(old_d, None)
                d_hist = data.setdefault("device_history_7d", {})
                dev_day_summary = {}
                for d_uid, d_secs in data.get("device_usage_seconds", {}).items():
                    dev_day_summary[d_uid] = round(int(d_secs) / 60.0, 1)
                d_hist[prev_date] = dev_day_summary
                for old_d in sorted(d_hist.keys())[:-7]:
                    d_hist.pop(old_d, None)
            data["date"] = today
            data["quota_usage_seconds"] = {}
            data["device_usage_seconds"] = {}
            data["hourly_usage_seconds"] = {}
            data["app_active_seconds"] = {}
            data["suricata_app_last_seen"] = {}
            data["suricata_app_bandwidth"] = {}
            data["suricata_app_usage"] = {}
            data["app_quota_usage_seconds"] = {}
            data["app_last_seen"] = {}
            data["bonus_minutes"] = {}
        if healed:
            _write_state_locked(data)
            log_info("Self-healed corrupted kiddogate_state.json fields and persisted clean state to disk")
        return data
    except Exception as exc:
        log_info(f"Self-healed unreadable kiddogate_state.json ({exc}); persisting default state")
        _write_state_locked(default_state)
        return default_state


def append_activity_event(state: Dict, profile_name: str, event_type: str, detail: str, log_enabled: bool = True) -> None:
    """Record a timestamped activity/policy/block event in state (up to 150 recent events) and syslog."""
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    events = state.setdefault("activity_events", [])
    events.insert(0, {
        "timestamp": ts,
        "profile": profile_name,
        "type": event_type,
        "detail": detail
    })
    del events[150:]
    log_info(f"[{profile_name}] {event_type}: {detail}", log_enabled)


def load_asn_cache() -> Dict[str, List[str]]:
    if os.path.exists(ASN_CACHE_PATH):
        try:
            with open(ASN_CACHE_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data.get("prefixes", {})
        except Exception:
            pass
    return {}


def load_feeds_cache() -> Dict[str, List[str]]:
    if os.path.exists(FEEDS_CACHE_PATH):
        try:
            with open(FEEDS_CACHE_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data.get("categories", {})
        except Exception:
            pass
    return {}


def get_active_feed_urls_by_category(cfg: Dict = None) -> Dict[str, List[str]]:
    """
    Return dictionary of category -> list of feed URLs.
    If the user has configured feeds in `/conf/config.xml` (pre-seeded with the 9 built-in feeds),
    use all enabled feeds from `config.xml` so the user can toggle, remove, or add new feeds.
    If `<feeds>` has not been initialized in `config.xml` yet, fall back to `COMMUNITY_FEED_URLS`.
    """
    if cfg is None:
        cfg = load_config()
    xml_feeds = cfg.get("feeds", [])
    if not xml_feeds:
        return dict(COMMUNITY_FEED_URLS)

    cat_urls: Dict[str, List[str]] = {}
    for fd in xml_feeds:
        if fd.get("enabled") == "1" and fd.get("url"):
            cat = fd.get("category", "adult").lower()
            cat_urls.setdefault(cat, [])
            if fd["url"] not in cat_urls[cat]:
                cat_urls[cat].append(fd["url"])
    return cat_urls


def update_community_feeds(state: Dict = None) -> Dict:
    """
    Download and parse community category blocklists (configured in GUI or built-in defaults)
    into `/var/db/kiddogate_feeds_cache.json`.
    Deduplicates apex/parent domains so Unbound views load thousands of category domains cleanly.
    """
    cfg = load_config()
    try:
        cat_res = refresh_remote_catalog(cfg["general"].get("catalog_url", ""))
        if cat_res.get("result") == "ok":
            log_info(f"Updated KiddoGate signature catalog ({cat_res.get('version', 'latest')}: +{cat_res.get('services_added', 0)} app / +{cat_res.get('categories_added', 0)} category domains).")
    except Exception:
        pass
    active_feed_map = get_active_feed_urls_by_category(cfg)
    categories_data: Dict[str, List[str]] = {}
    total_domains = 0
    dom_regex = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}\.[a-z]{2,15}$")

    for cat_name, urls in active_feed_map.items():
        raw_set: Set[str] = set()
        for url in urls:
            try:
                if not is_safe_public_https_url(url):
                    continue
                req = urllib.request.Request(url, headers={"User-Agent": "OPNsense-KiddoGate/3.0"})
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    text = resp.read(10 * 1024 * 1024).decode("utf-8", errors="ignore")
                    for line in text.splitlines():
                        line = line.strip()
                        if not line or line.startswith("#") or line.startswith("!"):
                            continue
                        # Handle hosts file format ("0.0.0.0 domain.com") or plain domain format ("domain.com")
                        parts = line.split()
                        cand = parts[1].lower() if (len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1")) else parts[0].lower()
                        cand = cand.lstrip("*.")
                        if cand.startswith("www.") and cand.count(".") >= 2:
                            cand = cand[4:]
                        if cand not in ("localhost", "localhost.localdomain", "local", "0.0.0.0") and dom_regex.match(cand):
                            raw_set.add(cand)
            except Exception as exc:
                log_info(f"Community feed fetch failed for {cat_name} ({url}): {exc}")

        if raw_set:
            # Keep shortest apex domains first and cap at MAX_FEED_DOMAINS_PER_CATEGORY
            sorted_doms = sorted(raw_set, key=lambda d: (d.count("."), len(d)))[:MAX_FEED_DOMAINS_PER_CATEGORY]
            categories_data[cat_name] = sorted_doms
            total_domains += len(sorted_doms)

    ts_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        os.makedirs(os.path.dirname(FEEDS_CACHE_PATH), exist_ok=True)
        with open(FEEDS_CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump({"updated_at": ts_str, "categories": categories_data}, f)
    except Exception:
        pass

    if state is not None:
        ts_val = int(time.time())
        with state_transaction() as tx:
            tx["last_feeds_update_ts"] = ts_val
            append_activity_event(
                tx,
                "System",
                "Community Feeds Update",
                f"Downloaded {total_domains} category blocklist domains across {len(categories_data)} categories."
            )
        state["last_feeds_update_ts"] = ts_val

    return {
        "result": "ok",
        "updated_at": ts_str,
        "total_domains": total_domains,
        "categories": {k: len(v) for k, v in categories_data.items()}
    }


def update_asn_prefixes_from_bgp(state: Dict = None) -> Dict:
    """
    Query RIPE Stat BGP Announced Prefixes API for official IPv4 CIDRs of major services:
    TikTok/ByteDance (AS138699, AS396986), Roblox (AS22697),
    Steam/Valve (AS32590), Netflix (AS2906), Twitch (AS46489).
    Caches results atomically in `/var/db/kiddogate_asn_cache.json`.
    """
    prev_prefixes: Dict[str, List[str]] = {}
    asn_prefixes: Dict[str, List[str]] = {}
    if os.path.exists(ASN_CACHE_PATH):
        try:
            with open(ASN_CACHE_PATH, "r", encoding="utf-8") as f:
                raw_cache = json.load(f)
                if isinstance(raw_cache, dict):
                    if isinstance(raw_cache.get("prefixes"), dict):
                        prev_prefixes = raw_cache["prefixes"]
                    if isinstance(raw_cache.get("asn_prefixes"), dict):
                        asn_prefixes = {
                            str(k): list(v)
                            for k, v in raw_cache["asn_prefixes"].items()
                            if isinstance(v, list)
                        }
        except Exception:
            pass

    unique_asns: Set[str] = set()
    for asn_list in SERVICE_ASNS.values():
        unique_asns.update(asn_list)

    def _fetch_asn(asn: str) -> Tuple[str, List[str]]:
        url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
        last_exc = None
        for attempt in range(2):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "OPNsense-KiddoGate/3.0"})
                with urllib.request.urlopen(req, timeout=12.0) as resp:
                    payload = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", errors="ignore"))
                    prefixes = payload.get("data", {}).get("prefixes", [])
                    v4_list = []
                    for p_obj in prefixes:
                        pfx = (p_obj.get("prefix") or "").strip()
                        if pfx and ":" not in pfx and re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", pfx):
                            v4_list.append(pfx)
                    if v4_list:
                        return asn, sorted(set(v4_list))
            except Exception as exc:
                last_exc = exc
        if last_exc is not None:
            log_info(f"ASN update query failed for {asn}: {last_exc}")
        return asn, []

    fetched_asns = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for asn, v4_list in pool.map(_fetch_asn, sorted(unique_asns)):
            if v4_list:
                asn_prefixes[asn] = v4_list
                fetched_asns += 1

    # Prune obsolete ASN entries not in SERVICE_ASNS
    asn_prefixes = {k: v for k, v in asn_prefixes.items() if k in unique_asns and v}

    service_prefixes: Dict[str, List[str]] = {}
    updated_count = 0
    for svc_name, asn_list in SERVICE_ASNS.items():
        merged: Set[str] = set()
        for asn in asn_list:
            cached_v4 = asn_prefixes.get(asn)
            if cached_v4:
                merged.update(cached_v4)
        if merged:
            service_prefixes[svc_name] = sorted(merged)
            updated_count += len(merged)
        elif svc_name in prev_prefixes and isinstance(prev_prefixes[svc_name], list):
            service_prefixes[svc_name] = prev_prefixes[svc_name]
            updated_count += len(prev_prefixes[svc_name])

    ts_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        cache_dir = os.path.dirname(ASN_CACHE_PATH)
        os.makedirs(cache_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".kg_asn_", dir=cache_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "updated_at": ts_str,
                        "prefixes": service_prefixes,
                        "asn_prefixes": asn_prefixes,
                    },
                    f,
                    indent=2,
                )
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, ASN_CACHE_PATH)
        except Exception:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            raise
    except Exception:
        pass

    if state is not None:
        ts_val = int(time.time())
        with state_transaction() as tx:
            tx["last_asn_update_ts"] = ts_val
            append_activity_event(tx, "System", "ASN Prefix Update", f"Refreshed {updated_count} BGP IPv4 prefixes across {fetched_asns}/{len(unique_asns)} ASNs.")
        state["last_asn_update_ts"] = ts_val

    return {
        "result": "ok",
        "updated_at": ts_str,
        "asns_queried": sorted(unique_asns),
        "asns_fetched": fetched_asns,
        "total_prefixes": updated_count,
        "services": {k: len(v) for k, v in service_prefixes.items()}
    }


import contextlib

_STATE_RLOCK = threading.RLock()
_STATE_LOCK_DEPTH = 0
_STATE_LOCK_FD = None
_STATE_TX_OBJ = None


def _write_state_atomic(state: Dict) -> None:
    state_dir = os.path.dirname(STATE_FILE_PATH) or "/var/db"
    os.makedirs(state_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".pc_state_", suffix=".tmp", dir=state_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, STATE_FILE_PATH)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
        raise


@contextlib.contextmanager
def state_transaction():
    """
    Process-safe (fcntl.flock) + thread-reentrant (threading.RLock) read-modify-write
    transaction for STATE_FILE_PATH. Nested calls share the same dict and commit atomically
    once on the outermost exit. Never run external subprocesses while holding this lock.
    """
    global _STATE_LOCK_DEPTH, _STATE_LOCK_FD, _STATE_TX_OBJ
    lock_path = STATE_FILE_PATH + ".lock"
    with _STATE_RLOCK:
        is_outer = (_STATE_LOCK_DEPTH == 0)
        try:
            if is_outer:
                os.makedirs(os.path.dirname(lock_path) or "/var/db", exist_ok=True)
                _STATE_LOCK_FD = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(_STATE_LOCK_FD, fcntl.LOCK_EX)
                _STATE_TX_OBJ = load_state()
            _STATE_LOCK_DEPTH += 1
            yield _STATE_TX_OBJ
            if is_outer and _STATE_TX_OBJ is not None:
                _write_state_atomic(_STATE_TX_OBJ)
        finally:
            if _STATE_LOCK_DEPTH > 0:
                _STATE_LOCK_DEPTH -= 1
            if is_outer:
                _STATE_TX_OBJ = None
                if _STATE_LOCK_FD is not None:
                    try:
                        fcntl.flock(_STATE_LOCK_FD, fcntl.LOCK_UN)
                    except Exception:
                        pass
                    try:
                        os.close(_STATE_LOCK_FD)
                    except Exception:
                        pass
                    _STATE_LOCK_FD = None


def _write_state_locked(state: Dict) -> None:
    try:
        with _STATE_RLOCK:
            if _STATE_LOCK_DEPTH > 0 or _STATE_LOCK_FD is not None:
                _write_state_atomic(state)
                return
            lock_path = STATE_FILE_PATH + ".lock"
            os.makedirs(os.path.dirname(lock_path) or "/var/db", exist_ok=True)
            lfd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX)
                _write_state_atomic(state)
            finally:
                try:
                    fcntl.flock(lfd, fcntl.LOCK_UN)
                except Exception:
                    pass
                try:
                    os.close(lfd)
                except Exception:
                    pass
    except Exception as exc:
        log_info(f"Failed saving state file: {exc}")


def save_state(state: Dict) -> None:
    _write_state_locked(state)


def get_arp_mac_to_ip() -> Dict[str, str]:
    """Read FreeBSD ARP table (`arp -an`) to dynamically track child devices by MAC address."""
    mac_map: Dict[str, str] = {}
    try:
        out = subprocess.check_output(["/usr/sbin/arp", "-an"], text=True, stderr=subprocess.DEVNULL)
        # Format: ? (192.168.1.120) at aa:bb:cc:dd:ee:ff on igb1 expires in 1190 seconds [ethernet]
        pattern = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{17})")
        for line in out.splitlines():
            m = pattern.search(line)
            if m:
                ip, mac = m.group(1), m.group(2).lower()
                mac_map[mac] = ip
    except Exception:
        pass
    return mac_map


# Thread-safe in-memory buffer for passive LAN multicast discovery (mDNS TXT rpMd/rpVr, SSDP uuid, WS-Discovery urn:uuid)
MULTICAST_LOCK = threading.Lock()
MULTICAST_ARTIFACTS: Dict[str, Dict] = {}


def _parse_mdns_txt_artifacts(raw_bytes: bytes) -> Tuple[str, str, List[str], List[str]]:
    """Extract Apple rpMd (hardware model), rpVr (OS build), Cast/AirPlay model/id, and service types from raw mDNS packet."""
    text = raw_bytes.decode("latin-1", errors="ignore")
    hw_model = ""
    os_build = ""
    hard_uuids: List[str] = []
    services: List[str] = []

    m_rpmd = re.search(r"rpMd=([A-Za-z0-9,._\- ]{3,32})", text)
    if m_rpmd:
        hw_model = m_rpmd.group(1).strip()
    elif re.search(r"model=([A-Za-z0-9,._\- ]{3,32})", text):
        hw_model = re.search(r"model=([A-Za-z0-9,._\- ]{3,32})", text).group(1).strip()
    elif re.search(r"\bmd=([A-Za-z0-9,._\- ]{3,32})", text):
        hw_model = re.search(r"\bmd=([A-Za-z0-9,._\- ]{3,32})", text).group(1).strip()

    m_rpvr = re.search(r"rpVr=([A-Za-z0-9._\-]{2,20})", text)
    if m_rpvr:
        os_build = m_rpvr.group(1).strip()

    # Google Cast / AirPlay device IDs (32-hex or UUID)
    m_cast_id = re.search(r"\bid=([0-9a-fA-F]{32}|[0-9a-fA-F\-]{36})\b", text)
    if m_cast_id:
        hard_uuids.append("mdns:" + m_cast_id.group(1).lower())

    for svc_tok in ("_companion-link", "_airplay", "_rdlink", "_googlecast", "_spotify-connect", "_hap", "_homekit"):
        if svc_tok in text:
            services.append(svc_tok)

    return hw_model, os_build, hard_uuids, services


def start_passive_multicast_listener(stop_event: threading.Event) -> None:
    """
    Lightweight zero-CPU passive multicast listener for LAN identity artifacts that survive MAC rotation:
      - mDNS (224.0.0.251:5353): Apple rpMd (e.g. iPhone15,2), rpVr (OS build), Cast id=
      - SSDP / UPnP (239.255.255.250:1900): persistent USN uuid:...
      - WS-Discovery (239.255.255.250:3702): persistent EndpointReference urn:uuid:...
    Uses SO_REUSEADDR + SO_REUSEPORT so it coexists cleanly with Avahi/miniupnpd on OPNsense & pfSense.
    """
    def _open_mcast_sock(group_ip: str, port: int, lan_ips: List[str]):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except Exception:
                    pass
            s.bind(("", port))
            joined = False
            for lip in lan_ips:
                try:
                    mreq = struct.pack("4s4s", socket.inet_aton(group_ip), socket.inet_aton(lip))
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                    joined = True
                except Exception:
                    pass
            if not joined:
                mreq = struct.pack("4s4s", socket.inet_aton(group_ip), socket.inet_aton("0.0.0.0"))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            s.setblocking(False)
            return s
        except Exception:
            return None

    def _build_mdns_ptr_query(service_name: str) -> bytes:
        labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in service_name.split(".") if p) + b"\x00"
        return b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\x00\x0c\x00\x01"

    def _send_lan_discovery_probes(lan_ips: List[str]) -> None:
        """Send gentle mDNS/SSDP/WS-Discovery queries out LAN interfaces so devices reply with rpMd/rpVr/UUIDs."""
        for lip in (lan_ips or ["0.0.0.0"]):
            try:
                ps = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                ps.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
                if lip != "0.0.0.0":
                    ps.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(lip))
                for svc_q in ("_companion-link._tcp.local", "_airplay._tcp.local", "_googlecast._tcp.local"):
                    ps.sendto(_build_mdns_ptr_query(svc_q), ("224.0.0.251", 5353))
                ssdp_msg = (
                    "M-SEARCH * HTTP/1.1\r\n"
                    "HOST: 239.255.255.250:1900\r\n"
                    'MAN: "ssdp:discover"\r\n'
                    "MX: 2\r\n"
                    "ST: ssdp:all\r\n\r\n"
                ).encode("ascii")
                ps.sendto(ssdp_msg, ("239.255.255.250", 1900))
                wsd_msg = (
                    '<?xml version="1.0" encoding="utf-8"?>'
                    '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
                    'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
                    'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
                    '<e:Header><w:MessageID>urn:uuid:' + str(uuid_lib.uuid4()) + '</w:MessageID>'
                    '<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
                    '<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>'
                    '<e:Body><d:Probe/></e:Body></e:Envelope>'
                ).encode("utf-8")
                ps.sendto(wsd_msg, ("239.255.255.250", 3702))
                # Collect immediate unicast SSDP & WS-Discovery replies on this socket (0.6s window)
                ps.settimeout(0.25)
                deadline = time.time() + 0.6
                while time.time() < deadline:
                    try:
                        rdata, raddr = ps.recvfrom(4096)
                        rip = raddr[0]
                        if rip in lan_ips:
                            continue
                        ra = ipaddress.IPv4Address(rip)
                        if not ra.is_private or ra.is_loopback or ra.is_link_local:
                            continue
                        rtxt = rdata.decode("utf-8", errors="ignore")
                        found_u = ["ssdp:" + u.lower() for u in re.findall(r"uuid:([0-9a-fA-F\-]{16,48})", rtxt, re.IGNORECASE)]
                        found_u += ["wsd:" + u.lower() for u in re.findall(r"urn:uuid:([0-9a-fA-F\-]{16,48})", rtxt, re.IGNORECASE)]
                        if found_u:
                            with MULTICAST_LOCK:
                                ent = MULTICAST_ARTIFACTS.setdefault(rip, {
                                    "hw_model": "", "os_build": "", "uuids": [], "services": [], "last_seen": 0
                                })
                                ent["last_seen"] = int(time.time())
                                for uid_s in found_u:
                                    if uid_s not in ent["uuids"]:
                                        ent["uuids"].append(uid_s)
                                        del ent["uuids"][:-8]
                    except Exception:
                        break
                ps.close()
            except Exception:
                pass

    def _worker():
        lan_ips = [ip for ip in get_opnsense_local_interface_ips() if ip != "127.0.0.1"]
        sock_map = {}
        for proto, grp, prt in (
            ("mdns", "224.0.0.251", 5353),
            ("ssdp", "239.255.255.250", 1900),
            ("wsd", "239.255.255.250", 3702),
        ):
            sk = _open_mcast_sock(grp, prt, lan_ips)
            if sk is not None:
                sock_map[sk] = proto
        if not sock_map:
            return
        log_info(f"Passive multicast identity listener active ({', '.join(sock_map.values())}).")
        last_probe_ts = 0.0
        try:
            while not stop_event.is_set():
                if time.time() - last_probe_ts >= 300.0:
                    _send_lan_discovery_probes(lan_ips)
                    last_probe_ts = time.time()
                try:
                    readable, _, _ = select.select(list(sock_map.keys()), [], [], 2.0)
                except Exception:
                    break
                now_i = int(time.time())
                for sk in readable:
                    proto = sock_map[sk]
                    try:
                        data, addr = sk.recvfrom(4096)
                        src_ip = addr[0]
                        addr_obj = ipaddress.IPv4Address(src_ip)
                        if not addr_obj.is_private or addr_obj.is_loopback or addr_obj.is_link_local:
                            continue
                    except Exception:
                        continue

                    hw_model = ""
                    os_build = ""
                    uuids_found: List[str] = []
                    svcs_found: List[str] = []

                    if proto == "mdns":
                        hw_model, os_build, uuids_found, svcs_found = _parse_mdns_txt_artifacts(data)
                    elif proto == "ssdp":
                        txt = data.decode("utf-8", errors="ignore")
                        for m_u in re.findall(r"uuid:([0-9a-fA-F\-]{16,48})", txt, re.IGNORECASE):
                            uuids_found.append("ssdp:" + m_u.lower())
                    elif proto == "wsd":
                        txt = data.decode("utf-8", errors="ignore")
                        for m_u in re.findall(r"urn:uuid:([0-9a-fA-F\-]{16,48})", txt, re.IGNORECASE):
                            uuids_found.append("wsd:" + m_u.lower())

                    if hw_model or os_build or uuids_found or svcs_found:
                        with MULTICAST_LOCK:
                            ent = MULTICAST_ARTIFACTS.setdefault(src_ip, {
                                "hw_model": "", "os_build": "", "uuids": [], "services": [], "last_seen": 0
                            })
                            ent["last_seen"] = now_i
                            if hw_model:
                                ent["hw_model"] = hw_model
                            if os_build:
                                ent["os_build"] = os_build
                            for u_id in uuids_found:
                                if u_id not in ent["uuids"]:
                                    ent["uuids"].append(u_id)
                                    del ent["uuids"][:-8]
                            for sv in svcs_found:
                                if sv not in ent["services"]:
                                    ent["services"].append(sv)
                                    del ent["services"][:-8]
        finally:
            for sk in sock_map:
                try:
                    sk.close()
                except Exception:
                    pass

    t = threading.Thread(target=_worker, name="pc-mcast-listener", daemon=True)
    t.start()


COMMON_SNI_NOISE = {
    "google.com", "googleapis.com", "gstatic.com", "apple.com", "icloud.com", "aaplimg.com",
    "mzstatic.com", "digicert.com", "cloudfront.net", "akamai.net", "akamaiedge.net",
    "akadns.net", "fastly.net", "amazonaws.com", "cloudflare.com", "cloudflare.net",
    "microsoft.com", "live.com", "windows.com", "msftncsi.com", "crashlytics.com",
    "doubleclick.net", "googlesyndication.com", "lencr.org", "pki.goog"
}


def score_rotated_mac_match(
    mac_l: str,
    cur_fp: Dict,
    offline_managed: List[Tuple[str, Dict, Dict]],
    profs_map: Dict,
    state: Dict,
    now_ts: float
):
    """
    Multi-signal behavioral rotated-MAC matcher (Zero-False-Positive):
      1. OS Family match (+35, required)
      2. Exact HTTP User-Agent signature match (+25)
      3. Disappear -> Appear time-window correlation (+20 if offline <=15m, +10 if <=2h)
      4. Distinctive App overlap (+12 each, up to +24)
      5. Non-generic SNI Jaccard similarity (up to +20)
    Returns suspected_relink dict ONLY when winner >= 55% AND >= 15 pts ahead of runner-up.
    """
    cur_fam = (cur_fp or {}).get("os_family", "")
    cur_uuids = set((cur_fp or {}).get("uuids") or [])
    if (not cur_fam and not cur_uuids) or not offline_managed:
        return None
    cur_ua = (cur_fp or {}).get("ua_sig", "")
    cur_model = (cur_fp or {}).get("hw_model", "").strip().lower()
    cur_build = (cur_fp or {}).get("os_build", "").strip().lower()
    cur_prl = (cur_fp or {}).get("dhcp_prl", "").strip()
    cur_apps = set((cur_fp or {}).get("apps") or [])
    cur_snis = {s for s in ((cur_fp or {}).get("snis") or []) if s and s not in COMMON_SNI_NOISE}
    cur_ja3s = set((cur_fp or {}).get("ja3s") or [])
    cur_ja4s = set((cur_fp or {}).get("ja4s") or [])

    last_online_map = state.get("managed_device_last_online") or {}
    first_seen_map = state.get("unknown_mac_first_seen") or {}
    unk_first_seen = float(first_seen_map.get(mac_l, now_ts))

    scored = []
    for m_uid, m_dev, m_fp in offline_managed:
        # 1. Deterministic Hard Protocol UUID Match (SSDP uuid / WS-Discovery urn:uuid / DHCPv6 DUID / Cast id)
        m_uuids = set(m_fp.get("uuids") or [])
        shared_uuids = sorted(cur_uuids & m_uuids)
        if shared_uuids:
            scored.append((100, m_uid, m_dev, m_fp, [f"Hard UUID ({shared_uuids[0][:28]})"], True))
            continue

        if not cur_fam or m_fp.get("os_family") != cur_fam:
            continue
        score = 35
        reasons = [m_fp.get("hw_model") or m_fp.get("os_label") or cur_fam]

        if cur_ua and m_fp.get("ua_sig") and cur_ua == m_fp.get("ua_sig"):
            score += 25
            reasons.append("exact OS/UA")

        # mDNS hardware model (e.g. iPhone15,2) + OS build (rpVr) distinguishes identical-family devices
        m_model = (m_fp.get("hw_model") or "").strip().lower()
        m_build = (m_fp.get("os_build") or "").strip().lower()
        if cur_model and m_model and cur_model == m_model:
            if cur_build and m_build and cur_build == m_build:
                score += 25
                reasons.append(f"mDNS {m_fp.get('hw_model')} ({m_fp.get('os_build')})")
            else:
                score += 18
                reasons.append(f"mDNS {m_fp.get('hw_model')}")

        # Exact DHCP Option 55 Parameter Request List (PRL) stack match
        if cur_prl and m_fp.get("dhcp_prl") and cur_prl == m_fp.get("dhcp_prl"):
            score += 20
            reasons.append("DHCP Option-55 match")

        m_last_on = float(last_online_map.get(m_uid) or m_fp.get("last_seen") or 0)
        if m_last_on > 0:
            gap_sec = abs(unk_first_seen - m_last_on)
            since_off_sec = max(0.0, now_ts - m_last_on)
            if gap_sec <= 900 or since_off_sec <= 900:
                score += 20
                mins_ago = max(1, int(since_off_sec // 60))
                reasons.append(f"offline {mins_ago}m ago")
            elif gap_sec <= 7200 or since_off_sec <= 7200:
                score += 10
                reasons.append("recently offline")

        overlap_apps = sorted(cur_apps & set(m_fp.get("apps") or []))
        if overlap_apps:
            score += min(24, 12 * len(overlap_apps))
            reasons.append("apps: " + ", ".join(overlap_apps[:3]))

        m_snis = {s for s in (m_fp.get("snis") or []) if s and s not in COMMON_SNI_NOISE}
        if cur_snis and m_snis:
            shared_snis = sorted(cur_snis & m_snis)
            union_cnt = len(cur_snis | m_snis)
            jaccard = (len(shared_snis) / union_cnt) if union_cnt > 0 else 0.0
            if len(shared_snis) >= 2 or jaccard >= 0.25:
                sni_pts = min(20, int(round(jaccard * 30)) + min(10, 3 * len(shared_snis)))
                score += sni_pts
                if not overlap_apps:
                    reasons.append("SNIs: " + ", ".join(shared_snis[:2]))

        # TLS JA3 / JA4 client fingerprint overlap (distinguishes OS/app stacks even without HTTP)
        m_ja4s = set(m_fp.get("ja4s") or [])
        m_ja3s = set(m_fp.get("ja3s") or [])
        shared_ja4 = cur_ja4s & m_ja4s
        shared_ja3 = cur_ja3s & m_ja3s
        if shared_ja4:
            score += min(22, 12 + 5 * len(shared_ja4))
            reasons.append("TLS JA4 match")
        elif shared_ja3:
            score += min(18, 10 + 4 * len(shared_ja3))
            reasons.append("TLS JA3 match")

        scored.append((score, m_uid, m_dev, m_fp, reasons, False))

    scored.sort(key=lambda x: x[0], reverse=True)
    if scored and scored[0][0] >= 55:
        if len(scored) == 1 or (scored[0][0] - scored[1][0]) >= 15:
            ts, tu, td, tfp, tr, is_hard = scored[0]
            return {
                "dev_uuid": tu,
                "dev_name": td.get("name", "Device"),
                "profile_name": tfp.get("profile_name") or profs_map.get(td.get("profile", ""), {}).get("name", ""),
                "confidence": 100 if is_hard else min(99, ts),
                "hard_uuid": is_hard,
                "reason": " • ".join(tr)
            }
    return None


def get_ndp_mac_to_ipv6() -> Dict[str, List[str]]:
    """Read FreeBSD IPv6 Neighbor Discovery table (`ndp -an`) to map device MACs to their global/ULA IPv6 addresses."""
    mac_v6: Dict[str, List[str]] = {}
    try:
        out = subprocess.check_output(["/usr/sbin/ndp", "-an"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.strip().split()
            if len(parts) < 2:
                continue
            raw_v6, mac = parts[0], parts[1].lower()
            if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac):
                continue
            # Strip zone identifier (e.g. fe80::1%igb1) and ignore link-local/loopback/multicast
            clean_v6 = raw_v6.split("%")[0]
            try:
                v6_obj = ipaddress.IPv6Address(clean_v6)
                if v6_obj.is_link_local or v6_obj.is_loopback or v6_obj.is_multicast:
                    continue
                bucket = mac_v6.setdefault(mac, [])
                if clean_v6 not in bucket:
                    bucket.append(clean_v6)
            except ValueError:
                pass
    except Exception:
        pass
    return mac_v6


def load_hostname_cache() -> Dict[str, str]:
    if os.path.exists(HOSTNAME_CACHE_PATH):
        try:
            with open(HOSTNAME_CACHE_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
    return {}


def save_hostname_cache(cache: Dict[str, str]) -> None:
    try:
        os.makedirs(os.path.dirname(HOSTNAME_CACHE_PATH), exist_ok=True)
        with open(HOSTNAME_CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(cache, f, indent=2)
    except Exception:
        pass


def discover_network_devices() -> Dict[str, List[Dict]]:
    """
    Discover active LAN devices on the network by combining:
    1. FreeBSD ARP table (`arp -an`) filtered to private LAN subnets (excludes public WAN gateway IPs)
    2. DHCP leases & static mappings from:
       - OPNsense `/conf/config.xml` (DHCP static mappings & Kea reservations)
       - Unbound host overrides (`/var/unbound/host_entries.conf`, `/var/unbound/dhcpleases.conf`)
       - ISC DHCP (`/var/dhcpd/var/db/dhcpd.leases`)
       - Dnsmasq (`/var/db/dnsmasq.leases`, `/var/etc/dnsmasq-hosts`)
       - Kea (`/var/db/kea/kea-leases4.csv`)
    3. Local reverse DNS (`socket.gethostbyaddr`) and IEEE OUI MAC vendor lookup
       (e.g. Apple, Dell, Proxmox, Nintendo, Sony, Samsung) so devices are easy to identify.
    """
    devices_by_ip: Dict[str, Dict[str, str]] = {}
    hostnames_by_mac: Dict[str, str] = {}
    hostnames_by_ip: Dict[str, str] = {}
    oui_map: Dict[str, str] = {}

    # 0. Query OPNsense's native ARP & OUI script (/usr/local/opnsense/scripts/interfaces/list_arp.py)
    # This guarantees 100% identical Manufacturer / Hostname resolution to OPNsense's Interfaces -> Diagnostics -> ARP Table
    opnsense_arp_entries: List[Dict] = []
    for arp_cmd in (
        ["/usr/local/opnsense/scripts/interfaces/list_arp.py", "json"],
        ["/usr/local/sbin/configctl", "interface", "list", "arp", "json"]
    ):
        if os.path.exists(arp_cmd[0]):
            try:
                raw_json = subprocess.check_output(arp_cmd, text=True, stderr=subprocess.DEVNULL)
                parsed = json.loads(raw_json)
                if isinstance(parsed, list) and parsed:
                    opnsense_arp_entries = parsed
                    break
            except Exception:
                pass

    for entry in opnsense_arp_entries:
        if not isinstance(entry, dict):
            continue
        ip = (entry.get("ip") or "").strip()
        mac = (entry.get("mac") or "").strip().lower()
        manufacturer = (entry.get("manufacturer") or "").strip()
        hostname = (entry.get("hostname") or "").strip()
        if hostname == "?":
            hostname = ""
        if mac and len(mac) >= 8 and manufacturer:
            clean_p = mac.replace(":", "").replace("-", "").lower()[:6]
            oui_map[clean_p] = manufacturer
        if ip and hostname:
            hostnames_by_ip[ip] = hostname.split(".")[0]
            if mac:
                hostnames_by_mac[mac] = hostname.split(".")[0]

    # Only well-known hypervisor virtual MAC prefixes (IEEE / standard hypervisor ranges)
    hypervisor_ouis = {
        "bc2411": "Proxmox VE",
        "000c29": "VMware",
        "005056": "VMware",
        "080027": "VirtualBox",
        "525400": "QEMU / KVM",
        "00155d": "Hyper-V"
    }
    for k, v in hypervisor_ouis.items():
        oui_map.setdefault(k, v)

    # Check if OPNsense's built-in Python `netaddr` module is available (used by OPNsense's own list_arp.py)
    try:
        import netaddr
    except ImportError:
        netaddr = None

    def lookup_vendor(mac: str) -> str:
        clean = mac.replace(":", "").replace("-", "").lower()
        prefix = clean[:6]
        if prefix in hypervisor_ouis:
            return hypervisor_ouis[prefix]
        if netaddr is not None:
            try:
                eui = netaddr.EUI(mac)
                org = eui.oui.registration().org
                if org:
                    return org.strip()
            except Exception:
                pass
        v = oui_map.get(prefix, "")
        if v:
            return v
        # Locally Administered Address (LAA) bit: 2nd hex char is 2, 6, A, or E
        if len(clean) >= 2 and clean[1] in ("2", "6", "a", "e"):
            return "Randomized / Virtual MAC"
        return ""

    cached_names = load_hostname_cache()

    def harvest_lldp_cdp_neighbors() -> Tuple[Dict[str, str], Dict[str, str]]:
        """
        1. LLDP & CDP (Cisco Discovery Protocol) neighbor table via `lldpctl -f json` (if lldpd is installed)
           or passive `/usr/sbin/tcpdump` / system logs.
           Switches like Juniper (`f0:1c:2d:...`), Cisco, Ubiquiti, and Proxmox hosts with lldpd
           broadcast `SysName` + management IP + Chassis MAC via LLDP/CDP.
        """
        by_ip: Dict[str, str] = {}
        by_mac: Dict[str, str] = {}
        for lldp_bin in ("/usr/local/sbin/lldpctl", "/usr/sbin/lldpctl"):
            if os.path.exists(lldp_bin):
                try:
                    out = subprocess.check_output([lldp_bin, "-f", "json"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
                    data = json.loads(out)
                    interfaces = data.get("lldp", {}).get("interface", [])
                    if isinstance(interfaces, dict):
                        interfaces = [interfaces]
                    for iface_obj in interfaces:
                        if not isinstance(iface_obj, dict):
                            continue
                        for _, iface_data in iface_obj.items():
                            chassis = iface_data.get("chassis", {})
                            for chassis_name, chassis_info in chassis.items():
                                sys_name = chassis_name if not isinstance(chassis_info, dict) else (chassis_info.get("name", {}).get("value") or chassis_name)
                                if not sys_name or not isinstance(sys_name, str):
                                    continue
                                short_name = sys_name.split(".")[0].strip()
                                if isinstance(chassis_info, dict):
                                    cid = chassis_info.get("id", {})
                                    if isinstance(cid, dict) and cid.get("type") == "mac":
                                        mac_val = (cid.get("value") or "").strip().lower()
                                        if mac_val:
                                            by_mac[mac_val] = short_name
                                    mgmt_ips = chassis_info.get("mgmt-ip", [])
                                    if isinstance(mgmt_ips, dict):
                                        mgmt_ips = [mgmt_ips]
                                    for mip in mgmt_ips:
                                        ip_val = mip.get("value") if isinstance(mip, dict) else str(mip)
                                        if ip_val:
                                            by_ip[ip_val.strip()] = short_name
                except Exception:
                    pass
        return by_ip, by_mac

    def harvest_ssdp_upnp_multicast() -> Dict[str, str]:
        """
        2. SSDP / UPnP Multicast M-SEARCH (239.255.255.250:1900)
           Discovers Smart TVs, Game Consoles, Media Servers, Home Assistant, Printers, and Routers/Switches
           and fetches their UPnP XML `<friendlyName>` or `<modelName>`.
        """
        ssdp_names: Dict[str, str] = {}
        locations: Dict[str, str] = {}
        try:
            msg = (
                "M-SEARCH * HTTP/1.1\r\n"
                "HOST: 239.255.255.250:1900\r\n"
                'MAN: "ssdp:discover"\r\n'
                "MX: 1\r\n"
                "ST: ssdp:all\r\n\r\n"
            ).encode("ascii")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.settimeout(0.35)
            sock.sendto(msg, ("239.255.255.250", 1900))
            deadline = time.time() + 0.35
            while time.time() < deadline:
                try:
                    data, addr = sock.recvfrom(2048)
                    sender_ip = addr[0]
                    text = data.decode("utf-8", errors="ignore")
                    if sender_ip not in locations:
                        m_loc = re.search(r"^LOCATION:\s*(http://[^\r\n]+)", text, re.IGNORECASE | re.MULTILINE)
                        if m_loc:
                            locations[sender_ip] = m_loc.group(1).strip()
                except socket.timeout:
                    break
            sock.close()
        except Exception:
            pass

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        ssdp_opener = urllib.request.build_opener(_NoRedirect())
        local_router_set = set(get_opnsense_local_interface_ips())
        for ip_str, loc_url in list(locations.items())[:20]:
            try:
                if ip_str in local_router_set or not ipaddress.ip_address(ip_str).is_private:
                    continue
                parsed_loc = urllib.parse.urlparse(loc_url)
                if parsed_loc.scheme != "http" or parsed_loc.hostname != ip_str:
                    continue
                req = urllib.request.Request(loc_url, headers={"User-Agent": "OPNsense-KiddoGate/3.0"})
                with ssdp_opener.open(req, timeout=0.45) as resp:
                    xml_text = resp.read(16384).decode("utf-8", errors="ignore")
                    m_fn = re.search(r"<friendlyName>([^<]{2,64})</friendlyName>", xml_text, re.IGNORECASE)
                    m_mn = re.search(r"<modelName>([^<]{2,64})</modelName>", xml_text, re.IGNORECASE)
                    if m_fn:
                        ssdp_names[ip_str] = m_fn.group(1).strip()
                    elif m_mn:
                        ssdp_names[ip_str] = m_mn.group(1).strip()
            except Exception:
                pass
        return ssdp_names

    def harvest_bonjour_mdns_multicast() -> Dict[str, str]:
        """
        3. Bonjour / mDNS Multicast DNS-SD Browse (`224.0.0.251:5353`)
           Broadcasts a multi-question mDNS query for `_services._dns-sd._udp.local`, `_workstation._tcp.local`,
           `_device-info._tcp.local`, `_companion-link._tcp.local`, and `_http._tcp.local` and extracts the
           `.local` target hostname for every responding IPv4 peer.
        """
        mdns_names: Dict[str, str] = {}
        try:
            def encode_dns_name(fqdn: str) -> bytes:
                return b"".join(bytes([len(p)]) + p.encode("ascii") for p in fqdn.split(".")) + b"\x00"

            services = [
                "_services._dns-sd._udp.local",
                "_workstation._tcp.local",
                "_device-info._tcp.local",
                "_googlecast._tcp.local",
                "_airplay._tcp.local",
                "_raop._tcp.local",
                "_spotify-connect._tcp.local",
                "_amzn-wplay._tcp.local",
                "_matter._tcp.local",
                "_hap._tcp.local",
                "_ssh._tcp.local",
                "_http._tcp.local",
                "_smb._tcp.local"
            ]
            questions = b"".join(encode_dns_name(s) + struct.pack(">HH", 12, 1) for s in services)
            pkt = struct.pack(">HHHHHH", 0x0000, 0x0000, len(services), 0, 0, 0) + questions

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(0.35)
            sock.sendto(pkt, ("224.0.0.251", 5353))
            deadline = time.time() + 0.35
            while time.time() < deadline:
                try:
                    data, addr = sock.recvfrom(4096)
                    sender_ip = addr[0]
                    # Look for hostname labels right before \x05local in DNS records
                    for m in re.finditer(rb"[\x02-\x3f]([A-Za-z0-9][A-Za-z0-9_\-]{1,62})\x05local", data[12:]):
                        cand = m.group(1).decode("utf-8", errors="ignore")
                        if cand.lower() not in ("_tcp", "_udp", "_dns-sd", "_services", "_workstation", "_device-info", "_http", "_ssh", "_smb", "local"):
                            # Strip trailing MAC suffix if Avahi `_workstation` format: "hostname [aa:bb:cc:dd:ee:ff]"
                            clean_cand = cand.split("[")[0].strip()
                            if clean_cand:
                                mdns_names.setdefault(sender_ip, clean_cand)
                                break
                except socket.timeout:
                    break
            sock.close()
        except Exception:
            pass
        return mdns_names

    def probe_netbios_or_mdns_name(ip_str: str) -> str:
        """
        Multi-protocol active hostname discovery for static-IP devices (switches, hypervisors, VMs)
        that do not register a hostname in DHCP:
        1. Bonjour / mDNS unicast PTR query + `_services._dns-sd._udp.local` (UDP 5353)
        2. LLMNR unicast PTR query (UDP 5355) — Windows/systemd-resolved
        3. NetBIOS Node Status NBSTAT (UDP 137) — Windows/Samba
        4. SNMPv1/v2c `sysName.0` (OID 1.3.6.1.2.1.1.5.0, community `public` on UDP 161) — Juniper/Cisco switches, Dell iDRAC, Linux snmpd
        5. HTTPS TLS Certificate Subject CN / SAN & Web `<title>` (TCP 8006 Proxmox, TCP 443, TCP 8443, TCP 80)
        6. SSH Banner hostname inspection (TCP 22)
        """
        rev_ptr = ".".join(reversed(ip_str.split("."))) + ".in-addr.arpa"
        qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in rev_ptr.split(".")) + b"\x00"
        dns_ptr_pkt = struct.pack(">HHHHHH", 0x1234, 0x0000, 1, 0, 0, 0) + qname + struct.pack(">HH", 12, 1)

        # 1 & 2. Try Bonjour/mDNS (UDP 5353) and LLMNR (UDP 5355) unicast PTR queries
        for port in (5353, 5355):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(0.14)
                sock.sendto(dns_ptr_pkt, (ip_str, port))
                data, _ = sock.recvfrom(512)
                sock.close()
                ans_slice = data[12 + len(qname) + 4:] if len(data) > 12 + len(qname) + 4 else data[12:]
                m = re.search(rb"([A-Za-z0-9_\-]{2,63})\x05local", ans_slice)
                if not m:
                    m = re.search(rb"([A-Za-z0-9_\-]{2,63})(?:\x05local|\x00)", ans_slice)
                if m:
                    candidate = m.group(1).decode("utf-8", errors="ignore")
                    if candidate and not candidate.isdigit() and candidate.lower() not in ("in-addr", "arpa", "ip6", "local", "lan", "localhost"):
                        return candidate
            except Exception:
                pass

        # 3. Try NetBIOS Node Status (NBSTAT) query on UDP 137
        try:
            nb_pkt = (
                b"\x80\x94\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
                b"\x00\x21\x00\x01"
            )
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.14)
            sock.sendto(nb_pkt, (ip_str, 137))
            data, _ = sock.recvfrom(512)
            sock.close()
            if len(data) > 57:
                num_names = data[56]
                offset = 57
                for _ in range(num_names):
                    if offset + 18 > len(data):
                        break
                    raw_name = data[offset:offset + 15].decode("ascii", errors="ignore").strip()
                    nb_type = data[offset + 15]
                    nb_flags = struct.unpack(">H", data[offset + 16:offset + 18])[0]
                    offset += 18
                    if nb_type in (0x00, 0x20) and (nb_flags & 0x8000) == 0 and raw_name:
                        return raw_name
        except Exception:
            pass

        # 4. Try SNMP v2c GET sysName.0 (OID 1.3.6.1.2.1.1.5.0) on UDP 161 (Juniper switches, Dell servers, routers, NAS)
        try:
            # ASN.1 BER encoded SNMPv2c GET-REQUEST for 1.3.6.1.2.1.1.5.0 with community "public"
            snmp_pkt = bytes.fromhex(
                "302902010104067075626c6963a01c020412345678020100020100300e300c06082b060102010105000500"
            )
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.14)
            sock.sendto(snmp_pkt, (ip_str, 161))
            data, _ = sock.recvfrom(512)
            sock.close()
            # Look for ASN.1 OCTET STRING (0x04 <len> <hostname>) after OID 2b 06 01 02 01 01 05 00
            oid_marker = bytes.fromhex("2b06010201010500")
            idx = data.find(oid_marker)
            if idx != -1 and idx + 10 < len(data):
                val_type = data[idx + 8]
                val_len = data[idx + 9]
                if val_type == 0x04 and 1 < val_len <= 64 and idx + 10 + val_len <= len(data):
                    sys_name = data[idx + 10:idx + 10 + val_len].decode("utf-8", errors="ignore").strip()
                    if sys_name:
                        return sys_name.split(".")[0]
        except Exception:
            pass

        # 5. Try TLS Certificate CN / SAN & HTTP Title on common management & media ports
        for tls_port in (8006, 443, 8443, 9090, 9443, 8123, 32400, 8920, 5001, 10000):
            try:
                raw_sock = socket.create_connection((ip_str, tls_port), timeout=0.16)
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(raw_sock, server_hostname=ip_str) as ssock:
                    der_cert = ssock.getpeercert(binary_form=True)
                    if der_cert:
                        cert_text = der_cert.decode("latin1", errors="ignore")
                        # Match FQDN or CommonName in DER subject/SAN
                        for m_cn in re.finditer(r"([a-zA-Z][a-zA-Z0-9\-_]{1,31})\.(?:lan|local|home|internal|localdomain|proxmox|pve|arpa)", cert_text, re.IGNORECASE):
                            found = m_cn.group(1)
                            if found.lower() not in ("www", "localhost", "pve-root-ca", "proxmox", "example"):
                                return found
                    ssock.settimeout(0.16)
                    ssock.sendall(f"GET / HTTP/1.0\r\nHost: {ip_str}\r\n\r\n".encode("ascii"))
                    resp = ssock.recv(2048).decode("utf-8", errors="ignore")
                    m_title = re.search(r"<title>([^<]{2,80})</title>", resp, re.IGNORECASE)
                    if m_title:
                        title = m_title.group(1).strip()
                        if " - Proxmox" in title:
                            return title.split(" - Proxmox")[0].strip()
                        if title and not any(w in title.lower() for w in (
                            "redirect", "error", "404", "403", "401", "400", "500", "502", "503",
                            "unauthorized", "forbidden", "not found", "bad request", "bad gateway",
                            "access denied", "service unavailable", "moved permanently", "login", "sign in",
                            "index of", "welcome to nginx", "apache2", "iis", "untitled", "loading", "document"
                        )):
                            return title[:32]
            except Exception:
                pass

        # 6. Try plain HTTP / Smart TV / DIAL / Chromecast / Arr / Media Server ports
        # Port 8008: Chromecast / Android TV / FN-LINK Smart TV Eureka info (`/setup/eureka_info`)
        # Port 8009/8008/8080/8096/7878/8989/9696/3000/5000/8123/9000/32400/80
        try:
            with socket.create_connection((ip_str, 8008), timeout=0.14) as esock:
                esock.settimeout(0.14)
                esock.sendall(f"GET /setup/eureka_info HTTP/1.0\r\nHost: {ip_str}\r\n\r\n".encode("ascii"))
                resp = esock.recv(4096).decode("utf-8", errors="ignore")
                m_name = re.search(r'"name"\s*:\s*"([^"]{2,48})"', resp)
                if m_name:
                    return m_name.group(1).strip()
        except Exception:
            pass

        # Port 8060: Roku / Smart TV ECP device-info
        try:
            with socket.create_connection((ip_str, 8060), timeout=0.14) as rsock:
                rsock.settimeout(0.14)
                rsock.sendall(f"GET /query/device-info HTTP/1.0\r\nHost: {ip_str}\r\n\r\n".encode("ascii"))
                resp = rsock.recv(4096).decode("utf-8", errors="ignore")
                m_fn = re.search(r"<friendly-device-name>([^<]{2,48})</friendly-device-name>", resp, re.IGNORECASE)
                if not m_fn:
                    m_fn = re.search(r"<user-device-name>([^<]{2,48})</user-device-name>", resp, re.IGNORECASE)
                if m_fn:
                    return m_fn.group(1).strip()
        except Exception:
            pass

        for http_port in (80, 8080, 8096, 8123, 32400, 7878, 8989, 9696, 8181, 5055, 6767, 9000, 3000, 5000, 8000):
            try:
                with socket.create_connection((ip_str, http_port), timeout=0.12) as hsock:
                    hsock.settimeout(0.14)
                    hsock.sendall(f"GET / HTTP/1.0\r\nHost: {ip_str}\r\n\r\n".encode("ascii"))
                    resp = hsock.recv(4096).decode("utf-8", errors="ignore")
                    m_title = re.search(r"<title>([^<]{2,64})</title>", resp, re.IGNORECASE)
                    if m_title:
                        title = m_title.group(1).strip()
                        if title and not any(w in title.lower() for w in (
                            "redirect", "error", "404", "403", "401", "400", "500", "502", "503",
                            "unauthorized", "forbidden", "not found", "bad request", "bad gateway",
                            "access denied", "service unavailable", "moved permanently", "login", "sign in",
                            "index of", "welcome to nginx", "apache2", "iis", "untitled", "loading", "document"
                        )):
                            return title[:32]
                    # Check if HTTP Redirect or Server header reveals app name (e.g. Plex, Jellyfin, Sonarr, Radarr, AdGuard, Pi-hole, Synology, Proxmox)
                    for app_sig, app_label in (
                        ("X-Plex-Protocol", "Plex Media Server"),
                        ("Jellyfin", "Jellyfin Server"),
                        ("Sonarr", "Sonarr"),
                        ("Radarr", "Radarr"),
                        ("Prowlarr", "Prowlarr"),
                        ("Bazarr", "Bazarr"),
                        ("Overseerr", "Overseerr"),
                        ("Portainer", "Portainer"),
                        ("AdGuard", "AdGuard Home"),
                        ("pi-hole", "Pi-hole"),
                        ("Home Assistant", "Home Assistant"),
                        ("TrueNAS", "TrueNAS")
                    ):
                        if app_sig.lower() in resp.lower():
                            return app_label
            except Exception:
                pass

        # 7. Service port fingerprint fallback for silent appliances (Amazon Echo/FireTV, Android TV, Linux VM)
        open_ports = []
        for p, pname in (
            (55443, "Amazon Fire TV / Echo"),
            (4070, "Amazon Echo (Spotify Connect)"),
            (8888, "Amazon Alexa / Echo"),
            (5555, "Android TV / Fire TV (ADB)"),
            (8009, "Google Cast / Android TV"),
            (62078, "Apple iOS / Apple TV"),
            (548, "macOS / NAS (AFP)"),
            (445, "SMB File Server"),
            (9092, "Kafka / Media VM"),
            (5432, "PostgreSQL VM"),
            (3306, "MySQL / MariaDB VM"),
            (6379, "Redis VM"),
            (27017, "MongoDB VM"),
            (2049, "NFS Server VM"),
            (22, "Linux SSH Host")
        ):
            try:
                with socket.create_connection((ip_str, p), timeout=0.08):
                    open_ports.append((p, pname))
                    if p != 22:
                        break
            except Exception:
                pass

        if open_ports:
            # Prefer specific service port name over generic SSH
            for p, pname in open_ports:
                if p != 22:
                    return pname
            return open_ports[0][1]

        return ""

    def is_private_lan_ip(ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
            return addr.is_private and not addr.is_loopback and not addr.is_link_local
        except ValueError:
            return False

    # 1. Parse OPNsense /conf/config.xml for ISC DHCP, Kea, Dnsmasq static hosts & Unbound host overrides
    static_hosts_map: Dict[str, Tuple[str, str]] = {}
    local_router_ips: Set[str] = set(get_opnsense_local_interface_ips())
    if os.path.exists(CONFIG_XML_PATH):
        try:
            tree = ET.parse(CONFIG_XML_PATH)
            root = tree.getroot()
            # ISC DHCP staticmap entries
            for sm in root.findall("./dhcpd/*/staticmap"):
                mac = (sm.findtext("mac") or "").strip().lower()
                ip = (sm.findtext("ipaddr") or "").strip()
                host = (sm.findtext("hostname") or sm.findtext("descr") or "").strip()
                if host and ip:
                    hostnames_by_ip[ip] = host
                if host and mac:
                    hostnames_by_mac[mac] = host
                if ip and is_private_lan_ip(ip) and ip not in local_router_ips:
                    static_hosts_map[ip] = (host, mac)
            # Kea DHCPv4 reservations
            for res in root.findall("./OPNsense/Kea/dhcp4/reservations/reservation"):
                mac = (res.findtext("hw_address") or "").strip().lower()
                ip = (res.findtext("ip_address") or "").strip()
                host = (res.findtext("hostname") or res.findtext("description") or "").strip()
                if host and ip:
                    hostnames_by_ip[ip] = host
                if host and mac:
                    hostnames_by_mac[mac] = host
                if ip and is_private_lan_ip(ip) and ip not in local_router_ips:
                    static_hosts_map[ip] = (host, mac)
            # OPNsense Dnsmasq static host reservations (both MVC ./OPNsense/dnsmasq/hosts and legacy ./dnsmasq/hosts)
            for dm_h in list(root.findall("./OPNsense/dnsmasq/hosts")) + list(root.findall("./dnsmasq/hosts")):
                ip = (dm_h.findtext("ip") or "").strip()
                mac = (dm_h.findtext("hwaddr") or dm_h.findtext("mac") or "").strip().lower()
                host = (dm_h.findtext("host") or dm_h.findtext("descr") or "").strip()
                if host and ip:
                    hostnames_by_ip[ip] = host
                if host and mac:
                    hostnames_by_mac[mac] = host
                if ip and is_private_lan_ip(ip) and ip not in local_router_ips:
                    static_hosts_map[ip] = (host, mac)
            # OPNsense Unbound Host Overrides
            for ub_h in root.findall("./OPNsense/unboundplus/hosts/host"):
                if (ub_h.findtext("enabled") or "1").strip() != "1":
                    continue
                ip = (ub_h.findtext("server") or "").strip()
                host = (ub_h.findtext("hostname") or ub_h.findtext("description") or "").strip()
                if host and ip:
                    hostnames_by_ip.setdefault(ip, host)
                if ip and is_private_lan_ip(ip) and ip not in local_router_ips and ip not in static_hosts_map:
                    static_hosts_map[ip] = (host, "")
        except Exception:
            pass

    # 2. Parse Unbound local host entries (/var/unbound/host_entries.conf & dhcpleases.conf)
    for ub_path in ("/var/unbound/host_entries.conf", "/var/unbound/dhcpleases.conf"):
        if os.path.exists(ub_path):
            try:
                with open(ub_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        # Format: local-data: "myhost.lan. IN A 192.168.1.30" or local-data-ptr: "192.168.1.30 myhost.lan"
                        m_ptr = re.search(r'local-data-ptr:\s*"(\d+\.\d+\.\d+\.\d+)\s+([^"\s]+)"', line)
                        if m_ptr:
                            ip, fqdn = m_ptr.group(1), m_ptr.group(2)
                            short = fqdn.split(".")[0]
                            if short and short != "localhost":
                                hostnames_by_ip.setdefault(ip, short)
                        m_a = re.search(r'local-data:\s*"([^"\s]+)\.\s+(?:IN\s+)?A\s+(\d+\.\d+\.\d+\.\d+)"', line)
                        if m_a:
                            fqdn, ip = m_a.group(1), m_a.group(2)
                            short = fqdn.split(".")[0]
                            if short and short != "localhost":
                                hostnames_by_ip.setdefault(ip, short)
            except Exception:
                pass

    # 3. Parse ISC DHCP leases if present (only use ACTIVE leases for IP -> hostname mapping,
    #    and verify the lease's MAC matches to prevent expired lease blocks from mislabeling a recycled IP!)
    dhcp_lease_by_mac: Dict[str, str] = {}
    isc_leases = "/var/dhcpd/var/db/dhcpd.leases"
    if os.path.exists(isc_leases):
        try:
            with open(isc_leases, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            for block in re.findall(r"lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{([^}]*)\}", content):
                ip, body = block[0], block[1]
                if not is_private_lan_ip(ip):
                    continue
                is_active_lease = "binding state active" in body
                m_mac = re.search(r"hardware\s+ethernet\s+([0-9a-fA-F:]{17});", body)
                m_host = re.search(r'(?:client-hostname|hostname)\s+"([^"]+)";', body)
                mac = m_mac.group(1).lower() if m_mac else ""
                hostname = m_host.group(1).strip() if m_host else ""
                if hostname and mac:
                    hostnames_by_mac[mac] = hostname
                    dhcp_lease_by_mac[mac] = hostname
                if hostname and is_active_lease:
                    hostnames_by_ip[ip] = hostname
                if mac and is_active_lease:
                    existing_host = hostnames_by_mac.get(mac) or ""
                    devices_by_ip[ip] = {
                        "ip_address": ip,
                        "mac_address": mac,
                        "hostname": existing_host,
                        "dhcp_hostname": dhcp_lease_by_mac.get(mac, ""),
                        "vendor": lookup_vendor(mac),
                        "intf": "dhcp",
                        "online": False
                    }
        except Exception:
            pass

    # 4. Parse Dnsmasq leases if present
    for dnsmasq_leases in ("/var/db/dnsmasq.leases", "/var/etc/dnsmasq-hosts"):
        if os.path.exists(dnsmasq_leases):
            try:
                with open(dnsmasq_leases, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        parts = line.strip().split()
                        if len(parts) >= 4 and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[2]):
                            mac, ip, host = parts[1].lower(), parts[2], parts[3]
                            clean_h = "" if host == "*" else host
                            if clean_h:
                                hostnames_by_ip[ip] = clean_h
                                hostnames_by_mac[mac] = clean_h
                                dhcp_lease_by_mac[mac] = clean_h
                            if is_private_lan_ip(ip) and ip not in local_router_ips and ip not in static_hosts_map:
                                static_hosts_map[ip] = (clean_h, mac)
            except Exception:
                pass

    # 5. Parse Kea DHCPv4 leases if present
    kea_leases = "/var/db/kea/kea-leases4.csv"
    if os.path.exists(kea_leases):
        try:
            with open(kea_leases, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("address,"):
                        continue
                    parts = line.strip().split(",")
                    if len(parts) >= 9:
                        ip, mac, host = parts[0], parts[1].lower(), parts[8].strip()
                        if host:
                            clean_h = host.split(".")[0]
                            hostnames_by_ip[ip] = clean_h
                            if mac:
                                hostnames_by_mac[mac] = clean_h
                                dhcp_lease_by_mac[mac] = clean_h
        except Exception:
            pass

    # 6. Parse live ARP table (`arp -an`)
    try:
        out = subprocess.check_output(["/usr/sbin/arp", "-an"], text=True, stderr=subprocess.DEVNULL)
        # Exclude OPNsense's own local interfaces (marked "permanent") and incomplete entries
        pattern = re.compile(r"^(\S+)\s+\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{17})\s+on\s+(\S+)(.*)$")
        for line in out.splitlines():
            if "(incomplete)" in line or "permanent" in line:
                continue
            m = pattern.search(line.strip())
            if m:
                arp_host, ip, mac, intf = m.group(1), m.group(2), m.group(3).lower(), m.group(4)
                if not is_private_lan_ip(ip):
                    continue
                # Always prefer MAC-verified hostname over IP-indexed hostname so recycled DHCP IPs never inherit an old phone's name!
                hostname = hostnames_by_mac.get(mac) or ""
                name_source = "DHCP (MAC Verified)" if hostname else ""
                is_rand_arp = is_randomized_mac(mac)
                if not hostname and not is_rand_arp and arp_host != "?":
                    cand_h = arp_host.split(".")[0]
                    if cand_h.lower() not in ("arpa", "in-addr", "ip6", "localhost") and not cand_h.isdigit():
                        hostname = cand_h
                        name_source = "ARP / Reverse DNS"
                if not hostname and not is_rand_arp and ip in hostnames_by_ip:
                    cand_h = hostnames_by_ip[ip]
                    if cand_h.lower() not in ("arpa", "in-addr", "ip6", "localhost"):
                        hostname = cand_h
                        name_source = "DHCP / Local DNS"
                if not hostname and not is_rand_arp:
                    try:
                        rdns = socket.gethostbyaddr(ip)[0]
                        cand_h = rdns.split(".")[0] if (rdns and rdns != ip) else ""
                        if cand_h and cand_h.lower() not in ("arpa", "in-addr", "ip6", "localhost") and not cand_h.isdigit():
                            hostname = cand_h
                            name_source = "Reverse DNS"
                    except Exception:
                        pass
                vendor = lookup_vendor(mac)
                devices_by_ip[ip] = {
                    "ip_address": ip,
                    "mac_address": mac,
                    "hostname": hostname,
                    "dhcp_hostname": dhcp_lease_by_mac.get(mac, ""),
                    "name_source": name_source,
                    "vendor": vendor,
                    "intf": intf,
                    "online": True
                }
    except Exception:
        pass

    # 6b. Include configured static hosts / Dnsmasq reservations / Unbound overrides even if idle (ARP aged out)
    for s_ip, (s_host, s_mac) in static_hosts_map.items():
        if s_ip in devices_by_ip or s_ip in local_router_ips:
            continue
        disp_h = s_host or hostnames_by_ip.get(s_ip, "")
        devices_by_ip[s_ip] = {
            "ip_address": s_ip,
            "mac_address": s_mac,
            "hostname": disp_h,
            "dhcp_hostname": disp_h,
            "name_source": "Static Host / Reservation",
            "vendor": lookup_vendor(s_mac) if s_mac else "Static Host",
            "intf": "static",
            "online": False
        }

    # Map active pf connections per LAN IP to fingerprint silent/randomized-MAC devices
    # (Apple Push 5223 / 17.x.x.x, Google FCM 5228, Meta 57.144.x.x / 157.240.x.x, TikTok, Roblox, Discord)
    def get_pf_device_hints() -> Dict[str, str]:
        os_hints: Dict[str, str] = {}
        app_tags: Dict[str, Set[str]] = {}
        try:
            out = subprocess.check_output(["/sbin/pfctl", "-ss"], text=True, stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                pairs = re.findall(r"\b(\d+\.\d+\.\d+\.\d+):(\d+)", line)
                if len(pairs) < 2:
                    continue
                src_ip = ""
                dst_ip = ""
                dst_port = 0
                for ip_s, p_s in pairs:
                    try:
                        addr = ipaddress.IPv4Address(ip_s)
                        if addr.is_private and not addr.is_loopback and not addr.is_link_local:
                            src_ip = ip_s
                        elif not addr.is_private and not addr.is_loopback and not addr.is_multicast:
                            dst_ip = ip_s
                            dst_port = int(p_s)
                    except ValueError:
                        pass
                if not src_ip or not dst_ip:
                    continue
                if dst_port == 5223 or dst_ip.startswith("17."):
                    # Apple APNs / 17.0.0.0/8 is authoritative for Apple devices (even if Gmail/YouTube uses port 5228)
                    os_hints[src_ip] = "Apple iPhone / iPad"
                elif dst_port in (5228, 5229, 5230) and src_ip not in os_hints:
                    os_hints[src_ip] = "Android Phone / Tablet"
                # Check active app traffic signatures
                if dst_ip.startswith(("57.144.", "157.240.", "31.13.", "163.70.")):
                    app_tags.setdefault(src_ip, set()).add("Meta/FB/IG")
                elif dst_ip.startswith(("130.44.212.", "139.177.", "147.160.")) or dst_ip.startswith("23.199."):
                    app_tags.setdefault(src_ip, set()).add("TikTok")
                elif dst_ip.startswith("128.116."):
                    app_tags.setdefault(src_ip, set()).add("Roblox")
                elif dst_port == 4500:
                    app_tags.setdefault(src_ip, set()).add("Wi-Fi Calling")
        except Exception:
            pass
        combined: Dict[str, str] = {}
        for ip_k in set(os_hints.keys()) | set(app_tags.keys()):
            base_os = os_hints.get(ip_k, "Mobile Device")
            tags = sorted(app_tags.get(ip_k, []))
            combined[ip_k] = f"{base_os} [{'/'.join(tags)}]" if tags else base_os
        return combined

    pf_hints = get_pf_device_hints()

    # Smart vendor-to-device-type inference for appliances that never broadcast a hostname over DHCP/mDNS (e.g. Nintendo Switch)
    vendor_device_labels = [
        ("nintendo", "Nintendo Switch"),
        ("sony interactive", "PlayStation Console"),
        ("microsoft", "Xbox / Microsoft Device"),
        ("fn-link", "Smart TV / Media Device"),
        ("amazon", "Amazon Echo / Fire TV"),
        ("roku", "Roku Streaming Player"),
        ("sonos", "Sonos Speaker"),
        ("ecobee", "ecobee Thermostat"),
        ("ring", "Ring Camera / Doorbell"),
        ("wyze", "Wyze Smart Device"),
        ("tuya", "Smart Home IoT Device"),
        ("espressif", "ESP Smart Home Device"),
        ("shenzhen", "Smart Home / IoT Device")
    ]

    # Purge stale inferred placeholder names (e.g. "Mobile Device (Private Wi-Fi) (.147)") from cached_names
    # so live Suricata L7 / mDNS / DHCP names always refresh cleanly!
    def is_inferred_placeholder_name(name_s: str) -> bool:
        n_l = (name_s or "").strip().lower()
        if not n_l:
            return True
        if re.search(r"\(\.\d{1,3}\)$", n_l):
            return True
        if n_l in ("arpa", "in-addr", "unauthorized", "localhost"):
            return True
        return n_l.startswith(("mobile device (", "smart tv /", "apple iphone /", "apple ios /", "amazon fire tv", "android device"))

    cache_purged = False
    for ck in list(cached_names.keys()):
        if is_inferred_placeholder_name(cached_names.get(ck, "")):
            cached_names.pop(ck, None)
            cache_purged = True
    if cache_purged:
        save_hostname_cache(cached_names)

    # Parallel probe any remaining online devices without a hostname:
    # First run L2/Multicast discovery (LLDP/CDP, Bonjour/mDNS multicast DNS-SD, SSDP/UPnP) + check persistent cache by MAC ONLY
    # (Never look up cached_names by IP for randomized-MAC devices, because DHCP recycles IPs across different phones!)
    lldp_by_ip, lldp_by_mac = harvest_lldp_cdp_neighbors()
    for ip, dev in devices_by_ip.items():
        if not dev.get("hostname"):
            mac = dev.get("mac_address", "")
            if mac in lldp_by_mac or ip in lldp_by_ip:
                dev["hostname"] = lldp_by_mac.get(mac) or lldp_by_ip.get(ip) or ""
                dev["name_source"] = "LLDP / Switch Neighbor"
            elif mac and mac in cached_names:
                dev["hostname"] = cached_names[mac]
                dev["name_source"] = "Cached (MAC Match)"
            elif not is_randomized_mac(mac) and ip in cached_names:
                dev["hostname"] = cached_names[ip]
                dev["name_source"] = "Cached (Static IP)"

    unknown_ips = [ip for ip, d in devices_by_ip.items() if d.get("online") and not d.get("hostname")]
    if unknown_ips:
        with concurrent.futures.ThreadPoolExecutor(max_workers=14) as pool:
            fut_bonjour = pool.submit(harvest_bonjour_mdns_multicast)
            fut_ssdp = pool.submit(harvest_ssdp_upnp_multicast)
            future_to_ip = {pool.submit(probe_netbios_or_mdns_name, ip): ip for ip in unknown_ips}

            try:
                bonjour_map = fut_bonjour.result(timeout=0.6)
                for ip, bname in bonjour_map.items():
                    if ip in devices_by_ip and not devices_by_ip[ip].get("hostname"):
                        devices_by_ip[ip]["hostname"] = bname
                        devices_by_ip[ip]["name_source"] = "Bonjour / mDNS"
            except Exception:
                pass

            try:
                ssdp_map = fut_ssdp.result(timeout=0.9)
                for ip, sname in ssdp_map.items():
                    if ip in devices_by_ip and not devices_by_ip[ip].get("hostname"):
                        devices_by_ip[ip]["hostname"] = sname
                        devices_by_ip[ip]["name_source"] = "UPnP / SSDP"
            except Exception:
                pass

            for fut in concurrent.futures.as_completed(future_to_ip):
                ip = future_to_ip[fut]
                try:
                    probed_name = fut.result()
                    if probed_name and not devices_by_ip[ip].get("hostname"):
                        devices_by_ip[ip]["hostname"] = probed_name
                        devices_by_ip[ip]["name_source"] = "NetBIOS / Service Probe"
                except Exception:
                    pass

    # Final pass: for silent devices (Nintendo Switch, closed-port IoT, randomized-MAC phones),
    # prefer rich Suricata Layer-7 OS/App fingerprints when available, falling back seamlessly to pf/OUI hints.
    # IMPORTANT: Keep `raw_hostname` strictly equal to the genuine DHCP / mDNS hostname (empty if inferred!)
    # so inferred labels like "Apple iPhone (iOS 18.3) (.121)" are NEVER used as a `tracked_hostname` for auto-merging MACs!
    disc_state = load_state()
    l7_dev_fp = disc_state.get("suricata_device_fp", {})
    managed_fp_map = disc_state.get("managed_device_fp", {})

    for ip, dev in devices_by_ip.items():
        mac_addr = dev.get("mac_address", "")
        dev["is_randomized"] = is_randomized_mac(mac_addr)
        genuine_host = dev.get("dhcp_hostname") or (dev.get("hostname", "") if dev.get("name_source") in ("DHCP (MAC Verified)", "Bonjour / mDNS", "UPnP / SSDP") else "")
        dev["raw_hostname"] = genuine_host if not is_generic_device_hostname(genuine_host) else ""

        l7_info = l7_dev_fp.get(ip) or {}
        l7_label = l7_info.get("hw_model") or l7_info.get("os_label", "")
        if l7_info.get("hw_model") and l7_info.get("os_family") == "apple" and not l7_label.lower().startswith("apple"):
            l7_label = "Apple " + l7_label
        l7_apps = l7_info.get("apps", [])
        host_l = (dev.get("dhcp_hostname") or dev.get("hostname") or "").lower()
        vendor_l_fp = (dev.get("vendor") or "").lower()
        if l7_label or l7_apps:
            base_l7 = l7_label or pf_hints.get(ip, "Network Device")
            if "amazon" in vendor_l_fp and base_l7.startswith("Android"):
                base_l7 = "Fire OS / " + base_l7
            dev["os_fingerprint"] = f"{base_l7} [{'/'.join(l7_apps[:4])}]" if l7_apps else base_l7
            dev["l7_detected"] = True
        else:
            pf_h = pf_hints.get(ip, "")
            if pf_h and any(k in host_l for k in ("iphone", "ipad", "macbook", "imac", "apple")):
                pf_h = pf_h.replace("Android Phone / Tablet", "Apple iPhone / iPad")
            dev["os_fingerprint"] = pf_h
            dev["l7_detected"] = False

        if not dev.get("hostname"):
            vendor_l = (dev.get("vendor") or "").lower()
            matched_label = ""
            if l7_label:
                matched_label = l7_label
            if not matched_label:
                for v_key, v_label in vendor_device_labels:
                    if v_key in vendor_l:
                        matched_label = v_label
                        break
            if not matched_label and ip in pf_hints:
                matched_label = pf_hints[ip]
            if not matched_label and "randomized" in vendor_l:
                matched_label = "Mobile Device (Private Wi-Fi)"
            if matched_label:
                dev["hostname"] = f"{matched_label} (.{ip.split('.')[-1]})"
                dev["name_source"] = "Suricata L7 Fingerprint" if l7_label else "Traffic / OUI Fingerprint"
        if not dev.get("name_source"):
            dev["name_source"] = "DHCP Lease" if dev.get("hostname") else "ARP Table"

    # Persist discovered genuine hostnames by MAC ONLY (never by IP for randomized MACs, and never persist inferred labels)
    cache_updated = False
    for ip, dev in devices_by_ip.items():
        h = dev.get("hostname", "")
        mac = dev.get("mac_address", "")
        src = dev.get("name_source", "")
        if h and src not in ("Traffic / OUI Fingerprint", "Suricata L7 Fingerprint"):
            if mac and cached_names.get(mac) != h:
                cached_names[mac] = h
                cache_updated = True
            if not dev.get("is_randomized") and cached_names.get(ip) != h:
                cached_names[ip] = h
                cache_updated = True
    if cache_updated:
        save_hostname_cache(cached_names)

    # Check already configured devices in config.xml (including historical MACs!) so the UI can badge them
    # and show which Child Profile & Device Name each discovered entry belongs to!
    cfg = load_config()
    profs_map = cfg.get("profiles", {})
    ip_to_assigned: Dict[str, Tuple[str, str]] = {}
    mac_to_assigned: Dict[str, Tuple[str, str]] = {}
    online_macs_now = {(d.get("mac_address") or "").lower() for d in devices_by_ip.values() if d.get("mac_address")}
    offline_managed_devs: List[Tuple[str, Dict, Dict]] = []
    for dev_uid, d in cfg.get("devices", {}).items():
        p_name = profs_map.get(d.get("profile", ""), {}).get("name", "Assigned")
        d_label = d.get("name", "")
        if d.get("ip_address"):
            ip_to_assigned[d["ip_address"]] = (d_label, p_name)
        d_macs = []
        if d.get("mac_address"):
            mac_to_assigned[d["mac_address"].lower()] = (d_label, p_name)
            d_macs.append(d["mac_address"].lower())
        for h_mac in d.get("mac_history", []):
            mac_to_assigned[h_mac.lower()] = (d_label, p_name)
            d_macs.append(h_mac.lower())
        # Track currently-offline managed devices that have a saved Suricata L7 or Hard-UUID fingerprint
        if d.get("enabled") == "1" and d_macs and not any(m in online_macs_now for m in d_macs):
            mfp = managed_fp_map.get(dev_uid)
            if mfp and (mfp.get("os_family") or mfp.get("uuids")):
                offline_managed_devs.append((dev_uid, d, mfp))

    result_list = []
    for ip, info in sorted(devices_by_ip.items(), key=lambda x: [int(p) for p in x[0].split(".")]):
        mac_l = (info.get("mac_address") or "").lower()
        assigned_tuple = mac_to_assigned.get(mac_l) or ip_to_assigned.get(ip)
        info["configured"] = assigned_tuple is not None
        info["assigned_device_name"] = assigned_tuple[0] if assigned_tuple else ""
        info["assigned_profile_name"] = assigned_tuple[1] if assigned_tuple else ""
        info["suspected_relink"] = None

        # For unconfigured randomized-MAC devices, run multi-signal behavioral rotated-MAC scoring
        if not info["configured"] and info.get("is_randomized") and offline_managed_devs:
            info["suspected_relink"] = score_rotated_mac_match(
                mac_l, l7_dev_fp.get(ip) or {}, offline_managed_devs, profs_map, disc_state, time.time()
            )
        result_list.append(info)

    return {"devices": result_list}


def get_active_pf_ips(state: Dict = None, elapsed_sec: int = 30) -> Set[str]:
    """
    Return set of LAN device IPv4 addresses transferring REAL interactive internet traffic
    (delta >= 15 KB per tick via `pfctl -vss`), ignoring idle standby keep-alive sockets
    (Apple APNs 5223, Google FCM 5228, NTP 123, DNS 53, mDNS 5353, SSDP 1900, IPsec/Wi-Fi Calling 4500).
    """
    IDLE_KEEPALIVE_PORTS = {53, 123, 1900, 4500, 5223, 5228, 5229, 5230, 5353}
    MIN_ACTIVE_BYTES_PER_TICK = 65536  # 64 KB per sync interval filters out standby heartbeats & background sync

    active_ips: Set[str] = set()
    cur_state_bytes: Dict[str, int] = {}
    ip_new_bytes: Dict[str, int] = {}

    try:
        out = subprocess.check_output(["/sbin/pfctl", "-vss"], text=True, stderr=subprocess.DEVNULL)
        ip_port_re = re.compile(r"\b(\d+\.\d+\.\d+\.\d+):(\d+)")
        bytes_re = re.compile(r"\b(\d+):(\d+)\s+bytes\b")

        cur_lan_ips: List[str] = []
        cur_state_key = ""
        cur_is_valid = False

        for line in out.splitlines():
            if not line.startswith(" ") and not line.startswith("\t"):
                # New state header line
                cur_lan_ips = []
                cur_state_key = ""
                cur_is_valid = False
                if not any(st in line for st in ("ESTABLISHED", "MULTIPLE", "SINGLE")):
                    continue
                pairs = ip_port_re.findall(line)
                if len(pairs) < 2:
                    continue
                lan_found = []
                pub_found = ""
                pub_port = 0
                for ip_s, p_s in pairs:
                    try:
                        addr = ipaddress.IPv4Address(ip_s)
                        p_int = int(p_s)
                        if addr.is_private and not addr.is_loopback and not addr.is_link_local:
                            lan_found.append((ip_s, p_int))
                        elif not addr.is_private and not addr.is_loopback and not addr.is_multicast and not addr.is_link_local:
                            pub_found = ip_s
                            pub_port = p_int
                    except ValueError:
                        pass
                if pub_found and lan_found and pub_port not in IDLE_KEEPALIVE_PORTS:
                    cur_lan_ips = [x[0] for x in lan_found]
                    cur_state_key = f"{lan_found[0][0]}:{lan_found[0][1]}-{pub_found}:{pub_port}"
                    cur_is_valid = True
            elif cur_is_valid:
                m_b = bytes_re.search(line)
                if m_b:
                    tot_b = int(m_b.group(1)) + int(m_b.group(2))
                    cur_state_bytes[cur_state_key] = max(cur_state_bytes.get(cur_state_key, 0), tot_b)
                    prev_b = (state.get("pf_state_bytes") or {}).get(cur_state_key) if state is not None else None
                    # If state existed previously, count delta; if brand-new state, count its initial bytes
                    delta_b = (tot_b - int(prev_b)) if (prev_b is not None and tot_b >= int(prev_b)) else tot_b
                    if delta_b > 0:
                        for lip in cur_lan_ips:
                            ip_new_bytes[lip] = ip_new_bytes.get(lip, 0) + delta_b
                    cur_is_valid = False
    except Exception:
        pass

    if state is not None:
        # Keep only currently live state keys (capped at 4000) so state JSON stays compact
        if len(cur_state_bytes) > 4000:
            top_keys = sorted(cur_state_bytes.items(), key=lambda kv: kv[1], reverse=True)[:4000]
            state["pf_state_bytes"] = dict(top_keys)
        else:
            state["pf_state_bytes"] = cur_state_bytes

    for lip, nb in ip_new_bytes.items():
        if nb >= MIN_ACTIVE_BYTES_PER_TICK:
            active_ips.add(lip)

    return active_ips


def is_schedule_date_active(sched: Dict, date_str: str) -> bool:
    """Return True if a schedule's optional YYYY-MM-DD start_date/end_date window includes date_str."""
    sd = str(sched.get("start_date") or "").strip()
    ed = str(sched.get("end_date") or "").strip()
    if sd and date_str < sd:
        return False
    if ed and date_str > ed:
        return False
    return True


def is_time_in_schedule(sched: Dict, now: datetime.datetime) -> bool:
    """Check if current local time falls inside a schedule rule (supports overnight spans & optional calendar date ranges)."""
    if sched.get("enabled") != "1":
        return False

    try:
        sh, sm = [int(x) for x in sched["start_time"].split(":")]
        eh, em = [int(x) for x in sched["end_time"].split(":")]
    except Exception:
        return False

    start_min = sh * 60 + sm
    end_min = eh * 60 + em
    now_min = now.hour * 60 + now.minute
    today_code = DAY_MAP[now.weekday()]
    yesterday_dt = now - datetime.timedelta(days=1)
    yesterday_code = DAY_MAP[yesterday_dt.weekday()]
    today_str = now.strftime("%Y-%m-%d")
    yesterday_str = yesterday_dt.strftime("%Y-%m-%d")
    days = sched.get("days", [])

    if start_min <= end_min:
        # Same-day window (e.g. 15:00 to 17:00)
        return is_schedule_date_active(sched, today_str) and (today_code in days) and (start_min <= now_min < end_min)
    else:
        # Overnight window (e.g. 21:00 to 07:00)
        if now_min >= start_min and today_code in days and is_schedule_date_active(sched, today_str):
            return True
        if now_min < end_min and yesterday_code in days and is_schedule_date_active(sched, yesterday_str):
            return True
        return False


def clear_expired_pause_in_xml(profile_uuid: str, field_flag: str = "paused", field_until: str = "paused_until") -> None:
    """When a temporary pause or homework timer expires, automatically clear it in /conf/config.xml."""
    if not os.path.exists(CONFIG_XML_PATH):
        return
    try:
        tree = ET.parse(CONFIG_XML_PATH)
        root = tree.getroot()
        prof = None
        for p_el in root.findall("./OPNsense/KiddoGate/profiles/profile"):
            if p_el.attrib.get("uuid") == profile_uuid:
                prof = p_el
                break
        if prof is not None:
            flag_el = prof.find(field_flag)
            until_el = prof.find(field_until)
            if flag_el is not None:
                flag_el.text = "0"
            if until_el is not None:
                until_el.text = ""
            atomic_write_xml(tree, CONFIG_XML_PATH)
    except Exception as exc:
        log_info(f"Failed clearing expired {field_flag} for {profile_uuid}: {exc}")


def is_randomized_mac(mac: str) -> bool:
    """Return True if MAC has the Locally Administered Address (LAA) bit set (excluding known Proxmox/VMware/Hyper-V OUIs)."""
    clean = mac.replace(":", "").replace("-", "").lower()
    if len(clean) < 6:
        return False
    if clean[:6] in ("bc2411", "000c29", "005056", "080027", "525400", "00155d"):
        return False
    return clean[1] in ("2", "6", "a", "e")


GENERIC_DEVICE_HOSTNAMES: Set[str] = {
    "iphone", "ipad", "ipod", "apple", "android", "galaxy", "samsung",
    "pixel", "mobile", "phone", "tablet", "localhost", "unknown", "wlan", "wifi"
}


def is_generic_device_hostname(hostname: str) -> bool:
    """
    Return True if `hostname` is a generic OS/model name (e.g. 'iPhone', 'iPad', 'Galaxy-S23',
    'Apple iPhone / iPad (.121)') shared by multiple phones in the same household.
    Auto-tracking MAC rotations by hostname ONLY runs on unique personal hostnames (e.g. 'Alex-iPhone', 'Sam-Laptop'),
    preventing someone else's generic 'iPhone' from ever being auto-merged into a child's profile!
    """
    h = (hostname or "").strip().lower()
    if not h or len(h) < 4:
        return True
    if " " in h or "(." in h or "/" in h:
        return True
    if h in GENERIC_DEVICE_HOSTNAMES:
        return True
    if re.match(r"^(iphone|ipad|android|galaxy|pixel|device|mobile|phone|samsung|sm-|gt-)[-_\d]*$", h):
        return True
    return False


def get_live_dhcp_hostnames() -> Tuple[Dict[str, str], Dict[str, str]]:
    """Fast scan of ACTIVE ISC DHCP, Kea, and Dnsmasq leases to map (MAC -> hostname) and (IP -> hostname)."""
    by_mac: Dict[str, str] = {}
    by_ip: Dict[str, str] = {}

    isc_leases = "/var/dhcpd/var/db/dhcpd.leases"
    if os.path.exists(isc_leases):
        try:
            with open(isc_leases, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            for block in re.findall(r"lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{([^}]*)\}", content):
                ip, body = block[0], block[1]
                is_active = "binding state active" in body
                m_mac = re.search(r"hardware\s+ethernet\s+([0-9a-fA-F:]{17});", body)
                m_host = re.search(r'(?:client-hostname|hostname)\s+"([^"]+)";', body)
                if m_host:
                    h = m_host.group(1).strip().split(".")[0]
                    if h:
                        if m_mac:
                            by_mac[m_mac.group(1).lower()] = h
                        if is_active:
                            by_ip[ip] = h
        except Exception:
            pass

    kea_leases = "/var/db/kea/kea-leases4.csv"
    if os.path.exists(kea_leases):
        try:
            with open(kea_leases, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("address,"):
                        continue
                    parts = line.strip().split(",")
                    if len(parts) >= 9 and parts[8].strip():
                        h = parts[8].strip().split(".")[0]
                        by_ip[parts[0]] = h
                        if parts[1]:
                            by_mac[parts[1].lower()] = h
        except Exception:
            pass

    for dnsmasq_leases in ("/var/db/dnsmasq.leases", "/var/etc/dnsmasq-hosts"):
        if os.path.exists(dnsmasq_leases):
            try:
                with open(dnsmasq_leases, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        parts = line.strip().split()
                        if len(parts) >= 4 and parts[3] != "*":
                            h = parts[3].split(".")[0]
                            by_mac[parts[1].lower()] = h
                            by_ip[parts[2]] = h
            except Exception:
                pass

    return by_mac, by_ip


def heal_device_mac_in_xml(dev_uuid: str, new_mac: str, new_ip: str, old_mac: str, tracked_host: str, do_reserve: bool, dev_name: str) -> None:
    """
    Persist a detected MAC/IP rotation into `/conf/config.xml` atomically so the child device record
    automatically follows the phone's new randomized MAC and IP, while preserving `old_mac` in `mac_history`.
    """
    if not os.path.exists(CONFIG_XML_PATH):
        return
    try:
        ipaddress.IPv4Address(new_ip.strip())
    except Exception:
        return
    if not re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}\Z", new_mac.strip().lower()):
        return
    try:
        tree = ET.parse(CONFIG_XML_PATH)
        root = tree.getroot()
        dev_el = None
        for cand_el in root.findall("./OPNsense/KiddoGate/devices/device"):
            if cand_el.attrib.get("uuid") == dev_uuid:
                dev_el = cand_el
                break
        if dev_el is None:
            return

        mac_el = dev_el.find("mac_address")
        if mac_el is None:
            mac_el = ET.SubElement(dev_el, "mac_address")
        mac_el.text = new_mac.strip().lower()

        ip_el = dev_el.find("ip_address")
        if ip_el is None:
            ip_el = ET.SubElement(dev_el, "ip_address")
        ip_el.text = new_ip.strip()

        if tracked_host:
            th_el = dev_el.find("tracked_hostname")
            if th_el is None:
                th_el = ET.SubElement(dev_el, "tracked_hostname")
            if not (th_el.text or "").strip():
                th_el.text = tracked_host

        hist_el = dev_el.find("mac_history")
        if hist_el is None:
            hist_el = ET.SubElement(dev_el, "mac_history")
        existing_hist = [m.strip().lower() for m in (hist_el.text or "").split(",") if m.strip()]
        if old_mac and old_mac not in existing_hist and old_mac != new_mac:
            existing_hist.append(old_mac)
        hist_el.text = ",".join(existing_hist[-15:])

        atomic_write_xml(tree, CONFIG_XML_PATH)
        if do_reserve and new_mac and new_ip:
            register_dhcp_reservation(new_ip.strip(), new_mac.strip().lower(), dev_name)
    except Exception as exc:
        log_info(f"Failed healing rotated MAC for device {dev_uuid}: {exc}")


def evaluate_profiles(cfg: Dict, state: Dict, elapsed_sec: int = 0, allow_side_effects: bool = False) -> Dict[str, Dict]:
    """
    Evaluate devices, schedules, pause timers, homework mode, randomized-MAC auto-tracking & quarantine,
    and screen-time quotas.
    """
    now = datetime.datetime.now()
    now_ts = time.time()
    arp_map = get_arp_mac_to_ip()
    ndp_map = get_ndp_mac_to_ipv6()
    dhcp_by_mac, dhcp_by_ip = get_live_dhcp_hostnames()
    active_pf_ips = get_active_pf_ips(state, elapsed_sec=elapsed_sec) if elapsed_sec > 0 else set()
    log_enabled = cfg["general"].get("log_blocks", "1") == "1"

    # Build reverse index of all currently configured primary + historical MACs
    # Only track IP-only entries (no MAC configured) in configured_ip_only so a stale offline IP
    # reassigned by DHCP to a new/rotated MAC can never hide that new MAC from detection or quarantine!
    configured_macs: Set[str] = set()
    configured_ip_only: Set[str] = set()
    for dev in cfg["devices"].values():
        if dev["enabled"] != "1":
            continue
        has_any_mac = False
        if dev["mac_address"]:
            configured_macs.add(dev["mac_address"].lower())
            has_any_mac = True
        for hm in dev.get("mac_history", []):
            configured_macs.add(hm.lower())
            has_any_mac = True
        if not has_any_mac and dev["ip_address"]:
            configured_ip_only.add(dev["ip_address"])

    # Build lookup of unconfigured online (mac, ip, live_hostname) entries from ARP table
    # and record first-seen timestamps for unconfigured randomized MACs (for disappear->appear correlation)
    unk_first_seen = state.setdefault("unknown_mac_first_seen", {})
    last_online_map = state.setdefault("managed_device_last_online", {})
    unconfigured_arp: List[Tuple[str, str, str]] = []
    for mac, ip in arp_map.items():
        if mac in configured_macs:
            continue
        if is_randomized_mac(mac) and mac not in unk_first_seen:
            unk_first_seen[mac] = int(now_ts)
        live_host = dhcp_by_mac.get(mac) or dhcp_by_ip.get(ip) or ""
        unconfigured_arp.append((mac, ip, live_host))
    # Prune old first-seen entries (>48h)
    cutoff_u = int(now_ts) - 172800
    for um in [k for k, v in unk_first_seen.items() if int(v or 0) < cutoff_u]:
        unk_first_seen.pop(um, None)

    # Map devices to profiles (with automatic MAC rotation & multi-MAC history resolution!)
    profile_devices: Dict[str, List[Dict]] = {uid: [] for uid in cfg["profiles"]}
    for dev_uuid, dev in cfg["devices"].items():
        if dev["enabled"] != "1":
            continue
        p_uid = dev["profile"]
        ip = dev["ip_address"]
        mac = dev["mac_address"].lower() if dev["mac_address"] else ""
        hist_macs = [m.lower() for m in dev.get("mac_history", [])]
        auto_track = dev.get("auto_track_mac", "1") == "1"

        # Determine tracked hostname ONLY from explicit tracked_hostname or MAC-verified DHCP hostname
        # (Never fall back to ip in dhcp_by_ip or generic names like 'iPhone', so another person's phone can never be auto-merged!)
        tracked_host = dev.get("tracked_hostname", "").strip()
        if is_generic_device_hostname(tracked_host):
            tracked_host = ""
        if not tracked_host and mac in dhcp_by_mac:
            cand_h = dhcp_by_mac[mac]
            if not is_generic_device_hostname(cand_h):
                tracked_host = cand_h

        if mac and mac in arp_map:
            # 1. Primary MAC is online in ARP table: track any IP change & update last-online timestamp
            last_online_map[dev_uuid] = int(now_ts)
            new_arp_ip = arp_map[mac]
            if new_arp_ip and new_arp_ip != ip and auto_track:
                heal_device_mac_in_xml(dev_uuid, mac, new_arp_ip, mac, tracked_host, dev.get("dhcp_reservation") == "1", dev["name"])
                append_activity_event(
                    state,
                    dev["name"],
                    "Auto-Tracked IP Change",
                    f"Device {dev['name']} ({mac}) changed IP {ip} -> {new_arp_ip}",
                    log_enabled
                )
                ip = new_arp_ip
            else:
                ip = new_arp_ip
        else:
            # 2. Primary MAC is not at its old IP; check if any historical MAC in `mac_history` is active in ARP
            matched_hist_mac = ""
            for hm in hist_macs:
                if hm in arp_map:
                    matched_hist_mac = hm
                    break
            if matched_hist_mac:
                ip = arp_map[matched_hist_mac]
                mac = matched_hist_mac
            elif auto_track and tracked_host and not is_generic_device_hostname(tracked_host):
                # 3. Check if the device rotated to a brand-new Randomized MAC with the EXACT same unique DHCP hostname
                #    AND only if the device's previous MAC is offline (not simultaneously active in ARP)!
                target_h_lower = tracked_host.lower()
                matching_unconfigured = [
                    (u_mac, u_ip, u_host)
                    for (u_mac, u_ip, u_host) in unconfigured_arp
                    if u_host and u_host.lower() == target_h_lower
                ]
                # Only auto-link if there is an unambiguous single matching device with that exact unique DHCP hostname
                if len(matching_unconfigured) == 1:
                    u_mac, u_ip, u_host = matching_unconfigured[0]
                    old_mac = mac
                    mac = u_mac
                    ip = u_ip
                    configured_macs.add(u_mac)
                    unconfigured_arp.remove((u_mac, u_ip, u_host))
                    heal_device_mac_in_xml(
                        dev_uuid, u_mac, u_ip, old_mac, u_host,
                        dev.get("dhcp_reservation") == "1", dev["name"]
                    )
                    append_activity_event(
                        state,
                        dev["name"],
                        "Auto-Tracked MAC Rotation",
                        f"Unique DHCP hostname '{u_host}' rotated MAC {old_mac or 'none'} -> {u_mac} (IP {u_ip}). Profile & DHCP reservation updated.",
                        log_enabled
                    )
            else:
                # 4. Deterministic Hard-UUID Auto-Merge (SSDP uuid / WS-Discovery urn:uuid / DHCPv6 DUID):
                #    Safe to auto-merge with zero false positives because this managed device's old MAC is offline!
                m_fp_self = (state.get("managed_device_fp") or {}).get(dev_uuid) or {}
                m_uuids_self = set(m_fp_self.get("uuids") or [])
                if m_uuids_self and unconfigured_arp:
                    l7_fp_all = state.get("suricata_device_fp") or {}
                    uuid_matches = []
                    for (u_mac, u_ip, _uh) in unconfigured_arp:
                        if not is_randomized_mac(u_mac):
                            continue
                        u_uuids = set((l7_fp_all.get(u_ip) or {}).get("uuids") or [])
                        shared_u = sorted(m_uuids_self & u_uuids)
                        if shared_u:
                            uuid_matches.append((u_mac, u_ip, shared_u[0]))
                    if len(uuid_matches) == 1:
                        u_mac, u_ip, matched_u = uuid_matches[0]
                        old_mac = mac
                        mac = u_mac
                        ip = u_ip
                        configured_macs.add(u_mac)
                        heal_device_mac_in_xml(dev_uuid, u_mac, u_ip, old_mac, tracked_host, False, dev["name"])
                        append_activity_event(
                            state,
                            dev["name"],
                            "Auto-Merged Rotated MAC (Hard UUID)",
                            f"Deterministic protocol UUID '{matched_u[:32]}' linked rotated MAC {old_mac or 'none'} -> {u_mac} ({u_ip}).",
                            log_enabled
                        )

        if p_uid in profile_devices:
            dev_v4s: List[str] = [ip] if ip else []
            dev_v6s: List[str] = []
            for m_cand in ([mac] + hist_macs):
                if m_cand and m_cand in arp_map:
                    cand_v4 = arp_map[m_cand]
                    if cand_v4 and cand_v4 not in dev_v4s:
                        dev_v4s.append(cand_v4)
                if m_cand and m_cand in ndp_map:
                    for v6_addr in ndp_map[m_cand]:
                        if v6_addr not in dev_v6s:
                            dev_v6s.append(v6_addr)
            # Also enforce any active ARP IP sharing the same unique non-generic DHCP hostname (e.g. Fire TV switching MACs while old ARP ages out)
            if tracked_host and not is_generic_device_hostname(tracked_host):
                th_low = tracked_host.lower()
                for a_mac, a_ip in arp_map.items():
                    cand_h = (dhcp_by_mac.get(a_mac) or dhcp_by_ip.get(a_ip) or "").lower()
                    if a_ip and a_ip not in dev_v4s and cand_h == th_low:
                        dev_v4s.append(a_ip)
            profile_devices[p_uid].append({
                "uuid": dev_uuid,
                "name": dev["name"],
                "ip": ip,
                "ips": dev_v4s,
                "ipv6s": dev_v6s,
                "mac": mac,
                "paused": dev.get("paused", "0"),
                "count_screen_time": dev.get("count_screen_time", "1"),
                "tracked_hostname": tracked_host,
                "is_randomized": is_randomized_mac(mac) if mac else False
            })

    # New / Unknown LAN Device Detection & Optional Quarantine
    quarantine_enabled = cfg["general"].get("quarantine_randomized_macs", "0") == "1"
    q_prof_uid = (cfg["general"].get("quarantine_default_profile") or "").strip()
    quarantined_ips_out: List[str] = []
    quarantined_block_ips: List[str] = []
    safe_guest_devices: List[Dict] = []

    trusted_macs, trusted_hosts = load_trusted_devices(state)
    local_router_ips = set(get_opnsense_local_interface_ips())
    q_notified = state.setdefault("quarantine_notified_macs", {})
    now_q_ts = time.time()

    # On a brand-new install with no trusted baseline yet, seed currently-online MACs once
    # so we don't blast 20 alerts for pre-existing LAN devices; every future new device alerts immediately.
    if not state.get("unknown_notify_seeded"):
        state["unknown_notify_seeded"] = True
        if not trusted_macs and not q_notified:
            for a_mac in arp_map.keys():
                if a_mac:
                    q_notified[a_mac] = int(now_q_ts)

    for a_mac, a_ip in arp_map.items():
        if not a_mac or not a_ip:
            continue
        if a_mac in configured_macs or a_mac in trusted_macs or a_ip in configured_ip_only or a_ip in local_router_ips:
            continue
        try:
            ip_obj = ipaddress.IPv4Address(a_ip)
            if not ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                continue
        except ValueError:
            continue

        d_host = dhcp_by_mac.get(a_mac) or dhcp_by_ip.get(a_ip) or a_ip
        if d_host and not is_generic_device_hostname(d_host) and d_host.lower() in trusted_hosts:
            continue

        if quarantine_enabled:
            quarantined_ips_out.append(a_ip)
            q_dev_obj = {
                "uuid": f"quarantine-{a_mac.replace(':', '')}",
                "name": f"?? {d_host} (Quarantined)",
                "ip": a_ip,
                "ips": [a_ip],
                "ipv6s": list(ndp_map.get(a_mac, [])),
                "mac": a_mac,
                "paused": "0",
                "tracked_hostname": d_host,
                "is_randomized": is_randomized_mac(a_mac),
                "is_quarantined": True
            }
            if q_prof_uid == "__alert_only__":
                mode_desc = "alert only (not blocked)"
            elif q_prof_uid == "__safe_guest__":
                safe_guest_devices.append(q_dev_obj)
                mode_desc = "Safe Guest filter (SafeSearch + Adult/VPN blocked)"
            elif q_prof_uid and q_prof_uid in profile_devices:
                profile_devices[q_prof_uid].append(q_dev_obj)
                mode_desc = f"assigned to {cfg['profiles'][q_prof_uid]['name']}"
            else:
                quarantined_block_ips.append(a_ip)
                mode_desc = "internet blocked (router/KiddoGate allowed)"
        else:
            mode_desc = "unassigned (not blocked)"

        # Push 1 instant alert per newly seen unknown MAC (24h cooldown), ONLY during sync cycles that persist state!
        if allow_side_effects and now_q_ts - float(q_notified.get(a_mac, 0)) > 86400:
            q_notified[a_mac] = int(now_q_ts)
            is_alert_only = (not quarantine_enabled) or (q_prof_uid == "__alert_only__")
            append_activity_event(
                state,
                "Quarantine" if quarantine_enabled else "New Device",
                "New / Unknown Device Detected" if is_alert_only else "New / Rotated Device Quarantined",
                f"{d_host} ({a_ip}, MAC {a_mac}) - {mode_desc}. Approve or assign in Devices.",
                log_enabled
            )
            if (cfg["general"].get("webhook_url") or "").strip() or cfg["general"].get("remote_relay_enabled") == "1":
                send_webhook_notification(
                    "New Device Alert" if is_alert_only else "New Device Quarantined",
                    f"{d_host} ({a_ip}, MAC {a_mac}) joined your network ({mode_desc}). Open KiddoGate -> Devices to trust or assign.",
                    sync_wait=False,
                    event_type="new_devices",
                )
    if len(q_notified) > 200:
        for old_m, _ in sorted(q_notified.items(), key=lambda kv: kv[1])[:-150]:
            q_notified.pop(old_m, None)
    state["known_randomized_macs"] = []
    state["quarantined_ips"] = sorted(set(quarantined_ips_out))
    state["quarantined_block_ips"] = sorted(set(quarantined_block_ips))

    # Map schedules to profiles
    profile_schedules: Dict[str, List[Dict]] = {uid: [] for uid in cfg["profiles"]}
    for sched in cfg["schedules"].values():
        if sched["enabled"] != "1":
            continue
        p_uid = sched["profile"]
        if p_uid in profile_schedules:
            profile_schedules[p_uid].append(sched)

    evaluated: Dict[str, Dict] = {}

    for uid, prof in cfg["profiles"].items():
        devices = profile_devices.get(uid, [])
        device_ips = sorted({x for d in devices for x in d.get("ips", [d["ip"]]) if x})
        device_ipv6s = sorted({v6 for d in devices for v6 in d.get("ipv6s", [])})
        individually_paused_ips = sorted({x for d in devices if d.get("paused") == "1" for x in d.get("ips", [d["ip"]]) if x})

        # Check temporary pause expiration
        paused = prof["paused"] == "1"
        paused_until_str = prof["paused_until"]
        paused_until_ts = 0
        if paused and paused_until_str:
            try:
                until_dt = datetime.datetime.strptime(paused_until_str, "%Y-%m-%d %H:%M:%S")
                if now >= until_dt:
                    paused = False
                    paused_until_str = ""
                    clear_expired_pause_in_xml(uid, "paused", "paused_until")
                else:
                    paused_until_ts = int(until_dt.timestamp())
            except ValueError:
                pass

        # Check temporary Homework / Focus Mode expiration
        homework_mode = prof.get("homework_mode", "0") == "1"
        homework_until_str = prof.get("homework_until", "")
        homework_until_ts = 0
        if homework_mode and homework_until_str:
            try:
                h_until_dt = datetime.datetime.strptime(homework_until_str, "%Y-%m-%d %H:%M:%S")
                if now >= h_until_dt:
                    homework_mode = False
                    homework_until_str = ""
                    clear_expired_pause_in_xml(uid, "homework_mode", "homework_until")
                else:
                    homework_until_ts = int(h_until_dt.timestamp())
            except ValueError:
                pass

        # Evaluate time schedules (block, homework, allow_only)
        # If any date-bounded (School Break / Holiday) schedule is active for this profile today,
        # it automatically overrides regular year-round (undated) Bedtime/Homework schedules!
        active_block_sched = None
        active_block_sched_end = ""
        active_homework_sched = None
        today_str = now.strftime("%Y-%m-%d")
        all_prof_scheds = profile_schedules.get(uid, [])
        dated_today = [
            s for s in all_prof_scheds
            if (s.get("start_date") or s.get("end_date")) and is_schedule_date_active(s, today_str)
        ]
        eff_scheds = dated_today if dated_today else [
            s for s in all_prof_scheds if not (s.get("start_date") or s.get("end_date"))
        ]
        allow_only_schedules = [s for s in eff_scheds if s["mode"] == "allow_only"]
        block_schedules = [s for s in eff_scheds if s["mode"] == "block"]
        homework_schedules = [s for s in eff_scheds if s["mode"] == "homework"]

        for s in block_schedules:
            if is_time_in_schedule(s, now):
                active_block_sched = s["name"]
                active_block_sched_end = s.get("end_time", "")
                break

        if not active_block_sched and allow_only_schedules:
            any_allowed_now = any(is_time_in_schedule(s, now) for s in allow_only_schedules)
            if not any_allowed_now:
                active_block_sched = "Outside Allowed Window"

        for s in homework_schedules:
            if is_time_in_schedule(s, now):
                active_homework_sched = s["name"]
                homework_mode = True
                break

        # Notify parent phones when a Bedtime / Block or Homework schedule kicks in
        sched_state_map = state.setdefault("active_schedule_state", {})
        cur_sched_key = (
            f"block:{active_block_sched}"
            if active_block_sched
            else (f"hw:{active_homework_sched}" if active_homework_sched else "")
        )
        if elapsed_sec > 0 and prof["enabled"] == "1":
            if uid in sched_state_map and cur_sched_key and cur_sched_key != sched_state_map[uid]:
                has_push_ch = bool((cfg["general"].get("webhook_url") or "").strip()) or cfg["general"].get("remote_relay_enabled") == "1"
                if active_block_sched:
                    until_txt = f" until {active_block_sched_end}" if active_block_sched_end else ""
                    append_activity_event(
                        state,
                        prof["name"],
                        f"Schedule Active: {active_block_sched}",
                        f"{prof['name']} internet paused by schedule{until_txt}.",
                        log_enabled,
                    )
                    if has_push_ch:
                        send_webhook_notification(
                            f"🌙 {active_block_sched}: {prof['name']}",
                            f"{prof['name']}'s internet is now paused by schedule{until_txt}.",
                            sync_wait=False,
                            event_type="quotas",
                        )
                elif active_homework_sched:
                    append_activity_event(
                        state,
                        prof["name"],
                        f"Schedule Active: {active_homework_sched}",
                        f"Homework Focus Mode started automatically for {prof['name']}.",
                        log_enabled,
                    )
                    if has_push_ch:
                        send_webhook_notification(
                            f"📚 {active_homework_sched}: {prof['name']}",
                            f"Homework Focus Mode started automatically for {prof['name']}.",
                            sync_wait=False,
                            event_type="quotas",
                        )
            sched_state_map[uid] = cur_sched_key
        elif uid not in sched_state_map:
            sched_state_map[uid] = cur_sched_key

        # Update quota usage if any device in this profile is actively transmitting and profile is not blocked
        # Automatically choose Weekend Quota on Saturday (5) & Sunday (6) if weekend_quota_minutes > 0!
        used_sec = int(state["quota_usage_seconds"].get(uid, 0))
        bonus_min = int(state.get("bonus_minutes", {}).get(uid, 0))
        is_weekend = now.weekday() in (5, 6)
        base_quota_min = prof.get("weekend_quota_minutes", 0) if (is_weekend and prof.get("weekend_quota_minutes", 0) > 0) else prof["daily_quota_minutes"]
        effective_quota_min = base_quota_min + bonus_min if base_quota_min > 0 else 0

        counted_device_ips = sorted({
            x for d in devices
            if d.get("count_screen_time", "1") == "1" and d.get("paused") != "1"
            for x in d.get("ips", [d["ip"]]) if x
        })
        is_profile_active_on_network = any(ip in active_pf_ips for ip in counted_device_ips)
        dev_usage_map = state.setdefault("device_usage_seconds", {})
        hourly_map = state.setdefault("hourly_usage_seconds", {}).setdefault(uid, {})
        if elapsed_sec > 0 and prof["enabled"] == "1" and not paused and not active_block_sched:
            if is_profile_active_on_network:
                used_sec += elapsed_sec
                state["quota_usage_seconds"][uid] = used_sec
                hr_key = str(now.hour)
                hourly_map[hr_key] = min(3600, int(hourly_map.get(hr_key, 0)) + elapsed_sec)
            for dobj in devices:
                d_uuid = dobj.get("uuid", "")
                if not d_uuid or dobj.get("paused") == "1":
                    continue
                d_ips = dobj.get("ips") or ([dobj.get("ip")] if dobj.get("ip") else [])
                if any(dip in active_pf_ips for dip in d_ips):
                    dev_usage_map[d_uuid] = int(dev_usage_map.get(d_uuid, 0)) + elapsed_sec
            # Track active minutes per friendly app/domain seen in Suricata flows within the last 90s
            suri_seen = (state.get("suricata_app_last_seen") or {}).get(prof["name"], {})
            if suri_seen:
                app_act_bucket = state.setdefault("app_active_seconds", {}).setdefault(prof["name"], {})
                for s_dom, s_ts in list(suri_seen.items()):
                    if (now_ts - float(s_ts or 0)) <= 90:
                        app_act_bucket[s_dom] = int(app_act_bucket.get(s_dom, 0)) + elapsed_sec
                    elif (now_ts - float(s_ts or 0)) > 600:
                        suri_seen.pop(s_dom, None)
        arp_ips_set = set(arp_map.values())
        for dobj in devices:
            d_uuid = dobj.get("uuid", "")
            d_mac = str(dobj.get("mac") or "").strip().lower()
            d_ips = dobj.get("ips") or ([dobj.get("ip")] if dobj.get("ip") else [])
            dobj["active_now"] = any(dip in active_pf_ips for dip in d_ips)
            dobj["is_online"] = bool(
                (d_mac in arp_map)
                if d_mac
                else (dobj["active_now"] or any(dip in arp_ips_set for dip in d_ips))
            )
            dobj["used_minutes"] = round(int(dev_usage_map.get(d_uuid, 0)) / 60.0, 1) if d_uuid else 0.0
        profile_is_online = any(d.get("is_online") for d in devices)

        used_min = round(used_sec / 60.0, 1)

        # Effective blocked services & categories (expanded automatically when Homework Mode is active
        # OR when a Content Category like Social Media, Online Gaming, Video & Streaming, or Chat is selected!)
        eff_services = list(prof["blocked_services"])
        eff_categories = list(prof["blocked_categories"])
        if homework_mode:
            for hs in HOMEWORK_MODE_SERVICES:
                if hs not in eff_services:
                    eff_services.append(hs)
            for hc in HOMEWORK_MODE_CATEGORIES:
                if hc not in eff_categories:
                    eff_categories.append(hc)

        for cat_item in eff_categories:
            for mapped_svc in CATEGORY_TO_SERVICES.get(cat_item.lower(), []):
                if mapped_svc not in eff_services:
                    eff_services.append(mapped_svc)
            # Also include any user-defined custom services matching this category
            for c_svc_name, c_svc_obj in cfg.get("services", {}).items():
                if c_svc_obj.get("enabled") == "1" and c_svc_obj.get("category", "").lower() == cat_item.lower():
                    if c_svc_name not in eff_services:
                        eff_services.append(c_svc_name)

        # Apply active Temporary App Unlocks (Reward Passes) for this profile and prune expired timers
        prof_unlocks_raw = state.setdefault("temp_app_unlocks", {}).get(uid, {})
        active_unlocks_display: Dict[str, str] = {}
        cleaned_unlocks: Dict[str, float] = {}
        eff_allowed_domains = list(prof["custom_allowed_domains"])
        for app_id, exp_ts in list(prof_unlocks_raw.items()):
            if float(exp_ts) > now_ts:
                cleaned_unlocks[app_id] = float(exp_ts)
                active_unlocks_display[app_id] = datetime.datetime.fromtimestamp(float(exp_ts)).strftime("%H:%M")
                eff_services = [s for s in eff_services if s.lower() != app_id.lower()]
                # Also allow this app's domains even if its parent category or Homework Mode is active
                for u_dom in BUILTIN_SERVICES.get(app_id.lower(), {}).get("domains", []):
                    if u_dom not in eff_allowed_domains:
                        eff_allowed_domains.append(u_dom)
        if cleaned_unlocks:
            state["temp_app_unlocks"][uid] = cleaned_unlocks
        elif uid in state.get("temp_app_unlocks", {}):
            del state["temp_app_unlocks"][uid]

        # Evaluate Per-App Daily Time Limits (dual-source: Suricata L7 SNI + Unbound DuckDB 90s fallback)
        prof_app_quotas: Dict[str, int] = prof.get("app_quotas") or {}
        app_quotas_status: List[Dict] = []
        if prof_app_quotas:
            app_usage_map = state.setdefault("app_quota_usage_seconds", {}).setdefault(uid, {})
            app_seen_map = state.setdefault("app_last_seen", {}).get(uid, {})
            # Fallback: check Unbound DuckDB last-90s queries for this profile's IPs if elapsed_sec > 0
            dns_active_apps: Set[str] = set()
            if elapsed_sec > 0 and device_ips and os.path.exists("/var/unbound/data/unbound.duckdb"):
                try:
                    import duckdb  # type: ignore
                    con = duckdb.connect("/var/unbound/data/unbound.duckdb", read_only=True, config={"memory_limit": "32MB", "threads": 1})
                    placeholders = ",".join("?" for _ in device_ips)
                    q_rows = con.execute(
                        f"SELECT DISTINCT domain FROM query WHERE rcode = 0 AND time >= ? AND client IN ({placeholders})",
                        [int(now_ts) - 90] + device_ips
                    ).fetchall()
                    con.close()
                    for (q_d,) in q_rows:
                        q_l = str(q_d or "").lower().strip().rstrip(".")
                        for a_id in prof_app_quotas:
                            svc_doms = BUILTIN_SERVICES.get(a_id, {}).get("domains", [])
                            if any(q_l == sd or q_l.endswith("." + sd) for sd in svc_doms):
                                dns_active_apps.add(a_id)
                except Exception:
                    pass

            for a_id, limit_m in sorted(prof_app_quotas.items()):
                a_used_sec = int(app_usage_map.get(a_id, 0))
                last_suri_ts = float(app_seen_map.get(a_id, 0))
                is_app_active = (now_ts - last_suri_ts <= 90) or (a_id in dns_active_apps)
                is_unlocked = a_id in cleaned_unlocks
                if elapsed_sec > 0 and prof["enabled"] == "1" and not paused and not active_block_sched and is_app_active:
                    if a_id not in eff_services or is_unlocked:
                        a_used_sec += elapsed_sec
                        app_usage_map[a_id] = a_used_sec
                a_used_min = round(a_used_sec / 60.0, 1)
                a_exceeded = (limit_m > 0) and (a_used_sec >= limit_m * 60) and not is_unlocked
                if a_exceeded and a_id not in eff_services:
                    eff_services.append(a_id)
                if elapsed_sec > 0 and a_exceeded:
                    q_noti = state.setdefault("push_quota_notified", {})
                    app_k = f"{today_str}:{uid}:app:{a_id}"
                    if app_k not in q_noti:
                        q_noti[app_k] = int(now_ts)
                        app_disp = BUILTIN_SERVICES.get(a_id, {}).get("name") or a_id.title()
                        if (cfg["general"].get("webhook_url") or "").strip() or cfg["general"].get("remote_relay_enabled") == "1":
                            send_webhook_notification(
                                f"App Limit Reached: {prof['name']}",
                                f"{prof['name']} hit their {limit_m}m daily limit for {app_disp}.",
                                sync_wait=False,
                                event_type="quotas",
                            )
                app_quotas_status.append({
                    "app": a_id,
                    "used_minutes": a_used_min,
                    "limit_minutes": limit_m,
                    "exceeded": a_exceeded,
                    "unlocked_until": active_unlocks_display.get(a_id, "")
                })

        # If the parent explicitly toggled Pause/Resume since the last sync, clear any active temporary bypass timer
        # so Pausing takes effect immediately and Resuming returns cleanly to Online without a stale countdown.
        last_paused_map = state.setdefault("last_paused_flag", {})
        cur_paused_flag = "1" if paused else "0"
        if uid in last_paused_map and last_paused_map[uid] != cur_paused_flag:
            state.setdefault("temp_bypass_until", {}).pop(uid, None)
        last_paused_map[uid] = cur_paused_flag

        # Check temporary Parent-Approved Bypass (e.g. +15m / +30m granted from child's Access Request)
        bypass_map = state.setdefault("temp_bypass_until", {})
        bypass_ts = float(bypass_map.get(uid, 0) or 0)
        temp_bypass_until_str = ""
        temp_bypass_until_ts = 0
        if bypass_ts > now_ts:
            temp_bypass_until_str = datetime.datetime.fromtimestamp(bypass_ts).strftime("%H:%M")
            temp_bypass_until_ts = int(bypass_ts)
        elif uid in bypass_map:
            del bypass_map[uid]

        # Push notifications for Daily Quota 15-min warning & 100% reached (once per day per profile)
        if elapsed_sec > 0 and prof["enabled"] == "1" and effective_quota_min > 0:
            q_noti = state.setdefault("push_quota_notified", {})
            # Prune previous days' keys
            for old_qk in [k for k in list(q_noti.keys()) if not k.startswith(today_str + ":")]:
                q_noti.pop(old_qk, None)
            has_push_channel = bool((cfg["general"].get("webhook_url") or "").strip()) or cfg["general"].get("remote_relay_enabled") == "1"
            if has_push_channel:
                rem_sec = (effective_quota_min * 60) - used_sec
                if effective_quota_min >= 20 and 0 < rem_sec <= 900:
                    w_key = f"{today_str}:{uid}:warn15"
                    if w_key not in q_noti:
                        q_noti[w_key] = int(now_ts)
                        rem_m = max(1, int(round(rem_sec / 60.0)))
                        send_webhook_notification(
                            f"Screen Time Warning: {prof['name']}",
                            f"{prof['name']} has ~{rem_m} min of daily screen time remaining.",
                            sync_wait=False,
                            event_type="quotas",
                        )
                elif used_sec >= (effective_quota_min * 60):
                    r_key = f"{today_str}:{uid}:reached"
                    if r_key not in q_noti:
                        q_noti[r_key] = int(now_ts)
                        send_webhook_notification(
                            f"Daily Limit Reached: {prof['name']}",
                            f"{prof['name']} used all {effective_quota_min}m of daily screen time — internet paused.",
                            sync_wait=False,
                            event_type="quotas",
                        )

        # Determine effective state
        if prof["enabled"] != "1":
            effective_state = "disabled"
        elif temp_bypass_until_str:
            effective_state = "allowed"
        elif paused:
            effective_state = "paused"
        elif active_block_sched:
            effective_state = "bedtime"
        elif effective_quota_min > 0 and used_sec >= (effective_quota_min * 60):
            effective_state = "quota_exceeded"
        elif homework_mode:
            effective_state = "homework"
        else:
            effective_state = "allowed"

        evaluated[uid] = {
            "uuid": uid,
            "name": prof["name"],
            "enabled": prof["enabled"],
            "paused": "1" if paused else "0",
            "paused_until": paused_until_str,
            "paused_until_ts": paused_until_ts,
            "homework_mode": "1" if homework_mode else "0",
            "homework_until": homework_until_str,
            "homework_until_ts": homework_until_ts,
            "effective_state": effective_state,
            "is_online": profile_is_online,
            "active_schedule": active_block_sched or active_homework_sched or "",
            "active_schedule_end": active_block_sched_end,
            "temp_bypass_until": temp_bypass_until_str,
            "temp_bypass_until_ts": temp_bypass_until_ts,
            "daily_quota_minutes": effective_quota_min,
            "weekday_quota_minutes": prof["daily_quota_minutes"],
            "weekend_quota_minutes": prof.get("weekend_quota_minutes", 0),
            "is_weekend": is_weekend,
            "used_minutes": used_min,
            "safesearch": prof.get("safesearch", "1"),
            "block_private_relay": prof.get("block_private_relay", "1"),
            "devices": [f"{d['name']} ({d['ip']})" for d in devices],
            "device_objects": devices,
            "device_ips": device_ips,
            "device_ipv6s": device_ipv6s,
            "paused_device_ips": individually_paused_ips,
            "temp_app_unlocks": active_unlocks_display,
            "app_quotas": prof.get("app_quotas_raw", ""),
            "app_quotas_status": app_quotas_status,
            "blocked_categories": eff_categories,
            "blocked_services": eff_services,
            "configured_blocked_services": prof["blocked_services"],
            "configured_blocked_categories": prof["blocked_categories"],
            "custom_blocked_domains": prof["custom_blocked_domains"],
            "custom_allowed_domains": eff_allowed_domains
        }

    if safe_guest_devices:
        sg_ips = sorted({x for d in safe_guest_devices for x in d.get("ips", []) if x})
        sg_v6s = sorted({v6 for d in safe_guest_devices for v6 in d.get("ipv6s", []) if v6})
        evaluated["__safe_guest__"] = {
            "uuid": "__safe_guest__",
            "name": "Quarantine (Safe Guest)",
            "enabled": "1",
            "paused": "0",
            "paused_until": "",
            "paused_until_ts": 0,
            "homework_mode": "0",
            "homework_until": "",
            "homework_until_ts": 0,
            "effective_state": "filtered",
            "active_schedule": "",
            "active_schedule_end": "",
            "temp_bypass_until": "",
            "temp_bypass_until_ts": 0,
            "daily_quota_minutes": 0,
            "weekday_quota_minutes": 0,
            "weekend_quota_minutes": 0,
            "is_weekend": now.weekday() in (5, 6),
            "used_minutes": 0.0,
            "safesearch": "1",
            "block_private_relay": "1",
            "devices": [f"{d['name']} ({d['ip']})" for d in safe_guest_devices],
            "device_objects": safe_guest_devices,
            "device_ips": sg_ips,
            "device_ipv6s": sg_v6s,
            "paused_device_ips": [],
            "temp_app_unlocks": {},
            "app_quotas": "",
            "app_quotas_status": [],
            "blocked_categories": ["adult", "dating", "gambling", "vpn", "piracy"],
            "blocked_services": [],
            "configured_blocked_services": [],
            "configured_blocked_categories": ["adult", "dating", "gambling", "vpn", "piracy"],
            "custom_blocked_domains": [],
            "custom_allowed_domains": []
        }

    return evaluated


SHARED_CDN_CNAME_SUFFIXES = (
    "akamaiedge.net", "akamai.net", "akadns.net", "edgesuite.net", "edgekey.net",
    "akamaitechnologies.com", "akamaihd.net",
    "fastly.net", "fastlylb.net", "fastly-edge.com",
    "cloudfront.net", "cloudflare.net", "cloudflare.com", "cdn.cloudflare.net",
    "azureedge.net", "azurefd.net", "trafficmanager.net",
    "edgecastcdn.net", "llnwd.net", "footprint.net", "hwcdn.net",
    "incapdns.net", "impervadns.net", "stackpathdns.com", "cdngc.net",
    "gcdn.co", "cdn77.org", "b-cdn.net",
)

_SHARED_CDN_NETS = tuple(
    ipaddress.ip_network(c, strict=False) for c in (
        # Akamai
        "23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14", "23.192.0.0/11",
        "104.64.0.0/10", "184.24.0.0/13", "184.50.0.0/15", "184.84.0.0/14",
        "2.16.0.0/13", "95.100.0.0/15",
        # Cloudflare
        "104.16.0.0/12", "172.64.0.0/13", "162.158.0.0/15", "108.162.192.0/18",
        "188.114.96.0/20", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
        "141.101.64.0/18",
        # Fastly
        "151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/16",
        # CloudFront
        "13.32.0.0/15", "13.224.0.0/14", "18.64.0.0/14", "18.160.0.0/12",
        "52.84.0.0/15", "54.182.0.0/16", "54.192.0.0/16", "54.230.0.0/16",
        "99.84.0.0/16", "143.204.0.0/16", "205.251.192.0/19",
        # Google SafeSearch / Restricted Mode VIPs
        "216.239.38.119/32", "216.239.38.120/32",
    )
)


def _host_is_shared_cdn(hostname: str) -> bool:
    h = (hostname or "").lower().rstrip(".")
    if not h:
        return False
    return any(h == sfx or h.endswith("." + sfx) for sfx in SHARED_CDN_CNAME_SUFFIXES)


def is_shared_cdn_ip(ip_str: str, state: Dict = None) -> bool:
    clean = str(ip_str or "").split("/")[0].split(":")[0].strip()
    try:
        addr = ipaddress.IPv4Address(clean)
    except ValueError:
        return False
    if any(addr in net for net in _SHARED_CDN_NETS):
        return True
    if isinstance(state, dict):
        now_c = time.time()
        cdn_ips = state.get("shared_cdn_ips")
        if isinstance(cdn_ips, dict) and float(cdn_ips.get(clean, 0) or 0) > now_c:
            return True
        parts = clean.split(".")
        if len(parts) == 4:
            pfx = f"{parts[0]}.{parts[1]}.{parts[2]}."
            cdn_pfxs = state.get("shared_cdn_prefixes")
            if isinstance(cdn_pfxs, dict) and float(cdn_pfxs.get(pfx, 0) or 0) > now_c:
                return True
    return False


def resolve_domains_to_ips(domains: Set[str], domain_labels: Dict[str, str] = None, state: Dict = None) -> Tuple[Set[str], Dict[str, str]]:
    """
    Resolve app & category domains to IPv4 addresses for pf table enforcement,
    and return both `(resolved_ips, ip_to_domain_service_map)` so the GUI can display
    which exact domain & app/category each blocked IP belongs to!
    Shared multi-tenant CDN / ISP-cache IPs (Akamai, Fastly, Cloudflare, CloudFront, etc.)
    detected via CNAME chain or CIDR are excluded from `<kg_dst_N>` so blocking one app
    never collateral-blocks unrelated services sharing the same edge node.
    """
    resolved: Set[str] = set()
    ip_label_map: Dict[str, str] = {}
    d_labels = domain_labels or {}

    def _read_dns_name(buf: bytes, off: int) -> Tuple[str, int]:
        labels: List[str] = []
        jumped = False
        orig_off = off
        steps = 0
        while off < len(buf) and steps < 32:
            steps += 1
            ln = buf[off]
            if ln == 0:
                if not jumped:
                    orig_off = off + 1
                break
            if (ln & 0xC0) == 0xC0:
                if off + 1 >= len(buf):
                    if not jumped:
                        orig_off = len(buf)
                    break
                if not jumped:
                    orig_off = off + 2
                off = ((ln & 0x3F) << 8) | buf[off + 1]
                jumped = True
                continue
            off += 1
            if off + ln > len(buf):
                if not jumped:
                    orig_off = len(buf)
                break
            labels.append(buf[off:off + ln].decode("ascii", errors="ignore"))
            off += ln
        return ".".join(labels).lower().rstrip("."), orig_off

    def query_upstream_dns(qdomain: str, dns_server: str = "1.1.1.1") -> Tuple[List[str], bool]:
        ips: List[str] = []
        cnames: List[str] = []
        try:
            qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qdomain.split(".") if p) + b"\x00"
            pkt = struct.pack(">HHHHHH", 0x4321, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.25)
            try:
                sock.sendto(pkt, (dns_server, 53))
                data, _ = sock.recvfrom(2048)
            finally:
                sock.close()
            if len(data) >= 12:
                qdcount, ancount = struct.unpack(">HH", data[4:8])
                pos = 12
                for _ in range(qdcount):
                    if pos >= len(data):
                        break
                    _, pos = _read_dns_name(data, pos)
                    pos += 4
                for _ in range(ancount):
                    if pos >= len(data):
                        break
                    _, pos = _read_dns_name(data, pos)
                    if pos + 10 > len(data):
                        break
                    rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
                    pos += 10
                    if pos + rdlen > len(data):
                        break
                    if rtype == 5:  # CNAME
                        cn, _ = _read_dns_name(data, pos)
                        if cn:
                            cnames.append(cn)
                    elif rtype == 1 and rdlen == 4:  # A
                        ip_str = ".".join(str(b) for b in data[pos:pos + 4])
                        if not ip_str.startswith("127.") and not ip_str.startswith("0."):
                            ips.append(ip_str)
                    pos += rdlen
        except Exception:
            pass
        is_cdn = _host_is_shared_cdn(qdomain) or any(_host_is_shared_cdn(cn) for cn in cnames)
        return ips, is_cdn

    # Map each expanded hostname back to its base domain label
    host_to_base: Dict[str, str] = {}
    for dom in domains:
        dom = dom.strip().lstrip("*.")
        if not dom:
            continue
        lbl = d_labels.get(dom, dom)
        host_to_base[dom] = f"{lbl} ({dom})" if lbl != dom else dom
        if not dom.startswith("www.") and dom.count(".") == 1:
            for pref in ("www", "m", "api"):
                sub_h = f"{pref}.{dom}"
                host_to_base[sub_h] = f"{lbl} ({dom})" if lbl != dom else dom
        if dom in ("tiktokv.com", "tiktokv.us", "tiktokw.us", "tiktokcdn-us.com", "tiktokcdn.com", "byteoversea.com", "ibytedtos.com"):
            for sub in (
                "api", "api2", "api16", "api19", "api21", "api22", "api31",
                "api16-normal-c-useast1a", "api16-normal-c-useast2a", "api16-core-c-useast1a",
                "api16-core-c-useast2a", "api19-normal-c-useast1a", "api22-normal-c-useast1a",
                "api22-core-c-useast1a", "api16-normal-useast5", "api16-core-useast5",
                "api16-normal-useast8", "api16-core-useast8", "api19-normal-useast5",
                "api19-core-useast5", "api22-normal-useast5", "api16-normal-va",
                "api16-normal-alisg", "api16-normal-no1a", "api16-normal-zr",
                "log", "log16", "log16-normal-c-useast1a", "log16-normal-useast5",
                "mon", "mon16-normal-c-useast1a", "mon16-normal-useast5",
                "mssdk16-normal-useast5", "mssdk16-normal-c-useast1a",
                "search16-normal-c-useast1a", "search16-normal-useast5",
                "pull-f5-tt01", "pull-f5-tt02", "v16-webapp-prime",
                "v16", "v16m", "v19", "v16-webapp", "p16-sign-va",
                "p16-pu-sign-useast8", "p19-pu-sign-useast8", "p16-sign",
                "sf16-website-login", "lf16-tiktok-common", "sf16-va"
            ):
                host_to_base[f"{sub}.{dom}"] = f"TikTok ({dom})"

    # Load persistent 10-minute DNS->IP cache so Pause/Unpause/Assign completes in <0.3s instead of 10-15s
    now_ts = time.time()
    dns_cache: Dict[str, Dict] = {}
    if os.path.exists(DNS_IP_CACHE_PATH):
        try:
            with open(DNS_IP_CACHE_PATH, "r", encoding="utf-8") as cf:
                raw_c = json.load(cf)
                if isinstance(raw_c, dict):
                    dns_cache = raw_c
        except Exception:
            dns_cache = {}

    to_query: List[str] = []
    cached_results: Dict[str, Tuple[List[str], bool]] = {}
    for host in host_to_base:
        ent = dns_cache.get(host)
        if (
            isinstance(ent, dict)
            and "cdn" in ent
            and (now_ts - float(ent.get("ts", 0) or 0)) < DNS_IP_CACHE_TTL
            and isinstance(ent.get("ips"), list)
        ):
            cached_results[host] = (ent["ips"], bool(ent.get("cdn")))
        else:
            to_query.append(host)

    cache_dirty = False
    if to_query:
        def _resolve_one(h: str) -> Tuple[str, List[str], bool]:
            ips, is_cdn = query_upstream_dns(h, "1.1.1.1")
            if not ips and not is_cdn:
                ips, is_cdn = query_upstream_dns(h, "8.8.8.8")
            return h, ips, is_cdn

        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            for h, ips, is_cdn in pool.map(_resolve_one, to_query):
                cached_results[h] = (ips, is_cdn)
                dns_cache[h] = {"ips": ips, "cdn": is_cdn, "ts": int(now_ts)}
                cache_dirty = True

    if cache_dirty:
        try:
            # Prune stale entries older than 2 hours to keep cache file compact
            pruned = {k: v for k, v in dns_cache.items() if isinstance(v, dict) and (now_ts - float(v.get("ts", 0) or 0)) < 7200}
            fd, tmp_p = tempfile.mkstemp(dir=os.path.dirname(DNS_IP_CACHE_PATH), prefix=".fs_dnscache_")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as tf:
                    json.dump(pruned, tf)
                os.chmod(tmp_p, 0o600)
                os.replace(tmp_p, DNS_IP_CACHE_PATH)
            except Exception:
                try:
                    os.unlink(tmp_p)
                except OSError:
                    pass
        except Exception:
            pass

    cdn_ips_store = state.setdefault("shared_cdn_ips", {}) if isinstance(state, dict) else None
    cdn_pfxs_store = state.setdefault("shared_cdn_prefixes", {}) if isinstance(state, dict) else None
    cdn_exp = int(now_ts + 86400)

    for host, friendly_lbl in host_to_base.items():
        upstream_ips, is_cdn = cached_results.get(host, ([], False))
        is_private_relay = friendly_lbl.startswith("Apple iCloud Private Relay")
        if not is_private_relay and is_cdn:
            if cdn_ips_store is not None and cdn_pfxs_store is not None:
                for ip in upstream_ips:
                    cdn_ips_store[ip] = cdn_exp
                    parts = ip.split(".")
                    if len(parts) == 4:
                        cdn_pfxs_store[f"{parts[0]}.{parts[1]}.{parts[2]}."] = cdn_exp
            continue
        for ip in upstream_ips:
            if not is_private_relay and is_shared_cdn_ip(ip, state):
                continue
            resolved.add(ip)
            ip_label_map.setdefault(ip, friendly_lbl)

    if cdn_ips_store is not None:
        for k_ip in list(cdn_ips_store.keys()):
            if float(cdn_ips_store.get(k_ip, 0) or 0) <= now_ts:
                cdn_ips_store.pop(k_ip, None)
        if len(cdn_ips_store) > 500:
            for k_old, _ in sorted(cdn_ips_store.items(), key=lambda kv: float(kv[1] or 0))[:-500]:
                cdn_ips_store.pop(k_old, None)
    if cdn_pfxs_store is not None:
        for k_p in list(cdn_pfxs_store.keys()):
            if float(cdn_pfxs_store.get(k_p, 0) or 0) <= now_ts:
                cdn_pfxs_store.pop(k_p, None)
        if len(cdn_pfxs_store) > 200:
            for k_old, _ in sorted(cdn_pfxs_store.items(), key=lambda kv: float(kv[1] or 0))[:-200]:
                cdn_pfxs_store.pop(k_old, None)

    return resolved, ip_label_map


_LOCKOUT_PROTECTED_PORTS = {53, 443, 8088, 8448}
_LOCAL_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$")


def _parse_local_server_targets(
    raw_csv: str, local_router_ips: Set[str]
) -> Tuple[Set[str], Set[str], Set[Tuple[str, str]]]:
    """
    Parse comma/whitespace-separated internal server targets such as:
      '192.168.1.50:32400, http://jellyfin.home.lan:8096/, 10.10.10.20, 192.168.2.0/24'
    Returns (domains, host_cidrs, ip_ports) with OPNsense anti-lockout guards applied.
    """
    domains: Set[str] = set()
    host_cidrs: Set[str] = set()
    ip_ports: Set[Tuple[str, str]] = set()
    if not raw_csv:
        return domains, host_cidrs, ip_ports

    router_ip_objs: List[ipaddress.IPv4Address] = []
    for r_ip in local_router_ips or set():
        try:
            router_ip_objs.append(ipaddress.IPv4Address(str(r_ip).strip()))
        except ValueError:
            pass

    for raw_tok in re.split(r"[,;\s]+", str(raw_csv)):
        tok = raw_tok.strip()
        if not tok:
            continue
        # Strip optional http(s):// scheme and path/query/fragment
        tok = re.sub(r"^https?://", "", tok, flags=re.IGNORECASE)
        tok = re.split(r"[/?#]", tok, maxsplit=1)[0].strip().rstrip(".")
        if not tok or tok.startswith("-"):
            continue
        # Reject any unexpected characters early (defends against shell/pf/config injection)
        if not re.match(r"^[a-zA-Z0-9._:/-]+$", tok):
            continue

        # 1. Try IPv4:port or IPv4:p1-p2 / IPv4:p1:p2
        m_ipp = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?:[-:](\d{1,5}))?$", tok)
        if m_ipp:
            ip_s, p1_s, p2_s = m_ipp.group(1), m_ipp.group(2), m_ipp.group(3)
            try:
                ip_obj = ipaddress.IPv4Address(ip_s)
                p1 = int(p1_s)
                p2 = int(p2_s) if p2_s is not None else p1
            except ValueError:
                continue
            if not (1 <= p1 <= 65535 and 1 <= p2 <= 65535 and p1 <= p2):
                continue
            if ip_obj in router_ip_objs:
                if any(p1 <= lp <= p2 for lp in _LOCKOUT_PROTECTED_PORTS):
                    continue
            pf_port = f"{p1}:{p2}" if p2 > p1 else str(p1)
            ip_ports.add((str(ip_obj), pf_port))
            continue

        # 2. Try bare IPv4 or IPv4 CIDR
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$", tok):
            try:
                net = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
            if isinstance(net, ipaddress.IPv4Network):
                if any(r_obj in net for r_obj in router_ip_objs):
                    continue
                host_cidrs.add(str(net))
            continue

        # 3. Hostname / domain (optionally with :port stripped)
        host_only = tok.split(":", 1)[0].lower().lstrip("*.")
        if host_only and "." in host_only and _LOCAL_HOST_RE.match(host_only):
            domains.add(host_only)

    return domains, host_cidrs, ip_ports


def _get_service_local_targets(
    cfg: Dict, svc_l: str, local_router_ips: Set[str]
) -> Tuple[Set[str], Set[str], Set[Tuple[str, str]]]:
    if svc_l not in ("plex", "jellyfin"):
        return set(), set(), set()
    raw = str(cfg.get("general", {}).get(f"{svc_l}_servers", "") or "")
    return _parse_local_server_targets(raw, local_router_ips)


def sync_unbound_dns(cfg: Dict, evaluated: Dict[str, Dict], state: Dict) -> None:
    """
    Generate `/var/unbound/etc/kiddogate_dns.conf` using Unbound's native
    Per-Profile `access-control-view:` + `view:` architecture!
    - Each child profile gets its own isolated DNS `view:` (`kg_view_1`, `kg_view_2`, ...)
      mapped ONLY to that child's `device_ips` (`access-control-view: <child_ip>/32 kg_view_<N>`).
    - Parents' laptops/phones and unmanaged LAN servers are completely untouched by child DNS blocks or SafeSearch!
    - Includes Apple iCloud Private Relay (`mask.icloud.com`, `mask-h2.icloud.com`) NXDOMAIN disabling per profile.
    - Validates with `unbound-checkconf` before reloading Unbound (and automatically falls back if needed)
      so Unbound can never crash.
    """
    if os.path.exists(UNBOUND_LEGACY_DUP_PATH):
        try:
            os.remove(UNBOUND_LEGACY_DUP_PATH)
        except Exception:
            pass

    if cfg["general"]["enabled"] != "1":
        if os.path.exists(UNBOUND_PARENTAL_CONF):
            try:
                os.remove(UNBOUND_PARENTAL_CONF)
                subprocess.run(["/usr/local/sbin/configctl", "unbound", "reload"], check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass
        return

    server_lines: List[str] = [
        "# Auto-generated by os-kiddogate (kiddogated.py) — Per-Profile Unbound DNS Views",
        "server:",
        "log-local-actions: yes",
        "log-replies: yes"
    ]
    primary_lan_ip = get_primary_lan_ipv4()
    if primary_lan_ip and primary_lan_ip != "127.0.0.1":
        server_lines.append('local-zone: "kiddogate.lan." static')
        server_lines.append(f'local-data: "kiddogate.lan. IN A {primary_lan_ip}"')
        server_lines.append(f'local-data: "ask.kiddogate.lan. IN A {primary_lan_ip}"')
        server_lines.append(f'local-data: "blocked.kiddogate.lan. IN A {primary_lan_ip}"')
    view_blocks: List[str] = []
    all_flushed_domains: Set[str] = set()

    custom_services = cfg.get("services", {})
    local_router_ips_set = set(get_opnsense_local_interface_ips())
    global_safesearch_on = cfg["general"].get("global_safesearch", "1") == "1"
    global_priv_relay_on = cfg["general"].get("block_private_relay", "1") == "1"
    community_feeds_on = cfg["general"].get("community_blocklists", "1") == "1"
    yt_mode = cfg["general"].get("youtube_restricted", "moderate")

    # Trigger initial/weekly community blocklist download if enabled and cache is older than 7 days
    if community_feeds_on:
        last_feeds_ts = int(state.get("last_feeds_update_ts", 0))
        if time.time() - last_feeds_ts > (7 * 86400) or not os.path.exists(FEEDS_CACHE_PATH):
            try:
                update_community_feeds(state)
            except Exception:
                pass

    feeds_cache = load_feeds_cache() if community_feeds_on else {}

    # Resolve SafeSearch and YouTube Restricted IPs once (cached 30m in state so quick toggles never block on DNS)
    ss_cache = state.setdefault("safesearch_ip_cache", {})
    now_ss = time.time()
    safesearch_ips: Dict[str, str] = {}
    if global_safesearch_on:
        for host, target in SAFESEARCH_CNAME_MAP.items():
            ent = ss_cache.get(target)
            if isinstance(ent, dict) and (now_ss - float(ent.get("ts", 0) or 0)) < 1800 and ent.get("ip"):
                safesearch_ips[host] = ent["ip"]
            else:
                try:
                    ip_val = socket.gethostbyname(target)
                    safesearch_ips[host] = ip_val
                    ss_cache[target] = {"ip": ip_val, "ts": int(now_ss)}
                except Exception:
                    if isinstance(ent, dict) and ent.get("ip"):
                        safesearch_ips[host] = ent["ip"]

    yt_ip = ""
    if yt_mode in ("moderate", "strict"):
        yt_target = "restrict.youtube.com" if yt_mode == "strict" else "restrictmoderate.youtube.com"
        ent = ss_cache.get(yt_target)
        if isinstance(ent, dict) and (now_ss - float(ent.get("ts", 0) or 0)) < 1800 and ent.get("ip"):
            yt_ip = ent["ip"]
        else:
            try:
                yt_ip = socket.gethostbyname(yt_target)
                ss_cache[yt_target] = {"ip": yt_ip, "ts": int(now_ss)}
            except Exception:
                if isinstance(ent, dict) and ent.get("ip"):
                    yt_ip = ent["ip"]

    slot_idx = 0
    for uid, prof in evaluated.items():
        if prof["enabled"] != "1" or not prof["device_ips"]:
            continue
        slot_idx += 1
        view_name = f"kg_view_{slot_idx}"

        allowed_domains: Set[str] = set()
        blocked_domains: Set[str] = set()

        for d in prof["custom_allowed_domains"]:
            allowed_domains.add(d.lower().lstrip("*."))
        for d in prof["custom_blocked_domains"]:
            blocked_domains.add(d.lower().lstrip("*."))
        for cat in prof["blocked_categories"]:
            cat_l = cat.lower()
            for d in BUILTIN_CATEGORIES.get(cat_l, []):
                blocked_domains.add(d.lower())
            if community_feeds_on and cat_l in feeds_cache:
                for fd in feeds_cache[cat_l]:
                    blocked_domains.add(fd)
        for svc in prof["blocked_services"]:
            svc_l = svc.lower()
            if svc_l in BUILTIN_SERVICES:
                for d in BUILTIN_SERVICES[svc_l]["domains"]:
                    blocked_domains.add(d.lower())
            loc_doms, _, _ = _get_service_local_targets(cfg, svc_l, local_router_ips_set)
            blocked_domains.update(loc_doms)
            if svc_l in custom_services and custom_services[svc_l]["enabled"] == "1":
                for d in custom_services[svc_l]["domains"]:
                    blocked_domains.add(d.lower().lstrip("*."))

        # Block Apple iCloud Private Relay (`mask.icloud.com`, `mask-h2.icloud.com`) if enabled
        if global_priv_relay_on and prof.get("block_private_relay", "1") == "1":
            for pr_dom in PRIVATE_RELAY_DOMAINS:
                blocked_domains.add(pr_dom)

        # Deduplicate parent vs child domains in O(N) using domain label suffix check
        candidate_set = blocked_domains - allowed_domains
        final_blocked: List[str] = []
        for dom in sorted(candidate_set):
            parts = dom.split(".")
            has_blocked_parent = False
            for k in range(1, len(parts) - 1):
                if ".".join(parts[k:]) in candidate_set:
                    has_blocked_parent = True
                    break
            if not has_blocked_parent:
                final_blocked.append(dom)
                if len(all_flushed_domains) < 250:
                    all_flushed_domains.add(dom)

        # Map each child device IPv4 and IPv6 address to this profile's Unbound view inside `server:`
        for dev_ip in sorted(set(prof["device_ips"])):
            server_lines.append(f"access-control-view: {dev_ip}/32 {view_name}")
        for dev_ip6 in sorted(set(prof.get("device_ipv6s", []))):
            server_lines.append(f"access-control-view: {dev_ip6}/128 {view_name}")

        v_lines: List[str] = [
            f"view:",
            f'    name: "{view_name}"',
            f"    view-first: yes"
        ]

        # 1. Per-profile SafeSearch
        emitted_zones: Set[str] = set()
        if global_safesearch_on and prof.get("safesearch", "1") == "1":
            for host, t_ip in safesearch_ips.items():
                if any(host == p or host.endswith("." + p) for p in final_blocked):
                    continue
                v_lines.append(f'    local-zone: "{host}." redirect')
                v_lines.append(f'    local-data: "{host}. A {t_ip}"')
                emitted_zones.add(host)

        # 2. Per-profile YouTube Restricted Mode (if YouTube isn't blocked outright for this child)
        if yt_ip and "youtube.com" not in final_blocked:
            for yt_host in YOUTUBE_HOSTNAMES:
                if yt_host in emitted_zones or any(yt_host == p or yt_host.endswith("." + p) for p in final_blocked):
                    continue
                v_lines.append(f'    local-zone: "{yt_host}." redirect')
                v_lines.append(f'    local-data: "{yt_host}. A {yt_ip}"')
                emitted_zones.add(yt_host)

        # 3. Per-profile Blocked Domains
        for dom in final_blocked:
            if dom not in emitted_zones and re.match(r"^[a-z0-9._-]+$", dom):
                v_lines.append(f'    local-zone: "{dom}." always_nxdomain')
                emitted_zones.add(dom)

        view_blocks.append("\n".join(v_lines))

    # Re-open `server:` at the end of the file so any subsequent OPNsense include files remain in `server:` context!
    content = "\n".join(server_lines) + "\n\n" + "\n\n".join(view_blocks) + "\n\nserver:\n"
    content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

    if state.get("dns_hash") != content_hash or not os.path.exists(UNBOUND_PARENTAL_CONF):
        try:
            if os.path.isdir(UNBOUND_CONF_DIR):
                with open(UNBOUND_PARENTAL_CONF, "w", encoding="utf-8") as f:
                    f.write(content)
                os.chmod(UNBOUND_PARENTAL_CONF, 0o644)
                chk = subprocess.run(
                    ["/usr/local/sbin/unbound-checkconf", "/var/unbound/unbound.conf"],
                    cwd="/var/unbound",
                    capture_output=True, text=True, check=False
                )
                if chk.returncode != 0:
                    log_info(f"unbound-checkconf failed ({chk.stderr.strip()}); reverting {UNBOUND_PARENTAL_CONF}")
                    os.remove(UNBOUND_PARENTAL_CONF)
                else:
                    subprocess.run(
                        ["/usr/local/sbin/unbound-control", "-c", "/var/unbound/unbound.conf", "reload"],
                        cwd="/var/unbound",
                        check=False,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                    )
                    for dom in sorted(all_flushed_domains):
                        subprocess.run(
                            ["/usr/local/sbin/unbound-control", "-c", "/var/unbound/unbound.conf", "flush_zone", dom],
                            check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                        )
                    state["dns_hash"] = content_hash
                    log_info("Updated Unbound DNS per-profile parental control views.", cfg["general"]["log_blocks"] == "1")
        except Exception as exc:
            log_info(f"Failed writing Unbound parental control config: {exc}")


def get_opnsense_local_interface_ips() -> List[str]:
    """Return OPNsense's own interface IPv4 addresses + 127.0.0.1 so DNS NAT redirect only intercepts external DNS."""
    local_ips: Set[str] = {"127.0.0.1"}
    if os.path.exists(CONFIG_XML_PATH):
        try:
            tree = ET.parse(CONFIG_XML_PATH)
            root = tree.getroot()
            interfaces_node = root.find("interfaces")
            if interfaces_node is not None:
                for iface_el in interfaces_node:
                    ip_txt = (iface_el.findtext("ipaddr") or "").strip()
                    if ip_txt and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip_txt):
                        local_ips.add(ip_txt)
        except Exception:
            pass
    return sorted(local_ips)


def get_primary_lan_ipv4() -> str:
    """Return OPNsense's primary private LAN IPv4 address (e.g., 192.168.1.1) for local KiddoGate portal URLs."""
    for cand in get_opnsense_local_interface_ips():
        if cand == "127.0.0.1":
            continue
        try:
            if ipaddress.ip_address(cand).is_private:
                return cand
        except Exception:
            pass
    return "127.0.0.1"


def ensure_pf_anchor_attached() -> None:
    """
    Ensure OPNsense's main pf ruleset has the `kiddogate/*` anchor, `<kiddogate_blocked>`,
    `<kg_dns_rdr>`, block-page port `8088`, and per-profile `<kg_dst_1>` high-priority rules loaded.
    """
    try:
        sr_out = subprocess.check_output(["/sbin/pfctl", "-sr"], text=True, stderr=subprocess.DEVNULL)
        sn_out = subprocess.check_output(["/sbin/pfctl", "-sn"], text=True, stderr=subprocess.DEVNULL)
        if "kg_dst_1" not in sr_out or "kg_dns_rdr" not in sn_out or "kg_app_dsts" in sr_out or str(BLOCK_PORTAL_PORT) not in sr_out or "kiddogate_divert" not in sr_out:
            subprocess.run(["/usr/local/sbin/configctl", "filter", "reload"], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def sync_pf_firewall(cfg: Dict, evaluated: Dict[str, Dict], state: Dict) -> None:
    """
    Build and load pf rules into the `kiddogate/rules` anchor AND update the
    top-priority `<kiddogate_blocked>`, strictly isolated per-profile `<kg_src_1..12>` -> `<kg_dst_1..12>`,
    `<kg_app_devs>` (QUIC UDP 443 only), `<kg_managed_devs>`, and `<kg_dns_rdr>` pf tables.
    Also merges dynamically fetched BGP/ASN prefixes from `/var/db/kiddogate_asn_cache.json`.
    """
    all_tables = ["kiddogate_blocked", "kg_quarantine", "kg_divert_devs", "kg_app_devs", "kg_app_dsts", "kg_managed_devs", "kg_dns_rdr", "kg_local_ips", "kg_private_nets", "kg_ipv6_devs"]
    for s_idx in range(1, 13):
        all_tables.extend([f"kg_src_{s_idx}", f"kg_dst_{s_idx}"])

    if cfg["general"]["enabled"] != "1":
        subprocess.run(["/sbin/pfctl", "-a", PF_ANCHOR_NAME, "-F", "all"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["/sbin/pfctl", "-a", "kiddogate_divert/rules", "-F", "all"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        state["pf_divert_hash"] = ""
        state["divert_ips"] = []
        for tbl in all_tables:
            subprocess.run(["/sbin/pfctl", "-t", tbl, "-T", "flush"], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return

    ensure_pf_anchor_attached()

    # Trigger background daily ASN prefix update if enabled and older than 24 hours
    if cfg["general"].get("auto_asn_update", "1") == "1":
        last_asn_ts = int(state.get("last_asn_update_ts", 0))
        if time.time() - last_asn_ts > 86400:
            try:
                update_asn_prefixes_from_bgp(state)
            except Exception:
                pass

    asn_cache = load_asn_cache()

    pf_lines: List[str] = [
        "# Auto-generated by os-kiddogate (kiddogated.py)"
    ]

    all_managed_ips: Set[str] = set()
    all_managed_ipv6s: Set[str] = set()
    blocked_profile_ips: Set[str] = set()
    newly_blocked_ips: Set[str] = set()
    app_filtered_device_ips: Set[str] = set()
    app_blocked_dst_ips_and_cidrs: Set[str] = set()

    last_states = state.get("last_effective_state", {})
    custom_services = cfg.get("services", {})
    local_router_ips_set = set(get_opnsense_local_interface_ips())
    log_enabled = cfg["general"].get("log_blocks", "1") == "1"

    pf_table_hashes: Dict[str, str] = state.setdefault("pf_table_hashes", {})
    # Self-healing guard: if OPNsense reloaded pf externally (e.g. `configctl filter reload`),
    # `kg_local_ips` becomes empty — detect that in 2ms and force a full table & anchor repopulation!
    if pf_table_hashes:
        try:
            chk_tbl = subprocess.check_output(["/sbin/pfctl", "-t", "kg_local_ips", "-T", "show"],
                                              text=True, stderr=subprocess.DEVNULL).strip()
            if not chk_tbl:
                pf_table_hashes.clear()
                state["pf_rules_hash"] = ""
        except Exception:
            pf_table_hashes.clear()
            state["pf_rules_hash"] = ""

    def _sync_pf_table(tbl_name: str, entries: List[str]) -> None:
        # Strictly validate every IP/CIDR and feed via stdin (`-f -`) to completely eliminate pfctl argument injection
        valid_entries: List[str] = []
        for raw_e in set(entries):
            s_e = str(raw_e or "").strip()
            if not s_e or s_e.startswith("-"):
                continue
            try:
                valid_entries.append(str(ipaddress.ip_network(s_e, strict=False)))
            except ValueError:
                pass
        sorted_entries = sorted(set(valid_entries))
        h_val = hashlib.sha256("\n".join(sorted_entries).encode("utf-8")).hexdigest()
        if pf_table_hashes.get(tbl_name) == h_val:
            return
        if sorted_entries:
            subprocess.run(
                ["/sbin/pfctl", "-t", tbl_name, "-T", "replace", "-f", "-"],
                input="\n".join(sorted_entries) + "\n",
                text=True,
                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
        else:
            subprocess.run(["/sbin/pfctl", "-t", tbl_name, "-T", "flush"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pf_table_hashes[tbl_name] = h_val

    slot_idx = 0
    profile_slot_map: Dict[str, str] = {}
    for uid, prof in evaluated.items():
        if prof["enabled"] != "1":
            continue
        ips = prof["device_ips"]
        all_managed_ips.update(ips)
        all_managed_ipv6s.update(prof.get("device_ipv6s", []))

        prev_state = last_states.get(uid, "allowed")
        curr_state = prof["effective_state"]

        if prev_state != curr_state:
            append_activity_event(
                state,
                prof["name"],
                f"State -> {curr_state.upper()}",
                f"Profile transitioned from {prev_state} to {curr_state} ({', '.join(ips) or 'no devices'})",
                log_enabled
            )

        if curr_state in ("paused", "bedtime", "quota_exceeded"):
            blocked_profile_ips.update(ips)
            if prev_state in ("allowed", "homework"):
                newly_blocked_ips.update(ips)
        else:
            # Even when the profile itself is online, any individually paused devices in this profile
            # are added to blocked_profile_ips (<kiddogate_blocked>)!
            for p_dev_ip in prof.get("paused_device_ips", []):
                blocked_profile_ips.add(p_dev_ip)
            # Profile is online (either 'allowed' or 'homework' mode): build its isolated per-profile app & category block slot
            svc_domains: Set[str] = set()
            domain_labels: Dict[str, str] = {}
            svc_cidrs: Set[str] = set()
            svc_ports: Set[str] = set()
            svc_ip_ports: Set[Tuple[str, str]] = set()

            # 1. Include all domains from selected Content Categories (Adult, Gambling, Dating, Piracy, Social, Gaming, Streaming, Chat)
            # AND custom_blocked_domains so they are also resolved and blocked at the pf firewall level (<kg_dst_N> / <kg_app_dsts>)!
            for cat in prof["blocked_categories"]:
                cat_l = cat.lower()
                for d in BUILTIN_CATEGORIES.get(cat_l, []):
                    d_clean = d.lower().strip()
                    svc_domains.add(d_clean)
                    domain_labels[d_clean] = f"Category: {cat_l.capitalize()}"
                if cat_l == "vpn":
                    svc_ports.update(VPN_BLOCK_PORTS)
            for d in prof["custom_blocked_domains"]:
                d_clean = d.lower().strip().lstrip("*.")
                svc_domains.add(d_clean)
                domain_labels[d_clean] = "Custom Block"

            # 2. Include all domains, CIDRs, ASN prefixes, and ports from blocked services (including services expanded from categories!)
            for svc in prof["blocked_services"]:
                svc_l = svc.lower()
                if svc_l in BUILTIN_SERVICES:
                    for sd in BUILTIN_SERVICES[svc_l]["domains"]:
                        sd_clean = sd.lower().strip()
                        svc_domains.add(sd_clean)
                        domain_labels[sd_clean] = f"App: {svc_l.capitalize()}"
                    svc_cidrs.update(BUILTIN_SERVICES[svc_l].get("cidrs", []))
                    svc_ports.update(BUILTIN_SERVICES[svc_l]["ports"])
                if svc_l in SERVICE_ASNS and svc_l in asn_cache:
                    svc_cidrs.update(asn_cache[svc_l])
                loc_doms, loc_cidrs, loc_ip_ports = _get_service_local_targets(cfg, svc_l, local_router_ips_set)
                for ld in loc_doms:
                    svc_domains.add(ld)
                    domain_labels[ld] = f"Local App: {svc_l.capitalize()}"
                svc_cidrs.update(loc_cidrs)
                svc_ip_ports.update(loc_ip_ports)
                if svc_l in custom_services and custom_services[svc_l]["enabled"] == "1":
                    for cd in custom_services[svc_l]["domains"]:
                        cd_clean = cd.lower().strip().lstrip("*.")
                        svc_domains.add(cd_clean)
                        domain_labels[cd_clean] = f"Custom App: {svc_l}"
                    cs_doms, cs_cidrs, cs_ip_ports = _parse_local_server_targets(
                        ",".join(custom_services[svc_l]["cidrs"]), local_router_ips_set
                    )
                    for cd in cs_doms:
                        svc_domains.add(cd)
                        domain_labels[cd] = f"Custom App: {svc_l}"
                    svc_cidrs.update(cs_cidrs)
                    svc_ip_ports.update(cs_ip_ports)
                    svc_ports.update(custom_services[svc_l]["ports"])

            # Remove explicitly allowlisted domains
            for allow_d in prof["custom_allowed_domains"]:
                svc_domains.discard(allow_d.lower().strip().lstrip("*."))

            # Strictly keep `<kg_dst_N>` limited to dedicated single-tenant app CIDRs/ASNs + DoH + Apple Private Relay
            # so multi-tenant services (Google Play Store, Gmail, Classroom, TSN, Sportsnet, WhatsApp, Amazon)
            # are never collateral-blocked. Domain/SNI blocking is enforced accurately by Unbound DNS + Suricata L7.
            pr_domains_only: Set[str] = set()
            pr_labels: Dict[str, str] = {}
            if cfg["general"].get("block_private_relay", "1") == "1" and prof.get("block_private_relay", "1") == "1":
                svc_cidrs.update(PRIVATE_RELAY_CIDRS)
                for pr_d in PRIVATE_RELAY_DOMAINS:
                    pr_domains_only.add(pr_d)
                    pr_labels[pr_d] = "Apple iCloud Private Relay"
            if cfg["general"].get("block_doh", "1") == "1":
                svc_cidrs.update(DOH_RESOLVER_IPS)

            resolved_only, ip_lbl_map = (
                resolve_domains_to_ips(pr_domains_only, pr_labels, state=state)
                if pr_domains_only else (set(), {})
            )
            state.setdefault("ip_to_domain_map", {}).update(ip_lbl_map)
            # Merge active Suricata Layer-7 dynamically discovered bypass IPs (DoH / Apple Private Relay ONLY).
            # App/category/domain matches are killed per-flow (`pfctl -k`) and dropped by SNI in IPS mode
            # without pinning shared cloud/CDN/ISP-cache IPs into `<kg_dst_N>`.
            now_s = time.time()
            dyn_prof_map = state.get("suricata_dynamic_blocks", {}).get(uid, {})
            dyn_ips: Set[str] = set()
            allow_set_l = {a.lower().strip().lstrip("*.") for a in prof["custom_allowed_domains"] if a.strip()}
            pr_active = (
                cfg["general"].get("block_private_relay", "1") == "1"
                and prof.get("block_private_relay", "1") == "1"
            )
            doh_active = cfg["general"].get("block_doh", "1") == "1"

            def _dyn_entry_still_active(ip_key: str, meta: Dict) -> bool:
                if float(meta.get("expires", 0)) <= now_s:
                    return False
                sni_l = str(meta.get("sni") or "").lower().strip()
                if sni_l and allow_set_l:
                    for al in allow_set_l:
                        if sni_l == al or sni_l.endswith("." + al):
                            return False
                r_l = str(meta.get("reason") or "").lower().strip()
                if "private relay" in r_l:
                    return pr_active
                if "doh" in r_l:
                    return doh_active
                return False

            for d_ip, d_meta in list(dyn_prof_map.items()):
                if _dyn_entry_still_active(d_ip, d_meta):
                    dyn_ips.add(d_ip)
                else:
                    dyn_prof_map.pop(d_ip, None)
            resolved_ips = resolved_only | svc_cidrs | dyn_ips

            has_explicit_blocks = bool(prof["blocked_services"] or prof["blocked_categories"] or prof["custom_blocked_domains"])
            if slot_idx < 12 and ips and (resolved_ips or svc_ports or svc_ip_ports):
                slot_idx += 1
                profile_slot_map[str(slot_idx)] = uid
                _sync_pf_table(f"kg_src_{slot_idx}", ips)
                _sync_pf_table(f"kg_dst_{slot_idx}", list(resolved_ips))
                # Use the `<kg_src_N>` and `<kg_dst_N>` tables inside the anchor too so `pf` records exact per-IP
                # blocked packet and byte counters inside `pfctl -t kg_src_N -T show -v` and `pfctl -t kg_dst_N -T show -v`!
                safe_p_label = re.sub(r"[^a-zA-Z0-9_\- ]", "", prof["name"])[:36] or "Profile"
                if resolved_ips:
                    pf_lines.append(f'block return in log quick from <kg_src_{slot_idx}> to <kg_dst_{slot_idx}> label "PC:{safe_p_label}:Apps"')
                if has_explicit_blocks:
                    pf_lines.append(f'block drop in log quick proto udp from <kg_src_{slot_idx}> to any port 443 label "PC:{safe_p_label}:QUIC"')
                valid_ports = [p for p in sorted(svc_ports) if re.match(r"^\d+(:\d+)?$", str(p))]
                if valid_ports:
                    port_list = "{ " + ", ".join(valid_ports) + " }"
                    pf_lines.append(f'block drop in log quick proto {{ tcp, udp }} from <kg_src_{slot_idx}> to any port {port_list} label "PC:{safe_p_label}:Ports"')
                if svc_ip_ports:
                    ports_by_ip: Dict[str, Set[str]] = {}
                    for dst_ip, dst_port in svc_ip_ports:
                        ports_by_ip.setdefault(dst_ip, set()).add(dst_port)
                    for dst_ip in sorted(ports_by_ip.keys()):
                        p_sorted = sorted(ports_by_ip[dst_ip])
                        port_expr = p_sorted[0] if len(p_sorted) == 1 else "{ " + ", ".join(p_sorted) + " }"
                        pf_lines.append(
                            f'block return in log quick proto {{ tcp, udp }} from <kg_src_{slot_idx}> to {dst_ip} port {port_expr} label "PC:{safe_p_label}:LocalSvc"'
                        )

            if ips and has_explicit_blocks:
                app_filtered_device_ips.update(ips)

        last_states[uid] = curr_state

    # Flush unused per-profile slots (diff-only: skips pfctl spawn if slot is already flushed)
    for empty_slot in range(slot_idx + 1, 13):
        _sync_pf_table(f"kg_src_{empty_slot}", [])
        _sync_pf_table(f"kg_dst_{empty_slot}", [])

    state["last_effective_state"] = last_states
    state["profile_slot_map"] = profile_slot_map

    # Include any newly quarantined unknown/rotated device IPs in <kiddogate_blocked> (Block Internet mode)
    # AND in <kg_quarantine> so they retain HTTPS 443 access to OPNsense WebGUI & /kiddogate/ (prevents parent lockout).
    q_block_list = [q_ip for q_ip in state.get("quarantined_block_ips", []) if q_ip]
    for q_ip in q_block_list:
        blocked_profile_ips.add(q_ip)

    # Update top-priority global pf tables (diff-only: only invokes pfctl when contents actually change)
    try:
        _sync_pf_table("kiddogate_blocked", list(blocked_profile_ips))
        _sync_pf_table("kg_quarantine", q_block_list)
        _sync_pf_table("kg_app_devs", list(app_filtered_device_ips))
        _sync_pf_table("kg_app_dsts", [])
        do_doh_ips = sorted(all_managed_ips) if cfg["general"].get("block_doh", "1") == "1" else []
        _sync_pf_table("kg_managed_devs", do_doh_ips)
        do_rdr_ips = sorted(all_managed_ips) if cfg["general"].get("redirect_dns", "1") == "1" else []
        _sync_pf_table("kg_dns_rdr", do_rdr_ips)
        _sync_pf_table("kg_local_ips", get_opnsense_local_interface_ips())
        private_nets = sorted(set(get_opnsense_local_interface_ips()) | {
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"
        })
        _sync_pf_table("kg_private_nets", private_nets)
        do_v6_ips = sorted(all_managed_ipv6s) if cfg["general"].get("block_ipv6", "1") == "1" else []
        _sync_pf_table("kg_ipv6_devs", do_v6_ips)
        if do_v6_ips:
            pf_lines.append('block return in log quick inet6 from <kg_ipv6_devs> to ! fe80::/10 label "PC:All:IPv6"')

        # Automatic fail-open Suricata Divert (IPS) anchor (`kiddogate_divert/rules` at -199970, strictly AFTER all blocks).
        # Active ONLY when Suricata L7 is ON, mode == "ips", AND `suricata -d 8000` is verified running!
        divert_active = (
            cfg["general"].get("suricata_l7_enabled", "1") == "1"
            and cfg["general"].get("suricata_mode", "ids") == "ips"
            and is_suricata_divert_running()
        )
        prev_divert_ips = set(state.get("divert_ips", []))
        divert_ips = sorted(all_managed_ips - blocked_profile_ips) if divert_active else []
        _sync_pf_table("kg_divert_devs", divert_ips)
        # Flush legacy kiddogate_divert/rules anchor (divert-to 8000 now lives at the VERY END of kiddogate/rules
        # strictly AFTER all KiddoGate block rules so pass-quick can never preempt <kg_dst_N> or QUIC drops!)
        if state.get("pf_divert_hash"):
            subprocess.run(["/sbin/pfctl", "-a", "kiddogate_divert/rules", "-F", "all"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            state["pf_divert_hash"] = ""
        # If Divert IPS was just disabled (mode switched to IDS, or Suricata stopped), clear stale
        # diverted states so devices immediately resume direct routing without hanging!
        removed_divert_ips = prev_divert_ips - set(divert_ips)
        for old_dip in removed_divert_ips:
            subprocess.run(["/sbin/pfctl", "-k", old_dip], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["/sbin/pfctl", "-k", "0.0.0.0/0", "-k", old_dip], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        state["divert_ips"] = divert_ips
    except Exception as exc:
        divert_ips = []
        log_info(f"Failed updating kiddogate pf tables: {exc}")

    # Block DoT (TCP/UDP 853) and known public DNS/DoH resolvers (ports 443, 853) for all managed child devices.
    # Use `block return` (TCP RST / ICMP unreachable) so iOS/Android/Chrome fail over to local Unbound DNS
    # and direct Wi-Fi in <1s instead of hanging on silent timeouts when newly assigned!
    if cfg["general"]["block_doh"] == "1" and all_managed_ips:
        managed_str = "{ " + ", ".join(sorted(all_managed_ips)) + " }"
        doh_str = "{ " + ", ".join(DOH_RESOLVER_IPS) + " }"
        pf_lines.append(f'block return in log quick proto {{ tcp, udp }} from {managed_str} to any port 853 label "PC:All:DoT"')
        pf_lines.append(f'block return in log quick proto {{ tcp, udp }} from {managed_str} to {doh_str} port {{ 443, 853 }} label "PC:All:DoH"')
        if cfg["general"].get("redirect_dns", "1") != "1":
            pf_lines.append(f'block return in log quick proto {{ tcp, udp }} from {managed_str} to ! <kg_local_ips> port 53 label "PC:All:ExtDNS"')

    # Note: Full Pause / Bedtime / Quota-Exceeded blocks are enforced cleanly by OPNsense's native
    # `<kiddogate_blocked>` rules in kiddogate.inc (with port 53 & port 8088 pass rules at -200005 strictly above -200000),
    # so we do NOT duplicate them inside `kiddogate/rules` anchor (avoids anchor-vs-pass ordering conflicts and
    # makes Pause/Resume a single instant pfctl table swap without reloading the anchor!).

    # Append Suricata Divert (IPS) LAST inside kiddogate/rules — strictly AFTER every block rule
    # (<kg_dst_N>, QUIC UDP/443, VPN ports, DoT/DoH) so `pass in quick` can never bypass blocks!
    if divert_ips:
        pf_lines.append('pass in quick inet from <kg_divert_devs> to !<kg_private_nets> divert-to 127.0.0.1 port 8000 keep state label "KG:Suricata:DivertIPS"')

    rules_text = "\n".join(pf_lines) + "\n"
    rules_hash = hashlib.sha256(rules_text.encode("utf-8")).hexdigest()
    prev_rules_hash = state.get("pf_rules_hash", "")
    anchor_needs_reload = (rules_hash != prev_rules_hash)
    if not anchor_needs_reload and pf_lines:
        chk_anc = subprocess.run(["/sbin/pfctl", "-a", PF_ANCHOR_NAME, "-sr"], capture_output=True, text=True, check=False)
        if not (chk_anc.stdout or "").strip():
            anchor_needs_reload = True
    if anchor_needs_reload:
        try:
            subprocess.run(["/sbin/pfctl", "-a", PF_ANCHOR_NAME, "-f", "-"], input=rules_text, text=True, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            state["pf_rules_hash"] = rules_hash
        except Exception as exc:
            log_info(f"Failed loading pf anchor rules: {exc}")

    # When a brand-new device IP is assigned to a profile, cleanly reset any pre-existing iCloud Private Relay
    # or public DoH states so iOS/Android immediately fails over to direct Wi-Fi + local Unbound DNS (no Wi-Fi toggle needed!)
    prev_managed_ips = set(state.get("managed_ips", []))
    newly_managed_ips = all_managed_ips - prev_managed_ips
    state["managed_ips"] = sorted(all_managed_ips)
    if newly_managed_ips:
        bypass_targets = list(PRIVATE_RELAY_CIDRS) + list(DOH_RESOLVER_IPS)
        for new_ip in sorted(newly_managed_ips):
            try:
                ipaddress.IPv4Address(new_ip)
            except Exception:
                continue
            for bt in bypass_targets:
                subprocess.run(["/sbin/pfctl", "-k", new_ip, "-k", bt],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Precise IP-level state transitions (covers Profile Pause, Bedtime, Quota, AND Individual Device Pause):
    # - just_blocked: kill active internet states immediately once on transition (never disrupts other profiles or Block Page every 30s)
    # - just_unblocked: kill stale 127.0.0.1 captive-portal redirect states so Fire OS/Android/iOS reconnect automatically without Wi-Fi toggle!
    prev_blocked_ips = set(state.get("blocked_ips", []))
    just_blocked_ips = blocked_profile_ips - prev_blocked_ips
    just_unblocked_ips = prev_blocked_ips - blocked_profile_ips
    state["blocked_ips"] = sorted(blocked_profile_ips)

    # Also kill existing pf states ONCE when a profile's blocked apps/categories/domains change
    # (e.g., parent just blocked YouTube/TikTok or turned on Homework Mode), otherwise existing
    # long-lived HTTP/2 & QUIC sockets stay ESTABLISHED in pf's state table and bypass <kg_dst_N>!
    prev_app_hashes = state.get("profile_app_policy_hash") or {}
    new_app_hashes: Dict[str, str] = {}
    app_policy_changed_ips: Set[str] = set()
    for uid, prof in evaluated.items():
        if prof.get("enabled") != "1":
            continue
        sig_str = json.dumps({
            "s": sorted(prof.get("blocked_services") or []),
            "c": sorted(prof.get("blocked_categories") or []),
            "b": sorted(prof.get("custom_blocked_domains") or []),
            "h": bool(prof.get("homework_active", False)),
            "ps": str(cfg["general"].get("plex_servers", "") or ""),
            "js": str(cfg["general"].get("jellyfin_servers", "") or ""),
        }, sort_keys=True)
        h_val = hashlib.sha256(sig_str.encode("utf-8")).hexdigest()[:16]
        new_app_hashes[uid] = h_val
        if uid in prev_app_hashes and prev_app_hashes[uid] != h_val:
            if prof.get("blocked_services") or prof.get("blocked_categories") or prof.get("custom_blocked_domains") or prof.get("homework_active"):
                app_policy_changed_ips.update(prof.get("device_ips") or [])
        elif newly_managed_ips and (prof.get("blocked_services") or prof.get("blocked_categories") or prof.get("custom_blocked_domains") or prof.get("homework_active")):
            app_policy_changed_ips.update(newly_managed_ips & set(prof.get("device_ips") or []))
    state["profile_app_policy_hash"] = new_app_hashes

    if cfg["general"]["kill_states_on_block"] == "1":
        for ip in sorted(just_blocked_ips | app_policy_changed_ips):
            try:
                ipaddress.IPv4Address(ip)
            except Exception:
                continue
            subprocess.run(["/sbin/pfctl", "-k", ip], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["/sbin/pfctl", "-k", "0.0.0.0/0", "-k", ip], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    for ip in sorted(just_unblocked_ips):
        try:
            ipaddress.IPv4Address(ip)
        except Exception:
            continue
        # Flush any lingering port-80 -> 127.0.0.1:8088 captive-portal rdr states so connectivity checks pass immediately
        subprocess.run(["/sbin/pfctl", "-k", ip, "-k", "127.0.0.1"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


SURICATA_CONF_D_DIR = "/usr/local/etc/suricata/conf.d"
SURICATA_L7_YAML_PATH = "/usr/local/etc/suricata/conf.d/kiddogate_l7.yaml"
SURICATA_L7_EVE_PATH = "/var/log/suricata/kiddogate-eve.json"
SURICATA_YAML_MAIN = "/usr/local/etc/suricata/suricata.yaml"
SURICATA_INSTALLED_RULES_YAML = "/usr/local/etc/suricata/installed_rules.yaml"


def get_suricata_rules_path() -> str:
    """Resolve OPNsense's actual Suricata default-rule-path (e.g. /usr/local/etc/suricata/opnsense.rules) dynamically."""
    try:
        if os.path.exists(SURICATA_YAML_MAIN):
            with open(SURICATA_YAML_MAIN, "r", encoding="utf-8") as f:
                for ln in f:
                    m = re.match(r"^\s*default-rule-path\s*:\s*([^\s#]+)", ln)
                    if m:
                        rdir = m.group(1).strip().strip("'\"")
                        if os.path.isdir(rdir):
                            return os.path.join(rdir, "kiddogate.rules")
    except Exception:
        pass
    for cand_dir in ("/usr/local/etc/suricata/opnsense.rules", "/usr/local/etc/suricata/rules"):
        if os.path.isdir(cand_dir):
            return os.path.join(cand_dir, "kiddogate.rules")
    return "/usr/local/etc/suricata/opnsense.rules/kiddogate.rules"

# Known stealth Tor / VPN / Proxy client JA3 MD5 fingerprints (used when profile blocks VPN category)
STEALTH_VPN_TOR_JA3 = {
    "e7d705a3286e19ea42f587b344ee6865": "Tor Client (JA3)",
    "c12f54a3f91dc7bafd92cb59fe009a35": "Tor Browser (JA3)",
    "3b5074b1b5d032e5620f69f9f700ff0e": "Tor / Stealth Proxy (JA3)",
    "28a2c9bd18a11de089ef85a160da29e4": "Psiphon / Go VPN (JA3)",
    "473cd7cb9faa642487833865d516e578": "Shadowsocks / Proxy (JA3)",
    "51c64c77e60f3980eea90869b68c58a8": "OpenVPN / Stealth TLS (JA3)",
}

SURICATA_L7_YAML_CONTENT = """%YAML 1.1
---
# Managed by os-kiddogate: preserves OPNsense default app-layer, eve.json + stats.log
# and adds a dedicated lightweight TLS/JA3/QUIC/HTTP/Flow/DHCP stream for Layer-7 parental enforcement.
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      pcap-file: false
      community-id: false
      community-id-seed: 0
      types:
        - alert:
            tagged-packets: yes
        - anomaly:
            enabled: yes
        - drop:
            alerts: yes
            flows: start
        - ssh
  - stats:
      enabled: yes
      filename: stats.log
      append: yes
  - eve-log:
      enabled: yes
      filetype: regular
      filename: kiddogate-eve.json
      pcap-file: false
      community-id: false
      types:
        - tls:
            extended: yes
        - http:
            extended: no
        - quic
        - flow
        - dhcp:
            enabled: yes
            extended: yes
"""

SURICATA_L7_YAML_COMPAT = SURICATA_L7_YAML_CONTENT.replace("            extended: yes\n", "            extended: no\n", 1)


def is_suricata_running() -> bool:
    try:
        res = subprocess.run(["/bin/pgrep", "-x", "suricata"], check=False,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return res.returncode == 0
    except Exception:
        return False


def is_suricata_divert_running() -> bool:
    """Return True when Suricata is actively listening in OPNsense Divert (IPS) mode (`-d 8000`)."""
    try:
        res = subprocess.run(["/bin/pgrep", "-f", "suricata.*-d 8000"], check=False,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return res.returncode == 0
    except Exception:
        return False


def _ensure_kiddogate_rule_included(enable: bool) -> bool:
    """Safely add or remove `- kiddogate.rules` inside OPNsense's installed_rules.yaml matching its exact indentation."""
    if not os.path.exists(SURICATA_INSTALLED_RULES_YAML):
        return False
    try:
        with open(SURICATA_INSTALLED_RULES_YAML, "r", encoding="utf-8") as f:
            content = f.read()
        lines = content.splitlines()
        has_entry = any(line.strip() == "- kiddogate.rules" for line in lines)
        has_rule_files_header = any(line.strip().startswith("rule-files:") for line in lines)
        if enable and not has_entry:
            if not has_rule_files_header:
                # Fresh OPNsense installs create an empty 1-byte installed_rules.yaml with no YAML header
                new_content = "%YAML 1.1\n---\nrule-files:\n - kiddogate.rules\n"
            else:
                # Match OPNsense's exact list indentation (typically 1 space: " - OPNsense.rules")
                indent = " - "
                for ln in lines:
                    m_ind = re.match(r"^(\s*-\s+)", ln)
                    if m_ind:
                        indent = m_ind.group(1)
                        break
                new_content = content.rstrip() + f"\n{indent}kiddogate.rules\n"
            with open(SURICATA_INSTALLED_RULES_YAML, "w", encoding="utf-8") as f:
                f.write(new_content)
            return True
        if not enable and has_entry:
            filtered = [ln for ln in lines if ln.strip() != "- kiddogate.rules"]
            has_remaining_rules = any(re.match(r"^\s*-\s+", ln) for ln in filtered)
            new_content = ("\n".join(filtered) + "\n") if has_remaining_rules else "\n"
            with open(SURICATA_INSTALLED_RULES_YAML, "w", encoding="utf-8") as f:
                f.write(new_content)
            return True
    except Exception:
        pass
    return False


def sync_suricata_rules(cfg: Dict, evaluated: Dict[str, Dict], state: Dict) -> bool:
    """
    Generate per-profile Suricata inline rules (<default-rule-path>/kiddogate.rules).
    Returns True if a Suricata restart is needed (first-time include), False otherwise (uses hitless USR2 reload).
    """
    rules_path = get_suricata_rules_path()
    rules_dir = os.path.dirname(rules_path)
    if not os.path.isdir(rules_dir):
        return False

    enabled = cfg["general"].get("suricata_l7_enabled", "1") == "1"
    suricata_up = is_suricata_running()
    mode = cfg["general"].get("suricata_mode", "ids")
    if mode not in ("ids", "ips"):
        mode = "ids"

    if not enabled or not suricata_up:
        if os.path.exists(rules_path):
            try:
                _ensure_kiddogate_rule_included(False)
                os.remove(rules_path)
                state.pop("suricata_rules_hash", None)
                state["suricata_rules_count"] = 0
            except Exception:
                pass
        return False

    action = "drop" if mode == "ips" else "alert"
    lines: List[str] = [
        f"# Managed by os-kiddogate ({mode.upper()} mode) — DNS + pf remain active as fallback"
    ]
    sid = 9800001

    def _safe_msg(txt: str) -> str:
        return re.sub(r'["\\;:]', "", str(txt or "")).strip()[:48]

    for uid, prof in evaluated.items():
        if prof.get("enabled") != "1":
            continue
        valid_ips: List[str] = []
        for ip_s in prof.get("device_ips", []):
            try:
                ipaddress.IPv4Address(ip_s)
                if ip_s not in valid_ips:
                    valid_ips.append(ip_s)
            except ValueError:
                continue
        if not valid_ips:
            continue
        ip_grp = valid_ips[0] if len(valid_ips) == 1 else "[" + ",".join(valid_ips) + "]"
        p_label = _safe_msg(prof.get("name", "Profile"))

        # Collect blocked app & custom domains (capped to 120 per profile for fast reload)
        dom_targets: List[Tuple[str, str]] = []
        seen_doms: Set[str] = set()
        allow_set = {a.lower().strip().lstrip("*.") for a in prof.get("custom_allowed_domains", []) if a.strip()}
        local_router_ips_set = set(get_opnsense_local_interface_ips())
        for svc in prof.get("blocked_services", []):
            svc_l = svc.lower()
            if svc_l in BUILTIN_SERVICES:
                for sd in BUILTIN_SERVICES[svc_l].get("domains", []):
                    d_c = sd.lower().strip().lstrip("*.")
                    if d_c and "." in d_c and d_c not in allow_set and d_c not in seen_doms and re.match(r"^[a-z0-9.-]+$", d_c):
                        seen_doms.add(d_c)
                        dom_targets.append((d_c, svc_l.capitalize()))
            loc_doms, _, _ = _get_service_local_targets(cfg, svc_l, local_router_ips_set)
            for ld in loc_doms:
                if "." in ld and ld not in allow_set and ld not in seen_doms and re.match(r"^[a-z0-9.-]+$", ld):
                    seen_doms.add(ld)
                    dom_targets.append((ld, svc_l.capitalize()))
        for cd in prof.get("custom_blocked_domains", []):
            d_c = cd.lower().strip().lstrip("*.")
            if d_c and "." in d_c and d_c not in allow_set and d_c not in seen_doms and re.match(r"^[a-z0-9.-]+$", d_c):
                seen_doms.add(d_c)
                dom_targets.append((d_c, "Custom"))

        # Deduplicate redundant subdomains (dotprefix; content:".parent"; endswith; already matches all subdomains)
        dedup_targets: List[Tuple[str, str]] = []
        kept_parents: List[str] = []
        for dom, lbl in sorted(dom_targets, key=lambda item: (item[0].count("."), len(item[0]), item[0])):
            if any(dom.endswith("." + p) for p in kept_parents):
                continue
            kept_parents.append(dom)
            dedup_targets.append((dom, lbl))

        for dom, lbl in dedup_targets[:250]:
            msg_s = _safe_msg(f"KiddoGate {p_label} {lbl} ({dom})")
            lines.append(
                f'{action} tls {ip_grp} any -> any any (msg:"{msg_s}"; tls.sni; dotprefix; content:".{dom}"; nocase; endswith; sid:{sid}; rev:1;)'
            )
            sid += 1
            lines.append(
                f'{action} http {ip_grp} any -> any any (msg:"{msg_s}"; http.host; dotprefix; content:".{dom}"; nocase; endswith; sid:{sid}; rev:1;)'
            )
            sid += 1

        cats_l = {c.lower() for c in prof.get("blocked_categories", [])}
        if "vpn" in cats_l:
            lines.append(
                f'{action} ip {ip_grp} any -> any any (msg:"KiddoGate {p_label} WireGuard VPN"; app-layer-protocol:wireguard; sid:{sid}; rev:1;)'
            )
            sid += 1
            lines.append(
                f'{action} ip {ip_grp} any -> any any (msg:"KiddoGate {p_label} OpenVPN"; app-layer-protocol:openvpn; sid:{sid}; rev:1;)'
            )
            sid += 1
        if "piracy" in cats_l:
            lines.append(
                f'{action} ip {ip_grp} any -> any any (msg:"KiddoGate {p_label} BitTorrent P2P"; app-layer-protocol:bittorrent-dht; sid:{sid}; rev:1;)'
            )
            sid += 1

    rule_count = len(lines) - 1
    rules_text = "\n".join(lines) + "\n"
    rules_hash = hashlib.sha256(rules_text.encode("utf-8")).hexdigest()

    state["suricata_mode_active"] = mode
    if state.get("suricata_rules_hash") == rules_hash and os.path.exists(rules_path):
        state["suricata_rules_count"] = rule_count
        return False

    try:
        prev_text = ""
        if os.path.exists(rules_path):
            with open(rules_path, "r", encoding="utf-8") as rf:
                prev_text = rf.read()
        added_inc = _ensure_kiddogate_rule_included(True)
        # Try full rules first; if Suricata build lacks wireguard/openvpn/bittorrent-dht app-layer parser,
        # automatically fall back to TLS SNI + HTTP Host rules so per-app inline rules still load!
        sni_only_lines = [ln for ln in lines if "app-layer-protocol:" not in ln]
        sni_only_text = "\n".join(sni_only_lines) + "\n"
        chosen_text = ""
        chosen_count = 0
        for cand_text, cand_cnt in ((rules_text, rule_count), (sni_only_text, len(sni_only_lines) - 1)):
            with open(rules_path, "w", encoding="utf-8") as rf:
                rf.write(cand_text)
            os.chmod(rules_path, 0o600)
            test_res = subprocess.run(
                ["/usr/local/bin/suricata", "-T", "-c", "/usr/local/etc/suricata/suricata.yaml"],
                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            if test_res.returncode == 0:
                chosen_text = cand_text
                chosen_count = cand_cnt
                break
        if chosen_text:
            state["suricata_rules_hash"] = rules_hash
            state["suricata_rules_count"] = chosen_count
            if added_inc:
                log_info(f"Synced {chosen_count} Suricata {mode.upper()} rules ({rules_path}); scheduling single IDS restart.")
                return True
            else:
                subprocess.run(["/usr/bin/killall", "-USR2", "suricata"],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                log_info(f"Live-reloaded {chosen_count} Suricata {mode.upper()} rules ({rules_path}).")
                return False
        else:
            # Roll back cleanly so Suricata is never disrupted
            with open(rules_path, "w", encoding="utf-8") as rf:
                rf.write(prev_text or "# KiddoGate fallback empty rules\n")
            if added_inc:
                _ensure_kiddogate_rule_included(False)
            log_info("Suricata -T rejected kiddogate.rules; rolled back cleanly (DNS + pf fallback active).")
    except Exception as exc:
        log_info(f"sync_suricata_rules failed: {exc}")
    return False


_SURICATA_SYSLOG_EVE_BLOCK = """  - eve-log:
      enabled: yes
      filetype: syslog
      identity: suricata
      facility: local5
      level: Info
      types:
        - alert:
            tagged-packets: yes
"""


def _opnsense_ids_syslog_eve_enabled() -> bool:
    if not os.path.exists(CONFIG_XML_PATH):
        return False
    try:
        root = ET.parse(CONFIG_XML_PATH).getroot()
        el = root.find(".//OPNsense/IDS/general/syslog_eve")
        return el is not None and (el.text or "").strip() == "1"
    except Exception:
        return False


def sync_suricata_opnsense_conf(cfg: Dict, state: Dict) -> bool:
    """
    On OPNsense, /usr/local/etc/suricata/conf.d/*.yaml files are automatically included by the IDS template.
    Returns True if Suricata needs a single restart (coalesced in run_sync_cycle to avoid Netmap double-flaps).
    """
    if not os.path.isdir(SURICATA_CONF_D_DIR):
        return False

    enabled = cfg["general"].get("suricata_l7_enabled", "1") == "1"
    suricata_up = is_suricata_running()
    yaml_exists = os.path.exists(SURICATA_L7_YAML_PATH)
    needs_restart = False

    if enabled and suricata_up:
        include_syslog_eve = _opnsense_ids_syslog_eve_enabled()
        target_yaml = SURICATA_L7_YAML_CONTENT + (_SURICATA_SYSLOG_EVE_BLOCK if include_syslog_eve else "")
        target_compat = SURICATA_L7_YAML_COMPAT + (_SURICATA_SYSLOG_EVE_BLOCK if include_syslog_eve else "")
        needs_write = True
        if yaml_exists:
            try:
                with open(SURICATA_L7_YAML_PATH, "r", encoding="utf-8") as f:
                    cur_y = f.read()
                    if cur_y in (target_yaml, target_compat):
                        needs_write = False
            except Exception:
                pass
        if needs_write:
            try:
                validated = False
                for candidate_yaml in (target_yaml, target_compat):
                    with open(SURICATA_L7_YAML_PATH, "w", encoding="utf-8") as f:
                        f.write(candidate_yaml)
                    os.chmod(SURICATA_L7_YAML_PATH, 0o600)
                    subprocess.run(["/usr/local/sbin/configctl", "template", "reload", "OPNsense/IDS"],
                                   check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    test_res = subprocess.run(
                        ["/usr/local/bin/suricata", "-T", "-c", "/usr/local/etc/suricata/suricata.yaml"],
                        check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                    )
                    if test_res.returncode == 0:
                        validated = True
                        break
                if validated:
                    needs_restart = True
                    log_info("Enabled Suricata Layer-7 TLS/JA3/QUIC/Flow metadata stream (kiddogate-eve.json).")
                else:
                    # Roll back cleanly so Suricata is never broken
                    if os.path.exists(SURICATA_L7_YAML_PATH):
                        os.remove(SURICATA_L7_YAML_PATH)
                    subprocess.run(["/usr/local/sbin/configctl", "template", "reload", "OPNsense/IDS"],
                                   check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    log_info("Suricata -T validation failed for kiddogate_l7.yaml; rolled back cleanly.")
            except Exception as exc:
                log_info(f"sync_suricata_opnsense_conf failed: {exc}")
        # Prevent kiddogate-eve.json from growing unbounded (>25 MB -> rotate & HUP)
        try:
            if os.path.exists(SURICATA_L7_EVE_PATH) and os.path.getsize(SURICATA_L7_EVE_PATH) > 25 * 1024 * 1024:
                os.replace(SURICATA_L7_EVE_PATH, SURICATA_L7_EVE_PATH + ".old")
                subprocess.run(["/usr/bin/killall", "-HUP", "suricata"], check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                state.setdefault("suricata_eve_offsets", {}).pop(SURICATA_L7_EVE_PATH, None)
        except Exception:
            pass
    elif not enabled and yaml_exists:
        try:
            _ensure_kiddogate_rule_included(False)
            os.remove(SURICATA_L7_YAML_PATH)
            subprocess.run(["/usr/local/sbin/configctl", "template", "reload", "OPNsense/IDS"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if suricata_up:
                needs_restart = True
            log_info("Removed Suricata Layer-7 SNI drop-in and reverted to stock OPNsense IDS config.")
        except Exception:
            pass
    return needs_restart


def find_suricata_eve_paths() -> List[str]:
    """Locate Suricata eve.json logs on both OPNsense (/var/log/suricata/kiddogate-eve.json + eve.json) and pfSense (/var/log/suricata/suricata_*/eve.json)."""
    candidates: List[str] = []
    for p in (SURICATA_L7_EVE_PATH, "/var/log/suricata/eve.json"):
        if os.path.exists(p) and p not in candidates:
            candidates.append(p)
    for p in sorted(glob.glob("/var/log/suricata/suricata_*/eve.json")):
        if p not in candidates and os.path.exists(p):
            candidates.append(p)
    return candidates


def process_suricata_eve(cfg: Dict, evaluated: Dict[str, Dict], state: Dict) -> Dict:
    """
    Passive Suricata IDS Layer-7 NGFW Engine + Automatic `pf` Reaction:
    - Tails Suricata `eve.json` incrementally (tracking inode + byte offset) for TLS SNI, QUIC SNI,
      HTTP Host/User-Agent, and VPN/Torrent/Tor protocol alerts from managed child IPs.
    - When a child device connects to a blocked app/category/VPN via TLS/QUIC SNI or protocol alert,
      immediately adds the destination IP to that profile's isolated `<kg_dst_N>` pf table (24h TTL)
      and kills the live firewall state (`pfctl -k`), while keeping all existing DNS + pf rules as fallback.
    """
    eve_paths = find_suricata_eve_paths()
    enabled = cfg["general"].get("suricata_l7_enabled", "1") == "1"
    if not enabled or not eve_paths:
        return {"enabled": enabled, "detected": bool(eve_paths), "eve_paths": eve_paths, "new_blocks": 0}

    now_ts = time.time()
    today_str = datetime.date.today().isoformat()
    if state.get("suricata_usage_date") != today_str:
        state["suricata_usage_date"] = today_str
        state["suricata_app_usage"] = {}
        state["suricata_app_bandwidth"] = {}

    feeds_cache = load_feeds_cache() if cfg["general"].get("community_blocklists", "1") == "1" else {}
    slot_map_rev: Dict[str, int] = {}
    for s_k, p_u in state.get("profile_slot_map", {}).items():
        try:
            slot_map_rev[p_u] = int(s_k)
        except Exception:
            pass

    # Build per-child-IP policy matcher
    ip_policy: Dict[str, Dict] = {}
    for uid, prof in evaluated.items():
        if prof.get("enabled") != "1":
            continue
        dom_map: Dict[str, str] = {}
        for cd in prof.get("custom_blocked_domains", []):
            cd_c = cd.lower().strip().lstrip("*.")
            if cd_c:
                dom_map[cd_c] = "Custom Block"
        for s in prof.get("blocked_services", []):
            s_l = s.lower()
            if s_l in BUILTIN_SERVICES:
                for sd in BUILTIN_SERVICES[s_l]["domains"]:
                    dom_map[sd.lower().strip()] = f"App: {s.capitalize()}"
        for c in prof.get("blocked_categories", []):
            c_l = c.lower()
            for cd in BUILTIN_CATEGORIES.get(c_l, []):
                dom_map.setdefault(cd.lower().strip(), f"Category: {c.capitalize()}")
            for fd in feeds_cache.get(c_l, []):
                dom_map.setdefault(fd.lower().strip(), f"Category: {c.capitalize()}")
        if cfg["general"].get("block_private_relay", "1") == "1" and prof.get("block_private_relay", "1") == "1":
            for pr_d in PRIVATE_RELAY_DOMAINS:
                dom_map[pr_d.lower()] = "Apple Private Relay"
        if cfg["general"].get("block_doh", "1") == "1":
            for doh_d in (
                "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
                "1dot1dot1dot1.cloudflare-dns.com", "dns.quad9.net", "dns9.quad9.net",
                "doh.opendns.com", "dns.opendns.com", "dns.nextdns.io", "dns.adguard.com",
                "dns.adguard-dns.com", "doh.cleanbrowsing.org", "doh.mullvad.net",
                "dns.controld.com", "doh.dns.sb", "dns.alidns.com", "doh.pub", "doh.xfinity.com"
            ):
                dom_map.setdefault(doh_d, "DoH Bypass (Encrypted DNS)")
        allow_set = {a.lower().strip().lstrip("*.") for a in prof.get("custom_allowed_domains", []) if a.strip()}
        cats_lower = {c.lower() for c in prof.get("blocked_categories", [])}
        for d_ip in prof.get("device_ips", []):
            ip_policy[d_ip] = {
                "uid": uid,
                "profile_name": prof["name"],
                "slot": slot_map_rev.get(uid, 0),
                "dom_map": dom_map,
                "allow_set": allow_set,
                "blocked_cats": cats_lower,
                "block_vpn": "vpn" in cats_lower,
                "block_piracy": "piracy" in cats_lower
            }

    # Build lookup of online managed devices -> persist their L7 fingerprints for rotated-MAC matching!
    managed_fp_map = state.setdefault("managed_device_fp", {})
    online_ip_to_dev: Dict[str, Tuple[str, str, str]] = {}
    for uid, prof in evaluated.items():
        for dobj in prof.get("device_objects", []):
            d_ip = dobj.get("ip") or dobj.get("ip_address", "")
            d_uuid = dobj.get("uuid", "")
            if d_ip and d_uuid:
                online_ip_to_dev[d_ip] = (d_uuid, dobj.get("name", ""), prof["name"])

    offsets = state.setdefault("suricata_eve_offsets", {})
    dyn_blocks = state.setdefault("suricata_dynamic_blocks", {})
    l7_blocks_log = state.setdefault("suricata_l7_blocks", [])
    susp_log = state.setdefault("suspicious_domains", [])
    app_usage = state.setdefault("suricata_app_usage", {})
    app_bw = state.setdefault("suricata_app_bandwidth", {})
    ip_app_map = state.setdefault("suricata_ip_to_app", {})
    # Prune legacy unscoped dst_ip entries and expired (>10m) src_ip|dst_ip mappings
    # so shared CDN IPs (Akamai/Fastly/Cloudflare) never misattribute flows across devices.
    for _k_ip in list(ip_app_map.keys()):
        _v_ip = ip_app_map.get(_k_ip)
        if "|" not in _k_ip or not isinstance(_v_ip, list) or len(_v_ip) != 2 or (now_ts - float(_v_ip[1] or 0)) > 600:
            ip_app_map.pop(_k_ip, None)
    webhook_rl = state.setdefault("suricata_webhook_rl", {})
    ip_domain_map = state.setdefault("ip_to_domain_map", {})
    dev_fp_map = state.setdefault("suricata_device_fp", {})
    dev_fp_map.pop("0.0.0.0", None)
    arp_mac_lookup = get_arp_mac_to_ip()
    log_enabled = cfg["general"].get("log_blocks", "1") == "1"
    alert_webhook_on = (
        cfg["general"].get("suricata_alert_webhook", "1") == "1"
        and (
            bool((cfg["general"].get("webhook_url") or "").strip())
            or cfg["general"].get("remote_relay_enabled") == "1"
        )
    )
    behavioral_on = cfg["general"].get("behavioral_alerts", "1") == "1"
    local_router_ips_suri = set(get_opnsense_local_interface_ips()) if behavioral_on else set()
    lan_scan_tracker: Dict[str, Set[Tuple[str, int]]] = {}
    BEHAVIORAL_ACTIVITY_APPS = {
        "roblox": "Roblox", "youtube": "YouTube", "tiktok": "TikTok",
        "fortnite": "Fortnite", "minecraft": "Minecraft", "netflix": "Netflix",
        "twitch": "Twitch", "discord": "Discord", "steam": "Steam",
        "nintendo": "Nintendo", "playstation": "PlayStation", "xbox": "Xbox"
    }
    TRUSTED_UPLOAD_PARENTS = (
        "icloud.com", "apple.com", "google.com", "googleapis.com", "googleusercontent.com",
        "onedrive.com", "live.com", "sharepoint.com", "dropbox.com", "backblaze.com", "amazonaws.com"
    )
    new_blocks_count = 0

    def _maybe_push_suricata_alert(profile_name: str, title: str, message: str, dedupe_key: str, cooldown: int = 300, event_type: str = "security_alerts") -> None:
        if not alert_webhook_on:
            return
        last_sent = float(webhook_rl.get(dedupe_key, 0))
        if now_ts - last_sent < cooldown:
            return
        webhook_rl[dedupe_key] = int(now_ts)
        if len(webhook_rl) > 100:
            oldest_k = sorted(webhook_rl.items(), key=lambda kv: kv[1])[:-80]
            for k_o, _ in oldest_k:
                webhook_rl.pop(k_o, None)
        send_webhook_notification(title, message, sync_wait=False, event_type=event_type)

    # Helper: passively infer OS family, friendly device label, and app tags from Suricata HTTP User-Agent + TLS/QUIC SNI
    # Runs for ALL private LAN IPs so unknown / randomized-MAC devices get rich Layer-7 identification!
    L7_APP_SNI_TAGS = (
        ("roblox.com", "Roblox"), ("rbxcdn.com", "Roblox"),
        ("tiktok.com", "TikTok"), ("tiktokv.com", "TikTok"), ("tiktokcdn.com", "TikTok"),
        ("instagram.com", "Instagram"), ("cdninstagram.com", "Instagram"),
        ("snapchat.com", "Snapchat"), ("sc-cdn.net", "Snapchat"),
        ("youtube.com", "YouTube"), ("googlevideo.com", "YouTube"),
        ("discord.com", "Discord"), ("discordapp.com", "Discord"),
        ("steampowered.com", "Steam"), ("steamserver.net", "Steam"),
        ("minecraft.net", "Minecraft"), ("epicgames.com", "Fortnite/Epic"),
        ("netflix.com", "Netflix"), ("nflxvideo.net", "Netflix"),
        ("nintendo.net", "Nintendo"), ("nintendowifi.net", "Nintendo"),
        ("xboxlive.com", "Xbox"), ("playstation.net", "PlayStation"),
        ("twitch.tv", "Twitch"), ("spotify.com", "Spotify"),
    )

    def parse_ua_device(ua: str) -> Tuple[str, str, str]:
        """Return (os_family, friendly_os_label, ua_sig) from an HTTP User-Agent string."""
        if not ua:
            return "", "", ""
        ua_l = ua.lower()
        m_ios = re.search(r"iphone.*?os\s+(\d+)[._](\d+)", ua_l)
        if m_ios or "iphone" in ua_l:
            ver = f"{m_ios.group(1)}.{m_ios.group(2)}" if m_ios else ""
            return "apple", (f"Apple iPhone (iOS {ver})" if ver else "Apple iPhone"), (f"iphone_{m_ios.group(1)}_{m_ios.group(2)}" if m_ios else "iphone")
        m_ipad = re.search(r"ipad.*?os\s+(\d+)[._](\d+)", ua_l)
        if m_ipad or "ipad" in ua_l:
            ver = f"{m_ipad.group(1)}.{m_ipad.group(2)}" if m_ipad else ""
            return "apple", (f"Apple iPad (iPadOS {ver})" if ver else "Apple iPad"), (f"ipad_{m_ipad.group(1)}_{m_ipad.group(2)}" if m_ipad else "ipad")
        if "appletv" in ua_l or "tvos" in ua_l:
            return "apple", "Apple TV", "appletv"
        if "macintosh" in ua_l or "mac os x" in ua_l:
            return "apple", "Apple Mac", "macos"
        if "nintendo" in ua_l:
            return "nintendo", "Nintendo Switch", "nintendo_switch"
        if "playstation 5" in ua_l or "ps5" in ua_l:
            return "playstation", "PlayStation 5", "ps5"
        if "playstation" in ua_l:
            return "playstation", "PlayStation Console", "ps"
        if "xbox" in ua_l:
            return "xbox", "Xbox Console", "xbox"
        if "roku" in ua_l:
            return "roku", "Roku Streaming Player", "roku"
        m_and = re.search(r"android\s+(\d+)(?:\.\d+)?;?\s*([^;)]{0,24})", ua, re.IGNORECASE)
        if m_and or "android" in ua_l:
            ver = m_and.group(1) if m_and else ""
            mdl = (m_and.group(2).strip() if m_and else "")
            brand = ""
            if "sm-" in mdl.lower() or "samsung" in ua_l:
                brand = "Samsung"
            elif "pixel" in mdl.lower():
                brand = "Pixel"
            elif "moto" in mdl.lower():
                brand = "Motorola"
            label = f"Android {ver} ({brand})" if (ver and brand) else (f"Android {ver}" if ver else "Android Device")
            sig = f"android_{ver}_{brand.lower()}" if ver else "android"
            return "android", label, sig
        if "windows nt 10.0" in ua_l:
            return "windows", "Windows 10/11 PC", "windows_10"
        if "windows nt" in ua_l:
            return "windows", "Windows PC", "windows"
        if "cros " in ua_l:
            return "chromeos", "Chromebook", "chromeos"
        if "darwin/" in ua_l or "cfnetwork/" in ua_l:
            return "apple", "Apple iOS / macOS", "apple_darwin"
        return "", "", ""

    def infer_os_from_sni(sni_l: str) -> Tuple[str, str]:
        if any(k in sni_l for k in ("nintendo.net", "nintendowifi.net", "nintendo.com")):
            return "nintendo", "Nintendo Switch"
        if any(k in sni_l for k in ("icloud.com", "aaplimg.com", "apple-dns.net", "mzstatic.com", "itunes.apple.com", "push.apple.com")):
            return "apple", "Apple iPhone / iPad"
        if any(k in sni_l for k in ("xboxlive.com", "xbox.com")):
            return "xbox", "Xbox Console"
        if any(k in sni_l for k in ("playstation.net", "playstation.com")):
            return "playstation", "PlayStation Console"
        if any(k in sni_l for k in ("roku.com", "ravm.tv")):
            return "roku", "Roku Streaming Player"
        if any(k in sni_l for k in ("samsungcloud.com", "samsungosp.com", "samsungqbe.com")):
            return "android", "Samsung Android"
        if any(k in sni_l for k in ("android.clients.google.com", "mtalk.google.com", "connectivitycheck.gstatic.com")):
            return "android", "Android Device"
        if any(k in sni_l for k in ("msftconnecttest.com", "msftncsi.com", "windowsupdate.com", "settings-win.data.microsoft.com")):
            return "windows", "Windows PC"
        if any(k in sni_l for k in ("firetvcaptiveportal.com", "tabletcaptiveportal.com")):
            return "amazon", "Amazon Fire Tablet / TV"
        return "", ""

    def record_l7_device_fp(src_ip: str, sni_val: str = "", ua_val: str = "", ja3_val: str = "", ja4_val: str = "") -> None:
        try:
            s_addr = ipaddress.IPv4Address(src_ip)
            if not s_addr.is_private or s_addr.is_loopback or s_addr.is_link_local:
                return
        except ValueError:
            return
        entry = dev_fp_map.setdefault(src_ip, {
            "os_family": "", "os_label": "", "ua_sig": "", "apps": [], "snis": [], "ja3s": [], "ja4s": [], "last_seen": 0
        })
        entry["last_seen"] = int(now_ts)
        if ja3_val and len(ja3_val) == 32:
            j3 = entry.setdefault("ja3s", [])
            if ja3_val not in j3:
                j3.append(ja3_val)
                if len(j3) > 15:
                    del j3[:-15]
        if ja4_val and len(ja4_val) >= 16:
            j4 = entry.setdefault("ja4s", [])
            if ja4_val not in j4:
                j4.append(ja4_val)
                if len(j4) > 15:
                    del j4[:-15]
        if ua_val:
            fam, lbl, sig = parse_ua_device(ua_val)
            if fam:
                # Always update to the latest HTTP User-Agent so recycled DHCP IPs refresh cleanly
                entry["os_family"] = fam
                entry["os_label"] = lbl
                entry["ua_sig"] = sig
        if sni_val:
            sni_l = sni_val.lower().strip().rstrip(".")
            if not entry.get("os_label"):
                fam, lbl = infer_os_from_sni(sni_l)
                if fam:
                    entry["os_family"] = fam
                    entry["os_label"] = lbl
            elif entry.get("os_family") == "apple" and "nintendo" in sni_l:
                pass
            parts = sni_l.split(".")
            if len(parts) >= 2:
                base_d = ".".join(parts[-2:])
                snis_list = entry.setdefault("snis", [])
                if base_d not in snis_list:
                    snis_list.append(base_d)
                    if len(snis_list) > 25:
                        del snis_list[:-25]
            apps_list = entry.setdefault("apps", [])
            for dom_k, app_tag in L7_APP_SNI_TAGS:
                if sni_l == dom_k or sni_l.endswith("." + dom_k):
                    if app_tag not in apps_list:
                        apps_list.append(app_tag)
                        if len(apps_list) > 12:
                            del apps_list[:-12]
                    break

    def match_sni_policy(sni: str, pol: Dict) -> str:
        sni_c = (sni or "").lower().strip().rstrip(".")
        if not sni_c or "." not in sni_c:
            return ""
        parts = sni_c.split(".")
        # Check allowlist first
        for idx_p in range(len(parts) - 1):
            if ".".join(parts[idx_p:]) in pol["allow_set"]:
                return ""
        for idx_p in range(len(parts) - 1):
            cand = ".".join(parts[idx_p:])
            if cand in pol["dom_map"]:
                return pol["dom_map"][cand]
        return ""

    for eve_path in eve_paths:
        try:
            st = os.stat(eve_path)
            inode = st.st_ino
            fsize = st.st_size
            prev = offsets.get(eve_path, {})
            if prev.get("inode") == inode and prev.get("offset", 0) <= fsize:
                start_pos = prev.get("offset", 0)
            else:
                # First run or log rotated: read at most the last 256 KB
                start_pos = max(0, fsize - 262144)
            # Cap per-tick read to 512 KB so daemon tick always stays fast
            if fsize - start_pos > 524288:
                start_pos = fsize - 524288

            if start_pos >= fsize:
                offsets[eve_path] = {"inode": inode, "offset": fsize}
                continue

            with open(eve_path, "rb") as ef:
                ef.seek(start_pos)
                chunk = ef.read(524288)
                new_pos = ef.tell()
            offsets[eve_path] = {"inode": inode, "offset": new_pos}

            for raw_line in chunk.decode("utf-8", errors="ignore").splitlines():
                if not raw_line or "{" not in raw_line:
                    continue
                try:
                    ev = json.loads(raw_line)
                except Exception:
                    continue
                ev_type = ev.get("event_type", "")
                if ev_type not in ("tls", "quic", "http", "alert", "dhcp", "flow"):
                    continue
                if ev_type == "dhcp":
                    dhcp_obj = ev.get("dhcp") or {}
                    d_ip_cand = dhcp_obj.get("assigned_ip") or dhcp_obj.get("requested_ip") or ev.get("src_ip", "")
                    if not d_ip_cand or d_ip_cand == "0.0.0.0":
                        c_mac = (dhcp_obj.get("client_mac") or "").strip().lower()
                        if c_mac:
                            d_ip_cand = arp_mac_lookup.get(c_mac, "")
                    if d_ip_cand and d_ip_cand != "0.0.0.0":
                        try:
                            da = ipaddress.IPv4Address(d_ip_cand)
                            if da.is_private and not da.is_loopback and not da.is_link_local and not da.is_unspecified:
                                d_ent = dev_fp_map.setdefault(d_ip_cand, {
                                    "os_family": "", "os_label": "", "ua_sig": "", "apps": [], "snis": [], "last_seen": 0
                                })
                                d_ent["last_seen"] = int(now_ts)
                                params = dhcp_obj.get("params")
                                if isinstance(params, list) and params:
                                    d_ent["dhcp_prl"] = ",".join(str(x) for x in params[:24])
                                duid_val = str(dhcp_obj.get("duid") or "").strip().lower()
                                if len(duid_val) >= 12:
                                    u_list = d_ent.setdefault("uuids", [])
                                    tag = "duid:" + duid_val
                                    if tag not in u_list:
                                        u_list.append(tag)
                        except ValueError:
                            pass
                    continue
                src_ip = ev.get("src_ip", "")
                dst_ip = ev.get("dest_ip", "")
                dst_port = ev.get("dest_port", "")
                if not src_ip:
                    continue
                # Passively fingerprint ALL LAN devices (managed & unknown/randomized-MAC) before policy filtering
                if ev_type == "tls":
                    tls_meta = ev.get("tls") or {}
                    ja3_h = ((tls_meta.get("ja3") or {}).get("hash") or "").strip().lower()
                    ja4_h = (tls_meta.get("ja4") or "").strip().lower()
                    record_l7_device_fp(src_ip, sni_val=tls_meta.get("sni", ""), ja3_val=ja3_h, ja4_val=ja4_h)
                elif ev_type == "quic":
                    record_l7_device_fp(src_ip, sni_val=(ev.get("quic") or {}).get("sni", ""))
                elif ev_type == "http":
                    http_meta = ev.get("http") or {}
                    record_l7_device_fp(src_ip, sni_val=http_meta.get("hostname", ""), ua_val=http_meta.get("http_user_agent", ""))

                # Behavioral Detector #3 (Zeek-style): LAN Port Scan / Lateral Sweep (>=25 distinct LAN IP:port targets)
                if behavioral_on and ev_type == "flow" and dst_ip and dst_port:
                    try:
                        s_lan = ipaddress.IPv4Address(src_ip)
                        d_lan = ipaddress.IPv4Address(dst_ip)
                        if (s_lan.is_private and not s_lan.is_loopback and src_ip not in local_router_ips_suri
                                and d_lan.is_private and not d_lan.is_loopback and not d_lan.is_multicast
                                and dst_ip not in local_router_ips_suri and src_ip != dst_ip):
                            lan_scan_tracker.setdefault(src_ip, set()).add((dst_ip, int(dst_port)))
                    except (ValueError, TypeError):
                        pass

                if src_ip not in ip_policy or not dst_ip:
                    continue
                try:
                    d_addr = ipaddress.ip_address(dst_ip)
                    if d_addr.is_private or d_addr.is_loopback or d_addr.is_multicast or d_addr.is_link_local:
                        continue
                except ValueError:
                    continue

                pol = ip_policy[src_ip]
                matched_reason = ""
                matched_sni = ""
                layer_label = ""
                is_bypass_or_threat = False

                if ev_type == "tls":
                    tls_obj = ev.get("tls") or {}
                    sni = tls_obj.get("sni", "")
                    ja3_h = ((tls_obj.get("ja3") or {}).get("hash") or "").strip().lower()
                    if sni:
                        matched_reason = match_sni_policy(sni, pol)
                        matched_sni = sni.lower().strip()
                        layer_label = "TLS SNI"
                        if matched_reason and ("Vpn" in matched_reason or "Proxy" in matched_reason or "Tor" in matched_reason):
                            is_bypass_or_threat = True
                    if not matched_reason and pol["block_vpn"] and ja3_h in STEALTH_VPN_TOR_JA3:
                        matched_reason = "Category: VPN / Tor (JA3)"
                        matched_sni = STEALTH_VPN_TOR_JA3[ja3_h]
                        layer_label = "TLS JA3 Fingerprint"
                        is_bypass_or_threat = True
                elif ev_type == "quic":
                    sni = (ev.get("quic") or {}).get("sni", "")
                    if sni:
                        matched_reason = match_sni_policy(sni, pol)
                        matched_sni = sni.lower().strip()
                        layer_label = "QUIC SNI"
                        if matched_reason and ("Vpn" in matched_reason or "Proxy" in matched_reason or "Tor" in matched_reason):
                            is_bypass_or_threat = True
                elif ev_type == "http":
                    http_obj = ev.get("http") or {}
                    host = http_obj.get("hostname", "")
                    if host:
                        matched_reason = match_sni_policy(host, pol)
                        matched_sni = host.lower().strip()
                        layer_label = "HTTP Host"
                elif ev_type == "flow":
                    app_proto = (ev.get("app_proto") or "").strip().lower()
                    flow_obj = ev.get("flow") or {}
                    total_bytes = int(flow_obj.get("bytes_toclient", 0) or 0) + int(flow_obj.get("bytes_toserver", 0) or 0)
                    if pol["block_vpn"] and app_proto in ("wireguard", "openvpn", "tor"):
                        matched_reason = "Category: VPN / Proxy"
                        matched_sni = f"{app_proto.upper()} on port {dst_port}"
                        layer_label = "Suricata Protocol (flow)"
                        is_bypass_or_threat = True
                    elif pol["block_piracy"] and app_proto in ("bittorrent-dht", "bittorrent"):
                        matched_reason = "Category: Piracy / P2P"
                        matched_sni = f"BitTorrent P2P on port {dst_port}"
                        layer_label = "Suricata Protocol (flow)"
                        is_bypass_or_threat = True
                    elif total_bytes > 0:
                        bytes_up = int(flow_obj.get("bytes_toserver", 0) or 0)
                        # Record per-app bandwidth (MB/GB) for Activity tab + active usage metering
                        _mapped_rec = ip_app_map.get(f"{src_ip}|{dst_ip}")
                        mapped_dom = ""
                        if isinstance(_mapped_rec, list) and len(_mapped_rec) == 2 and (now_ts - float(_mapped_rec[1] or 0)) <= 600:
                            mapped_dom = str(_mapped_rec[0] or "")
                        matched_svc_k = ""
                        if mapped_dom:
                            bw_bucket = app_bw.setdefault(pol["profile_name"], {})
                            bw_bucket[mapped_dom] = int(bw_bucket.get(mapped_dom, 0)) + total_bytes
                            if total_bytes >= 32768:
                                state.setdefault("suricata_app_last_seen", {}).setdefault(pol["profile_name"], {})[mapped_dom] = int(now_ts)
                            # Keep app_last_seen fresh for long-lived video/gaming streams (>50 KB)
                            if total_bytes >= 51200:
                                for svc_k, svc_meta in BUILTIN_SERVICES.items():
                                    if any(mapped_dom == sd or mapped_dom.endswith("." + sd) for sd in svc_meta.get("domains", [])):
                                        state.setdefault("app_last_seen", {}).setdefault(pol["uid"], {})[svc_k] = now_ts
                                        matched_svc_k = svc_k
                                        break
                        if behavioral_on:
                            dev_info = online_ip_to_dev.get(src_ip)
                            dev_lbl = dev_info[1] if dev_info else src_ip
                            # Behavioral Detector #1: Gaming / Video Activity Started (>=10 MB flow, 2h cooldown)
                            if total_bytes >= 10485760 and matched_svc_k in BEHAVIORAL_ACTIVITY_APPS:
                                act_key = f"act:{pol['uid']}:{matched_svc_k}"
                                if now_ts - float(webhook_rl.get(act_key, 0)) >= 7200:
                                    app_lbl = BEHAVIORAL_ACTIVITY_APPS[matched_svc_k]
                                    mb_val = round(total_bytes / 1048576.0, 1)
                                    append_activity_event(
                                        state,
                                        pol["profile_name"],
                                        f"Activity Started ({app_lbl})",
                                        f"{dev_lbl} started active {app_lbl} session ({mb_val} MB).",
                                        log_enabled
                                    )
                                    _maybe_push_suricata_alert(
                                        pol["profile_name"],
                                        f"Activity: {pol['profile_name']} - {app_lbl}",
                                        f"{dev_lbl} started an active {app_lbl} session ({mb_val} MB).",
                                        act_key,
                                        cooldown=7200,
                                        event_type="activity_started",
                                    )
                                    webhook_rl[act_key] = int(now_ts)
                            # Behavioral Detector #2: Abnormal External Upload (>=100 MB to non-cloud-backup dest, 1h cooldown)
                            if bytes_up >= 104857600:
                                is_trusted_up = bool(mapped_dom) and any(
                                    mapped_dom == tp or mapped_dom.endswith("." + tp) for tp in TRUSTED_UPLOAD_PARENTS
                                )
                                if not is_trusted_up:
                                    up_key = f"up:{src_ip}:{dst_ip}"
                                    if now_ts - float(webhook_rl.get(up_key, 0)) >= 3600:
                                        mb_up = round(bytes_up / 1048576.0, 1)
                                        dest_lbl = f"{mapped_dom} ({dst_ip})" if mapped_dom else dst_ip
                                        append_activity_event(
                                            state,
                                            pol["profile_name"],
                                            "High External Upload",
                                            f"{dev_lbl} ({src_ip}) uploaded {mb_up} MB to {dest_lbl}.",
                                            log_enabled
                                        )
                                        _maybe_push_suricata_alert(
                                            pol["profile_name"],
                                            f"High Upload Alert: {dev_lbl}",
                                            f"{dev_lbl} ({pol['profile_name']}) uploaded {mb_up} MB to {dest_lbl}.",
                                            up_key,
                                            cooldown=3600
                                        )
                                        webhook_rl[up_key] = int(now_ts)
                elif ev_type == "alert":
                    al_obj = ev.get("alert") or {}
                    sig = (al_obj.get("signature") or "").strip()
                    sig_l = sig.lower()
                    sev = int(al_obj.get("severity") or 3)
                    al_sni = ((ev.get("tls") or {}).get("sni") or (ev.get("quic") or {}).get("sni") or (ev.get("http") or {}).get("hostname") or "").strip()
                    if al_sni:
                        matched_reason = match_sni_policy(al_sni, pol)
                        if matched_reason:
                            matched_sni = al_sni.lower()
                            layer_label = "TLS/QUIC Alert SNI"
                    if not matched_reason and pol["block_vpn"] and any(k in sig_l for k in ("openvpn", "wireguard", "psiphon", "ultrasurf", "tor ", "socks", "shadowsocks", "v2ray", "vpn")):
                        matched_reason = "Category: VPN / Proxy"
                        matched_sni = sig[:70]
                        layer_label = "Suricata Protocol Alert"
                        is_bypass_or_threat = True
                    elif pol["block_piracy"] and any(k in sig_l for k in ("bittorrent", "torrent", "p2p")):
                        matched_reason = "Category: Piracy / P2P"
                        matched_sni = sig[:70]
                        layer_label = "Suricata Protocol Alert"
                        is_bypass_or_threat = True
                    elif sev <= 2 and not sig_l.startswith("kiddogate "):
                        # High-severity IDS threat alert (Malware / Phishing / Exploit / Coinminer) on a child device
                        dev_info = online_ip_to_dev.get(src_ip)
                        dev_lbl = dev_info[1] if dev_info else src_ip
                        _maybe_push_suricata_alert(
                            pol["profile_name"],
                            f"Security Alert: {pol['profile_name']}",
                            f"{dev_lbl} ({src_ip}) triggered Suricata Sev-{sev}: {sig[:90]}",
                            f"sev:{pol['uid']}:{sig[:32]}",
                            cooldown=600
                        )

                if not matched_reason and matched_sni and "." in matched_sni:
                    # Smart Zero-MITM Domain Classifier for brand-new/unlisted proxies, adult, gambling, unblocked games & AI
                    parts_c = matched_sni.split(".")
                    is_allowed_sni = any(".".join(parts_c[idx_p:]) in pol["allow_set"] for idx_p in range(len(parts_c) - 1))
                    if not is_allowed_sni:
                        s_cat, s_lbl, s_sev = classify_suspicious_domain(matched_sni)
                        if s_cat:
                            base_susp = ".".join(parts_c[-2:]) if len(parts_c) >= 2 else matched_sni
                            dev_info = online_ip_to_dev.get(src_ip)
                            dev_lbl = dev_info[1] if dev_info else src_ip
                            ts_s = datetime.datetime.now().strftime("%H:%M:%S")
                            if s_cat in pol["blocked_cats"]:
                                matched_reason = f"Smart Filter: {s_lbl}"
                                layer_label = f"{layer_label} (Smart Classifier)"
                                is_bypass_or_threat = True
                                if not any(x.get("profile") == pol["profile_name"] and x.get("domain") == base_susp for x in susp_log[:20]):
                                    susp_log.insert(0, {
                                        "timestamp": ts_s,
                                        "profile": pol["profile_name"],
                                        "device": dev_lbl,
                                        "domain": base_susp,
                                        "category": s_lbl,
                                        "action": "auto_blocked"
                                    })
                                    del susp_log[40:]
                            else:
                                if not any(x.get("profile") == pol["profile_name"] and x.get("domain") == base_susp for x in susp_log[:20]):
                                    susp_log.insert(0, {
                                        "timestamp": ts_s,
                                        "profile": pol["profile_name"],
                                        "device": dev_lbl,
                                        "domain": base_susp,
                                        "category": s_lbl,
                                        "action": "flagged"
                                    })
                                    del susp_log[40:]
                                    if s_sev == "high":
                                        _maybe_push_suricata_alert(
                                            pol["profile_name"],
                                            f"Suspicious Site: {pol['profile_name']}",
                                            f"{dev_lbl} visited {base_susp} ({s_lbl}) — review in KiddoGate Activity.",
                                            f"susp:{pol['uid']}:{base_susp}",
                                            cooldown=600,
                                            event_type="blocked_attempts",
                                        )

                if matched_reason:
                    prof_uid = pol["uid"]
                    prof_dyn = dyn_blocks.setdefault(prof_uid, {})
                    # Only pin dedicated bypass infrastructure (DoH / Apple Private Relay) into `<kg_dst_N>`.
                    # App/category/domain matches are enforced via per-flow state kill + Suricata IPS SNI drop
                    # so multi-tenant Google/Meta/AWS/Akamai/Fastly/ISP-cache IPs never collateral-block other apps.
                    is_bypass_ip_rule = ("private relay" in matched_reason.lower() or "doh" in matched_reason.lower())
                    skip_pf_table = not is_bypass_ip_rule
                    already_blocked = (
                        (dst_ip in prof_dyn and float(prof_dyn[dst_ip].get("expires", 0)) > now_ts)
                        if not skip_pf_table
                        else any(
                            str(_be.get("profile", "")).strip().lower() == (pol["profile_name"] or "").strip().lower()
                            and str(_be.get("sni", "")).strip().lower() == (matched_sni or "").strip().lower()
                            and (int(now_ts) - int(_be.get("ts", 0) or 0)) < 60
                            for _be in l7_blocks_log[:20]
                        )
                    )
                    if not skip_pf_table:
                        prof_dyn[dst_ip] = {
                            "expires": now_ts + 86400,
                            "reason": matched_reason,
                            "sni": matched_sni,
                            "layer": layer_label
                        }
                        ip_domain_map[dst_ip] = f"Suricata L7 • {matched_reason} ({matched_sni})"
                        # Immediately add destination IP to this profile's isolated <kg_dst_N> pf table
                        if pol["slot"] > 0:
                            subprocess.run(["/sbin/pfctl", "-t", f"kg_dst_{pol['slot']}", "-T", "add", dst_ip],
                                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    # Always terminate the live blocked flow state (safe even for shared CDN edge IPs)
                    if cfg["general"].get("kill_states_on_block", "1") == "1":
                        subprocess.run(["/sbin/pfctl", "-k", src_ip, "-k", dst_ip], check=False,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        subprocess.run(["/sbin/pfctl", "-k", dst_ip, "-k", src_ip], check=False,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if not already_blocked:
                        new_blocks_count += 1
                        ts_now_int = int(now_ts)
                        ts_str = datetime.datetime.now().strftime("%H:%M:%S")
                        dst_str = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
                        sni_l = (matched_sni or "").strip().lower()
                        prof_l = (pol["profile_name"] or "").strip().lower()
                        merged_idx = -1
                        for _bi, _be in enumerate(l7_blocks_log):
                            if (
                                str(_be.get("profile", "")).strip().lower() == prof_l
                                and str(_be.get("sni", "")).strip().lower() == sni_l
                                and (ts_now_int - int(_be.get("ts", 0) or 0)) < 43200
                            ):
                                merged_idx = _bi
                                break
                        if merged_idx >= 0:
                            existing_b = l7_blocks_log.pop(merged_idx)
                            existing_b["ts"] = ts_now_int
                            existing_b["timestamp"] = ts_str
                            existing_b["dst_ip"] = dst_str
                            existing_b["hits"] = int(existing_b.get("hits", 1) or 1) + 1
                            if matched_reason:
                                existing_b["reason"] = matched_reason
                            l7_blocks_log.insert(0, existing_b)
                        else:
                            l7_blocks_log.insert(0, {
                                "ts": ts_now_int,
                                "timestamp": ts_str,
                                "src_ip": src_ip,
                                "dst_ip": dst_str,
                                "profile": pol["profile_name"],
                                "layer": layer_label,
                                "sni": matched_sni,
                                "reason": matched_reason,
                                "hits": 1,
                                "url": f"https://{matched_sni}" if "." in matched_sni and " " not in matched_sni else ""
                            })
                        del l7_blocks_log[100:]
                        action_note = (
                            f"added to <kg_dst_{pol['slot']}> & killed state."
                            if not skip_pf_table
                            else "killed live flow state."
                        )
                        append_activity_event(
                            state,
                            pol["profile_name"],
                            f"Suricata L7 Block ({matched_reason})",
                            f"Detected {layer_label} '{matched_sni}' from {src_ip} -> {dst_ip}:{dst_port}; {action_note}",
                            log_enabled
                        )
                        if is_bypass_or_threat:
                            dev_info = online_ip_to_dev.get(src_ip)
                            dev_lbl = (dev_info[1] if dev_info else "") or load_hostname_cache().get(src_ip, "") or src_ip
                            _maybe_push_suricata_alert(
                                pol["profile_name"],
                                f"Bypass Blocked: {pol['profile_name']}",
                                f"{dev_lbl} attempted {matched_reason} ({matched_sni}) — auto-blocked.",
                                f"bypass:{pol['uid']}:{matched_reason}",
                                cooldown=300,
                                event_type="blocked_attempts",
                            )
                elif matched_sni and "." in matched_sni and not re.match(r"^\d+(\.\d+)+$", matched_sni):
                    # Record allowed Layer-7 TLS/QUIC SNI usage for Top Sites & Apps Today + Per-App Time Quotas + Bandwidth!
                    parts = matched_sni.split(".")
                    base_d = ".".join(parts[-2:]) if len(parts) >= 2 else matched_sni
                    p_bucket = app_usage.setdefault(pol["profile_name"], {})
                    p_bucket[base_d] = p_bucket.get(base_d, 0) + 1
                    ip_app_map[f"{src_ip}|{dst_ip}"] = [base_d, int(now_ts)]
                    if len(ip_app_map) > 500:
                        for k_old in list(ip_app_map.keys())[:100]:
                            ip_app_map.pop(k_old, None)
                    for svc_k, svc_meta in BUILTIN_SERVICES.items():
                        if any(matched_sni == sd or matched_sni.endswith("." + sd) for sd in svc_meta.get("domains", [])):
                            state.setdefault("app_last_seen", {}).setdefault(pol["uid"], {})[svc_k] = now_ts
                            break
        except Exception:
            pass

    # Evaluate LAN Port Scan / Lateral Sweep tracker (Behavioral Detector #3)
    if behavioral_on and lan_scan_tracker:
        for scan_src, targets in lan_scan_tracker.items():
            if len(targets) >= 25:
                scan_key = f"scan:{scan_src}"
                if now_ts - float(webhook_rl.get(scan_key, 0)) >= 1800:
                    dev_info = online_ip_to_dev.get(scan_src)
                    dev_lbl = dev_info[1] if dev_info else scan_src
                    p_lbl = dev_info[2] if dev_info else "Network Security"
                    append_activity_event(
                        state,
                        p_lbl,
                        "LAN Port Scan Detected",
                        f"{dev_lbl} ({scan_src}) probed {len(targets)} distinct LAN host/port targets.",
                        log_enabled
                    )
                    _maybe_push_suricata_alert(
                        p_lbl,
                        f"LAN Port Scan: {dev_lbl}",
                        f"{dev_lbl} ({scan_src}) probed {len(targets)} distinct LAN host/port targets.",
                        scan_key,
                        cooldown=1800
                    )
                    webhook_rl[scan_key] = int(now_ts)

    # Merge passive multicast discovery artifacts (mDNS rpMd/rpVr, SSDP uuid, WS-Discovery urn:uuid) into dev_fp_map
    with MULTICAST_LOCK:
        mcast_snapshot = {k: dict(v) for k, v in MULTICAST_ARTIFACTS.items()}
    for m_ip, m_art in mcast_snapshot.items():
        ent = dev_fp_map.setdefault(m_ip, {
            "os_family": "", "os_label": "", "ua_sig": "", "apps": [], "snis": [], "last_seen": 0
        })
        ent["last_seen"] = max(int(ent.get("last_seen", 0)), int(m_art.get("last_seen", 0)))
        if m_art.get("hw_model"):
            ent["hw_model"] = m_art["hw_model"]
            hm_l = m_art["hw_model"].lower()
            if not ent.get("os_family"):
                if any(k in hm_l for k in ("iphone", "ipad", "mac", "watch", "appletv")):
                    ent["os_family"] = "apple"
                    ent["os_label"] = f"Apple {m_art['hw_model']}"
        if m_art.get("os_build"):
            ent["os_build"] = m_art["os_build"]
        if m_art.get("uuids"):
            u_list = ent.setdefault("uuids", [])
            for u_id in m_art["uuids"]:
                if u_id not in u_list:
                    u_list.append(u_id)
            del u_list[:-8]

    # Persist behavioral L7 + Multicast + DHCP Option-55 fingerprints for currently-online managed devices (survives MAC rotation!)
    for d_ip, (d_uuid, d_name, p_name) in online_ip_to_dev.items():
        fp = dev_fp_map.get(d_ip)
        if fp and (fp.get("os_family") or fp.get("apps") or fp.get("uuids") or fp.get("hw_model") or fp.get("ja3s") or fp.get("ja4s")):
            prev_m = managed_fp_map.get(d_uuid, {})
            merged_apps = list(dict.fromkeys((prev_m.get("apps") or []) + (fp.get("apps") or [])))[-12:]
            merged_snis = list(dict.fromkeys((prev_m.get("snis") or []) + (fp.get("snis") or [])))[-25:]
            merged_uuids = list(dict.fromkeys((prev_m.get("uuids") or []) + (fp.get("uuids") or [])))[-8:]
            merged_ja3s = list(dict.fromkeys((prev_m.get("ja3s") or []) + (fp.get("ja3s") or [])))[-15:]
            merged_ja4s = list(dict.fromkeys((prev_m.get("ja4s") or []) + (fp.get("ja4s") or [])))[-15:]
            managed_fp_map[d_uuid] = {
                "os_family": fp.get("os_family") or prev_m.get("os_family", ""),
                "os_label": fp.get("os_label") or prev_m.get("os_label", ""),
                "ua_sig": fp.get("ua_sig") or prev_m.get("ua_sig", ""),
                "hw_model": fp.get("hw_model") or prev_m.get("hw_model", ""),
                "os_build": fp.get("os_build") or prev_m.get("os_build", ""),
                "dhcp_prl": fp.get("dhcp_prl") or prev_m.get("dhcp_prl", ""),
                "uuids": merged_uuids,
                "apps": merged_apps,
                "snis": merged_snis,
                "ja3s": merged_ja3s,
                "ja4s": merged_ja4s,
                "name": d_name,
                "profile_name": p_name,
                "last_seen": int(now_ts)
            }

    # Prune stale LAN fingerprints (>48h) and cap to 200 IPs
    cutoff_fp = int(now_ts) - 172800
    for stale_ip in [k for k, v in dev_fp_map.items() if int(v.get("last_seen", 0)) < cutoff_fp]:
        dev_fp_map.pop(stale_ip, None)
    if len(dev_fp_map) > 200:
        oldest = sorted(dev_fp_map.items(), key=lambda kv: int(kv[1].get("last_seen", 0)))[:-200]
        for k_old, _ in oldest:
            dev_fp_map.pop(k_old, None)

    return {"enabled": True, "detected": True, "eve_paths": eve_paths, "new_blocks": new_blocks_count}


SYNC_LOCK_PATH = "/var/run/kiddogate_sync.lock"


def check_high_priority_dns_block_pushes(cfg: Dict, evaluated: Dict[str, Dict], state: Dict) -> None:
    """Send rate-limited push alerts for high-priority DNS blocks (Adult, Gambling, VPN, Private Relay)."""
    has_push = bool((cfg["general"].get("webhook_url") or "").strip()) or cfg["general"].get("remote_relay_enabled") == "1"
    if not has_push or not os.path.exists("/var/unbound/data/unbound.duckdb"):
        return
    ip_to_prof: Dict[str, Tuple[str, str, Set[str]]] = {}
    for uid, prof in evaluated.items():
        if prof.get("effective_state") == "disabled":
            continue
        hi_cats = set(prof.get("effective_blocked_categories", [])) & {"adult", "gambling", "vpn", "dating", "piracy"}
        for ip in prof.get("device_ips", []):
            ip_to_prof[ip] = (uid, prof["name"], hi_cats)
    if not ip_to_prof:
        return
    now_ts = time.time()
    dns_rl = state.setdefault("push_dns_rl", {})
    try:
        import duckdb  # type: ignore
        con = duckdb.connect("/var/unbound/data/unbound.duckdb", read_only=True, config={"memory_limit": "32MB", "threads": 1})
        ips_list = list(ip_to_prof.keys())
        placeholders = ",".join("?" for _ in ips_list)
        rows = con.execute(
            f"SELECT client, domain FROM query WHERE rcode = 3 AND time >= ? AND client IN ({placeholders}) ORDER BY time DESC LIMIT 80",
            [int(now_ts) - 65] + ips_list,
        ).fetchall()
        con.close()
    except Exception:
        return
    private_relay_doms = {"mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com", "mask.apple-dns.net"}
    for c_ip, dom in rows:
        q = str(dom or "").lower().strip().rstrip(".")
        if not q or c_ip not in ip_to_prof:
            continue
        uid, p_name, hi_cats = ip_to_prof[c_ip]
        reason = ""
        if any(q == pr or q.endswith("." + pr) for pr in private_relay_doms):
            reason = "Apple Private Relay Bypass"
        else:
            for cat_k in hi_cats:
                cat_doms = BUILTIN_CATEGORIES.get(cat_k, [])
                if any(q == cd or q.endswith("." + cd) for cd in cat_doms):
                    reason = f"Category: {cat_k.title()}"
                    break
        if not reason:
            continue
        rl_key = f"{uid}:{reason}"
        if now_ts - float(dns_rl.get(rl_key, 0)) < 1800:
            continue
        dns_rl[rl_key] = int(now_ts)
        if len(dns_rl) > 100:
            for old_k, _ in sorted(dns_rl.items(), key=lambda kv: kv[1])[:-80]:
                dns_rl.pop(old_k, None)
        send_webhook_notification(
            f"Blocked Attempt: {p_name}",
            f"{p_name} tried to reach {q} ({reason}) — blocked by DNS.",
            sync_wait=False,
            event_type="blocked_attempts",
        )


SYNC_PENDING_PATH = "/var/run/kiddogate_sync_pending"


def _merge_sync_state_into_disk(initial_state: Dict, updated_state: Dict, disk_st: Dict) -> bool:
    """
    Merge only keys mutated by run_sync_cycle() into disk_st without calling disk_st.clear().
    Preserves concurrent external writes (CLI/PHP/portal) and detects hash invalidations.
    Returns True if a follow-up sync pass is needed (e.g. concurrent dns_hash/pf_rules_hash clear).
    """
    needs_resync = False
    special_keys = {
        "state_reset_epoch",
        "bonus_minutes",
        "temp_bypass_until",
        "temp_app_unlocks",
        "activity_events",
        "dns_hash",
        "pf_rules_hash",
    }

    for k, new_val in updated_state.items():
        if k in special_keys:
            continue
        if k not in initial_state or new_val != initial_state.get(k):
            disk_st[k] = new_val

    for k in list(initial_state.keys()):
        if k in special_keys:
            continue
        if k not in updated_state and disk_st.get(k) == initial_state.get(k):
            disk_st.pop(k, None)

    for k_merge in ("bonus_minutes", "temp_bypass_until"):
        sync_m = updated_state.get(k_merge)
        init_m = initial_state.get(k_merge)
        if sync_m != init_m and isinstance(sync_m, dict):
            disk_m = disk_st.get(k_merge)
            merged_m = dict(disk_m) if isinstance(disk_m, dict) else {}
            for mk, mv in sync_m.items():
                if mk not in merged_m or float(mv or 0) > float(merged_m.get(mk) or 0):
                    merged_m[mk] = mv
            disk_st[k_merge] = merged_m

    sync_u = updated_state.get("temp_app_unlocks")
    if sync_u != initial_state.get("temp_app_unlocks") and isinstance(sync_u, dict):
        disk_u = disk_st.get("temp_app_unlocks")
        merged_u: Dict = {}
        if isinstance(disk_u, dict):
            for p_k, app_m in disk_u.items():
                if isinstance(app_m, dict):
                    merged_u[p_k] = dict(app_m)
        for p_k, app_m in sync_u.items():
            if isinstance(app_m, dict):
                p_tgt = merged_u.setdefault(p_k, {})
                for a_k, a_exp in app_m.items():
                    if a_k not in p_tgt or float(a_exp or 0) > float(p_tgt.get(a_k) or 0):
                        p_tgt[a_k] = a_exp
        disk_st["temp_app_unlocks"] = merged_u

    sync_evs = updated_state.get("activity_events")
    if sync_evs != initial_state.get("activity_events") and isinstance(sync_evs, list):
        disk_evs = disk_st.get("activity_events") if isinstance(disk_st.get("activity_events"), list) else []
        seen_ev = set()
        merged_evs: List[Dict] = []
        for ev in list(sync_evs) + list(disk_evs):
            if not isinstance(ev, dict):
                continue
            ek = (ev.get("timestamp"), ev.get("profile"), ev.get("type"), ev.get("detail"))
            if ek not in seen_ev:
                seen_ev.add(ek)
                merged_evs.append(ev)
        merged_evs.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=True)
        disk_st["activity_events"] = merged_evs[:150]

    for hk in ("dns_hash", "pf_rules_hash"):
        init_h = initial_state.get(hk, "")
        disk_h = disk_st.get(hk, "")
        sync_h = updated_state.get(hk, "")
        if init_h and disk_h == "":
            disk_st[hk] = ""
            needs_resync = True
        elif hk not in initial_state or sync_h != init_h:
            disk_st[hk] = sync_h

    return needs_resync


def run_sync_cycle(elapsed_sec: int = 0, coalesce: bool = False) -> Dict:
    lock_fd = None
    try:
        lock_fd = open(SYNC_LOCK_PATH, "w")
        if coalesce:
            try:
                fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                try:
                    open(SYNC_PENDING_PATH, "w").close()
                except Exception:
                    pass
                # Double-check lock once after touching SYNC_PENDING_PATH to close the race window
                # where the active holder checked the pending flag right before releasing the lock.
                try:
                    fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    try:
                        lock_fd.close()
                    except Exception:
                        pass
                    return {
                        "status": "coalesced",
                        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "profiles": []
                    }
        else:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX)
    except Exception:
        lock_fd = None
    try:
        last_result: Dict = {}
        cur_elapsed = elapsed_sec
        for _pass in range(4):
            try:
                if os.path.exists(SYNC_PENDING_PATH):
                    os.remove(SYNC_PENDING_PATH)
            except Exception:
                pass
            cfg = load_config()
            state = load_state()
            initial_state = copy.deepcopy(state)
            evaluated = evaluate_profiles(cfg, state, elapsed_sec=cur_elapsed, allow_side_effects=True)
            ids_restart_conf = sync_suricata_opnsense_conf(cfg, state)
            ids_restart_rules = sync_suricata_rules(cfg, evaluated, state)
            if ids_restart_conf or ids_restart_rules:
                # Coalesce into AT MOST ONE Suricata restart so Netmap IPS never double-flaps LAN
                subprocess.run(["/usr/local/sbin/configctl", "ids", "restart"],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            process_suricata_eve(cfg, evaluated, state)
            if cur_elapsed > 0:
                check_high_priority_dns_block_pushes(cfg, evaluated, state)
            sync_pf_firewall(cfg, evaluated, state)
            sync_unbound_dns(cfg, evaluated, state)
            # Diff-merge only keys mutated by this sync pass under the cross-process state lock
            # so concurrent CLI/portal/PHP mutations are never clobbered.
            reset_interrupted = False
            needs_resync = False
            with state_transaction() as disk_st:
                if int(disk_st.get("state_reset_epoch", 0) or 0) != int(state.get("state_reset_epoch", 0) or 0):
                    # A concurrent reset/clear/relock happened while this sync pass was in flight;
                    # do not overwrite disk_st with our pre-reset snapshot — rerun a fresh pass instead.
                    reset_interrupted = True
                else:
                    needs_resync = _merge_sync_state_into_disk(initial_state, state, disk_st)
            if reset_interrupted or needs_resync:
                cur_elapsed = 0
                continue
            last_result = {
                "status": "running" if cfg["general"]["enabled"] == "1" else "disabled",
                "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "profiles": list(evaluated.values())
            }
            if not os.path.exists(SYNC_PENDING_PATH):
                break
            cur_elapsed = 0
        return last_result
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
                lock_fd.close()
            except Exception:
                pass


def _trigger_async_sync() -> None:
    """Kick off a detached --sync-once so interactive RPC/CLI actions return in <200ms
    instead of blocking mobile LAN callers past their 6s timeout on Unbound/Suricata sync."""
    try:
        subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--sync-once"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except Exception:
        pass


def adjust_quota(profile_uuid: str, reset: int, bonus_minutes: int) -> Dict:
    with state_transaction() as state:
        if reset:
            state.setdefault("quota_usage_seconds", {})[profile_uuid] = 0
            state.setdefault("app_quota_usage_seconds", {})[profile_uuid] = {}
            state.setdefault("bonus_minutes", {})[profile_uuid] = 0
            state.setdefault("temp_bypass_until", {}).pop(profile_uuid, None)
            state["state_reset_epoch"] = int(state.get("state_reset_epoch", 0) or 0) + 1
        if bonus_minutes != 0:
            curr_bonus = int(state.setdefault("bonus_minutes", {}).get(profile_uuid, 0))
            state["bonus_minutes"][profile_uuid] = max(0, curr_bonus + bonus_minutes)
            if bonus_minutes < 0:
                state["state_reset_epoch"] = int(state.get("state_reset_epoch", 0) or 0) + 1
            if bonus_minutes > 0:
                last_st = str(state.get("last_effective_state", {}).get(profile_uuid, "")).lower()
                bypass_map = state.setdefault("temp_bypass_until", {})
                now_ts = time.time()
                cur_bypass = float(bypass_map.get(profile_uuid, 0) or 0)
                if last_st in ("bedtime", "paused") or cur_bypass > now_ts:
                    base_ts = cur_bypass if cur_bypass > now_ts else now_ts
                    bypass_map[profile_uuid] = base_ts + (bonus_minutes * 60)
        used_out = state["quota_usage_seconds"].get(profile_uuid, 0)
        bonus_out = state["bonus_minutes"].get(profile_uuid, 0)
    _trigger_async_sync()
    return {
        "result": "ok",
        "uuid": profile_uuid,
        "used_seconds": used_out,
        "bonus_minutes": bonus_out
    }


def unlock_app(profile_uuid: str, app_id: str, duration_minutes: int) -> Dict:
    """Temporarily unlock a blocked app for a child profile for `duration_minutes` (0 = relock immediately)."""
    app_l = (app_id or "").strip().lower()
    if not profile_uuid or not app_l:
        return {"result": "failed"}
    with state_transaction() as state:
        unlocks = state.setdefault("temp_app_unlocks", {}).setdefault(profile_uuid, {})
        if duration_minutes > 0:
            exp_ts = time.time() + (duration_minutes * 60)
            unlocks[app_l] = exp_ts
            until_str = datetime.datetime.fromtimestamp(exp_ts).strftime("%H:%M")
            append_activity_event(state, profile_uuid[:8], "App Reward Pass", f"Temporarily unlocked '{app_l}' for {duration_minutes} min (until {until_str})")
        else:
            unlocks.pop(app_l, None)
            until_str = ""
            state["state_reset_epoch"] = int(state.get("state_reset_epoch", 0) or 0) + 1
            append_activity_event(state, profile_uuid[:8], "App Relocked", f"Ended temporary unlock for '{app_l}'")
        state["dns_hash"] = ""
    _trigger_async_sync()
    return {"result": "ok", "uuid": profile_uuid, "app": app_l, "until": until_str}


TRUSTED_DEVICES_PATH = "/var/db/kiddogate_trusted.json"


def load_trusted_devices(state: Dict = None) -> Tuple[Set[str], Set[str]]:
    """Load (trusted_macs, trusted_hostnames) from dedicated file (+ migrate any legacy state['trusted_macs'])."""
    macs: Set[str] = set()
    hosts: Set[str] = set()
    if state:
        for m in state.get("trusted_macs", []):
            if m:
                macs.add(str(m).strip().lower())
    if os.path.exists(TRUSTED_DEVICES_PATH):
        try:
            with open(TRUSTED_DEVICES_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for m in data.get("macs", []):
                    if m:
                        macs.add(str(m).strip().lower())
                for h in data.get("hostnames", []):
                    if h:
                        hosts.add(str(h).strip().lower())
        except Exception:
            pass
    return macs, hosts


def save_trusted_devices(macs: Set[str], hosts: Set[str]) -> None:
    try:
        tdir = os.path.dirname(TRUSTED_DEVICES_PATH) or "/var/db"
        os.makedirs(tdir, exist_ok=True)
        fd, tmp_p = tempfile.mkstemp(prefix=".pc_trust_", suffix=".tmp", dir=tdir)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"macs": sorted(macs)[-300:], "hostnames": sorted(hosts)[-150:]}, f, indent=2)
        os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, TRUSTED_DEVICES_PATH)
    except Exception as exc:
        log_info(f"Failed saving trusted devices file: {exc}")


def trust_device_mac(mac_arg: str) -> Dict:
    """
    Persist a trusted MAC address (or '__ALL__' current unknown ARP MACs) into /var/db/kiddogate_trusted.json
    so daemon ticks can never overwrite it. Also remembers non-generic DHCP hostnames (e.g. 'Watch') so
    Apple Watch / rotating-MAC trusted devices stay dismissed across MAC rotations without silencing generic 'iPhone'/'Android'.
    """
    state = load_state()
    dhcp_by_mac, _ = get_live_dhcp_hostnames()
    mac_c = (mac_arg or "").strip().lower()
    macs_to_add: List[str] = []

    if mac_c == "__all__":
        cfg = load_config()
        configured_macs = set()
        for dev in cfg.get("devices", {}).values():
            if dev.get("mac_address"):
                configured_macs.add(dev["mac_address"].lower())
            for hm in dev.get("mac_history", []):
                configured_macs.add(hm.lower())
        for m in get_arp_mac_to_ip().keys():
            if m.lower() not in configured_macs:
                macs_to_add.append(m)
    elif mac_c:
        macs_to_add.append(mac_c)

    tdir = os.path.dirname(TRUSTED_DEVICES_PATH) or "/var/db"
    os.makedirs(tdir, exist_ok=True)
    lock_path = TRUSTED_DEVICES_PATH + ".lock"
    with open(lock_path, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            trusted_macs, trusted_hosts = load_trusted_devices(state)
            for m_val in macs_to_add:
                m_l = m_val.strip().lower()
                if not m_l:
                    continue
                trusted_macs.add(m_l)
                dh = (dhcp_by_mac.get(m_l) or "").strip()
                if dh and not is_generic_device_hostname(dh):
                    trusted_hosts.add(dh.lower())
            save_trusted_devices(trusted_macs, trusted_hosts)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    return {"result": "ok", "trusted_count": len(trusted_macs), "trusted_hostnames": len(trusted_hosts)}


def _get_router_own_ips_and_macs() -> Tuple[Set[str], Set[str]]:
    """Return OPNsense's own interface IPv4 and MAC addresses so the router never flags itself as unknown."""
    own_ips: Set[str] = set(get_opnsense_local_interface_ips())
    own_macs: Set[str] = set()
    try:
        out = subprocess.check_output(["/sbin/ifconfig", "-a"], text=True, stderr=subprocess.DEVNULL)
        for m_ip in re.finditer(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\b", out):
            own_ips.add(m_ip.group(1))
        for m_mac in re.finditer(r"\bether\s+([0-9a-fA-F:]{17})\b", out):
            own_macs.add(m_mac.group(1).lower())
    except Exception:
        pass
    return own_ips, own_macs


def build_unknown_device_alerts(cfg: Dict, state: Dict) -> List[Dict]:
    """
    Fast (<5ms) list of online unconfigured, untrusted LAN devices enriched with Suricata L7 fingerprints
    and suspected rotated-MAC matches against offline managed devices.
    """
    arp_map = get_arp_mac_to_ip()
    if not arp_map:
        return []
    own_ips, own_macs = _get_router_own_ips_and_macs()
    dhcp_by_mac, dhcp_by_ip = get_live_dhcp_hostnames()
    cached_names = load_hostname_cache()
    trusted_macs, trusted_hosts = load_trusted_devices(state)
    l7_dev_fp = state.get("suricata_device_fp", {})
    managed_fp_map = state.get("managed_device_fp", {})

    configured_macs: Set[str] = set()
    configured_ip_only: Set[str] = set()
    online_macs_now = {m.lower() for m in arp_map.keys()}
    offline_managed: List[Tuple[str, Dict, Dict]] = []
    profs_map = cfg.get("profiles", {})

    for dev_uid, d in cfg.get("devices", {}).items():
        d_macs = []
        if d.get("mac_address"):
            m_l = d["mac_address"].lower()
            configured_macs.add(m_l)
            d_macs.append(m_l)
        for hm in d.get("mac_history", []):
            hm_l = hm.lower()
            configured_macs.add(hm_l)
            d_macs.append(hm_l)
        if not d_macs and d.get("ip_address"):
            configured_ip_only.add(d["ip_address"])
        if d.get("enabled") == "1" and d_macs and not any(m in online_macs_now for m in d_macs):
            mfp = managed_fp_map.get(dev_uid)
            if mfp and mfp.get("os_family"):
                offline_managed.append((dev_uid, d, mfp))

    alerts: List[Dict] = []
    try:
        import netaddr  # type: ignore
    except Exception:
        netaddr = None

    def fast_vendor(m_str: str) -> str:
        if is_randomized_mac(m_str):
            return "Randomized / Virtual MAC"
        if netaddr is not None and m_str:
            try:
                return netaddr.EUI(m_str).oui.registration().org
            except Exception:
                pass
        return ""

    for mac, ip in arp_map.items():
        mac_l = mac.lower()
        if mac_l in own_macs or ip in own_ips:
            continue
        if mac_l in configured_macs or ip in configured_ip_only or mac_l in trusted_macs:
            continue
        is_rand = is_randomized_mac(mac_l)
        dhcp_h = dhcp_by_mac.get(mac_l) or ""
        if dhcp_h and not is_generic_device_hostname(dhcp_h) and dhcp_h.lower() in trusted_hosts:
            continue
        host = dhcp_h or cached_names.get(mac_l) or (dhcp_by_ip.get(ip) if not is_rand else "") or ""
        vendor = fast_vendor(mac_l)
        l7_info = l7_dev_fp.get(ip) or {}
        l7_label = l7_info.get("hw_model") or l7_info.get("os_label", "")
        if l7_info.get("hw_model") and l7_info.get("os_family") == "apple" and not l7_label.lower().startswith("apple"):
            l7_label = "Apple " + l7_label
        l7_apps = l7_info.get("apps", [])
        os_fp = ""
        l7_det = False
        if l7_label or l7_apps:
            base_l7 = l7_label or vendor or "Network Device"
            if "amazon" in vendor.lower() and base_l7.startswith("Android"):
                base_l7 = "Fire OS / " + base_l7
            os_fp = f"{base_l7} [{'/'.join(l7_apps[:3])}]" if l7_apps else base_l7
            l7_det = True
        if not host:
            host = f"{l7_label} (.{ip.split('.')[-1]})" if l7_label else (f"Private Wi-Fi Device (.{ip.split('.')[-1]})" if is_rand else f"Device-{ip.split('.')[-1]}")

        suspected_relink = None
        if is_rand and offline_managed:
            suspected_relink = score_rotated_mac_match(
                mac_l, l7_info, offline_managed, profs_map, state, time.time()
            )

        alerts.append({
            "ip_address": ip,
            "mac_address": mac_l,
            "hostname": host,
            "vendor": vendor,
            "os_fingerprint": os_fp,
            "l7_detected": l7_det,
            "is_randomized": is_rand,
            "suspected_relink": suspected_relink
        })

    alerts.sort(key=lambda a: (0 if a["suspected_relink"] else (1 if a["is_randomized"] else 2), a["ip_address"]))
    return alerts[:12]


def relink_rotated_device(dev_uuid: str, new_mac: str, new_ip: str) -> Dict:
    """Relink a rotated randomized-MAC device to an existing managed device UUID, preserving its old MAC in mac_history."""
    if not re.match(r"^[0-9a-f-]{36}\Z", str(dev_uuid or "").strip(), re.IGNORECASE):
        return {"result": "failed", "reason": "invalid device uuid"}
    new_mac_c = str(new_mac or "").strip().lower()
    new_ip_c = str(new_ip or "").strip()
    if not re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}\Z", new_mac_c):
        return {"result": "failed", "reason": "invalid mac address"}
    try:
        ipaddress.IPv4Address(new_ip_c)
    except Exception:
        return {"result": "failed", "reason": "invalid ipv4 address"}
    cfg = load_config()
    dev = cfg.get("devices", {}).get(dev_uuid)
    if not dev:
        return {"result": "failed", "reason": "device not found"}
    old_mac = (dev.get("mac_address") or "").strip().lower()
    heal_device_mac_in_xml(
        dev_uuid,
        new_mac_c,
        new_ip_c,
        old_mac,
        dev.get("tracked_hostname", ""),
        dev.get("dhcp_reservation") == "1",
        dev.get("name", "Device")
    )
    with state_transaction() as state:
        append_activity_event(
            state,
            dev.get("name", "Device"),
            "Relinked Rotated MAC (Suricata L7)",
            f"Relinked {dev.get('name', 'Device')} from {old_mac} -> {new_mac_c} ({new_ip_c})",
            True
        )
        state["pf_rules_hash"] = ""
        state["dns_hash"] = ""
    _trigger_async_sync()
    return {"result": "ok", "uuid": dev_uuid, "mac": new_mac_c, "ip": new_ip_c}


def clear_logs_and_counters() -> Dict:
    """Zero all Parental Control pf table packet/byte counters and clear the plugin activity event log."""
    all_tables = ["kiddogate_blocked", "kg_quarantine", "kg_divert_devs", "kg_app_devs", "kg_app_dsts", "kg_managed_devs", "kg_dns_rdr", "kg_local_ips", "kg_private_nets", "kg_ipv6_devs"]
    for s_idx in range(1, 13):
        all_tables.extend([f"kg_src_{s_idx}", f"kg_dst_{s_idx}"])
    for tbl in all_tables:
        subprocess.run(["/sbin/pfctl", "-t", tbl, "-T", "zero"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with state_transaction() as state:
        state["activity_events"] = []
        state["suricata_l7_blocks"] = []
        state["suspicious_domains"] = []
        state["suricata_dynamic_blocks"] = {}
        state["quota_usage_seconds"] = {}
        state["device_usage_seconds"] = {}
        state["hourly_usage_seconds"] = {}
        state["app_active_seconds"] = {}
        state["suricata_app_last_seen"] = {}
        state["suricata_app_bandwidth"] = {}
        state["suricata_app_usage"] = {}
        state["app_quota_usage_seconds"] = {}
        state["pf_rules_hash"] = ""
        state["state_reset_epoch"] = int(state.get("state_reset_epoch", 0) or 0) + 1
    # Reload anchor rules in background so anchor packet counters also reset cleanly to 0
    _trigger_async_sync()
    return {"result": "ok"}


def register_dhcp_reservation(ip_str: str, mac_str: str, name_str: str) -> Dict:
    """
    Create or update a DHCPv4 static lease reservation in OPNsense's /conf/config.xml
    for the target device IP, MAC, and Hostname across:
    1. ISC DHCPv4 (`<dhcpd><lan><staticmap>...</staticmap></lan></dhcpd>`)
    2. Kea DHCPv4 (`<OPNsense><Kea><dhcp4><reservations><reservation>...`)
    3. Dnsmasq DHCP (`<dnsmasq><hosts>...</hosts></dnsmasq>`)
    Automatically detects which OPNsense interface subnet (e.g. `lan`, `opt1`) owns `ip_str`,
    and reloads the active DHCP service cleanly.
    """
    mac_clean = mac_str.strip().lower()
    ip_clean = ip_str.strip()
    # Never create static DHCP reservations for randomized / rotating Private Wi-Fi MACs
    # (they become orphaned when the MAC rotates, and ARP/L7 tracking already follows IP changes automatically!)
    if mac_clean and is_randomized_mac(mac_clean):
        return {"result": "skipped", "reason": "randomized MAC (tracked dynamically via ARP)"}
    # Sanitize hostname for RFC-952 / OPNsense DHCP hostname validation (alphanumeric + hyphen)
    safe_host = re.sub(r"[^a-zA-Z0-9\-]", "-", name_str.strip()).strip("-")
    if not safe_host or safe_host.isdigit():
        safe_host = f"device-{ip_clean.split('.')[-1]}"
    safe_host = safe_host[:63]

    if not os.path.exists(CONFIG_XML_PATH):
        return {"result": "failed", "reason": "config.xml not found"}

    try:
        target_ip = ipaddress.ip_address(ip_clean)
    except ValueError:
        return {"result": "failed", "reason": "invalid IPv4 address"}

    try:
        tree = ET.parse(CONFIG_XML_PATH)
        root = tree.getroot()
        changed_services: Set[str] = set()

        # 1. Determine which OPNsense interface (lan, opt1, etc.) subnet contains target_ip
        matched_iface = "lan"
        interfaces_node = root.find("interfaces")
        if interfaces_node is not None:
            for iface_el in interfaces_node:
                ipaddr_text = (iface_el.findtext("ipaddr") or "").strip()
                subnet_text = (iface_el.findtext("subnet") or "").strip()
                if ipaddr_text and subnet_text and re.match(r"^\d+\.\d+\.\d+\.\d+$", ipaddr_text):
                    try:
                        net = ipaddress.ip_network(f"{ipaddr_text}/{subnet_text}", strict=False)
                        if target_ip in net:
                            matched_iface = iface_el.tag
                            break
                    except Exception:
                        pass

        # 2. Check / Update Kea DHCPv4 if Kea is enabled or has subnets configured
        kea_dhcp4 = root.find("./OPNsense/Kea/dhcp4")
        kea_enabled = kea_dhcp4 is not None and (kea_dhcp4.findtext("./general/enabled") or "0").strip() == "1"
        if kea_dhcp4 is not None and kea_enabled:
            matched_subnet_uuid = ""
            for sub_el in kea_dhcp4.findall("./subnets/subnet4"):
                sub_cidr = (sub_el.findtext("subnet") or "").strip()
                if sub_cidr:
                    try:
                        if target_ip in ipaddress.ip_network(sub_cidr, strict=False):
                            matched_subnet_uuid = sub_el.attrib.get("uuid", "")
                            break
                    except Exception:
                        pass
            if matched_subnet_uuid:
                res_container = kea_dhcp4.find("reservations")
                if res_container is None:
                    res_container = ET.SubElement(kea_dhcp4, "reservations")
                existing_res = None
                for res_el in res_container.findall("reservation"):
                    r_mac = (res_el.findtext("hw_address") or "").strip().lower()
                    r_ip = (res_el.findtext("ip_address") or "").strip()
                    if r_mac == mac_clean or r_ip == ip_clean:
                        existing_res = res_el
                        break
                if existing_res is None:
                    existing_res = ET.SubElement(res_container, "reservation", {"uuid": str(uuid_lib.uuid4())})
                for tag_name, tag_val in (
                    ("subnet", matched_subnet_uuid),
                    ("ip_address", ip_clean),
                    ("hw_address", mac_clean),
                    ("hostname", safe_host),
                    ("description", f"Parental Control ({name_str.strip()})")
                ):
                    el = existing_res.find(tag_name)
                    if el is None:
                        el = ET.SubElement(existing_res, tag_name)
                    el.text = tag_val
                changed_services.add("kea")

        # 3. Check / Update ISC DHCPv4 (`<dhcpd><matched_iface><staticmap>`)
        dhcpd_node = root.find("dhcpd")
        if dhcpd_node is not None:
            iface_dhcp = dhcpd_node.find(matched_iface)
            if iface_dhcp is None:
                iface_dhcp = ET.SubElement(dhcpd_node, matched_iface)
            existing_sm = None
            for sm in iface_dhcp.findall("staticmap"):
                sm_mac = (sm.findtext("mac") or "").strip().lower()
                sm_ip = (sm.findtext("ipaddr") or "").strip()
                if sm_mac == mac_clean or sm_ip == ip_clean:
                    existing_sm = sm
                    break
            if existing_sm is None:
                existing_sm = ET.SubElement(iface_dhcp, "staticmap")
            for tag_name, tag_val in (
                ("mac", mac_clean),
                ("ipaddr", ip_clean),
                ("hostname", safe_host),
                ("descr", f"Parental Control ({name_str.strip()})")
            ):
                el = existing_sm.find(tag_name)
                if el is None:
                    el = ET.SubElement(existing_sm, tag_name)
                el.text = tag_val
            changed_services.add("dhcpd")

        # 4. Also check Dnsmasq if Dnsmasq DHCP is enabled
        dnsmasq_node = root.find("dnsmasq")
        if dnsmasq_node is not None and (dnsmasq_node.findtext("enable") or "0").strip() == "1":
            existing_host = None
            for h_el in dnsmasq_node.findall("hosts"):
                h_mac = (h_el.findtext("hwaddr") or "").strip().lower()
                h_ip = (h_el.findtext("ip") or "").strip()
                if h_mac == mac_clean or h_ip == ip_clean:
                    existing_host = h_el
                    break
            if existing_host is None:
                existing_host = ET.SubElement(dnsmasq_node, "hosts", {"uuid": str(uuid_lib.uuid4())})
            for tag_name, tag_val in (
                ("host", safe_host),
                ("ip", ip_clean),
                ("hwaddr", mac_clean),
                ("descr", f"Parental Control ({name_str.strip()})")
            ):
                el = existing_host.find(tag_name)
                if el is None:
                    el = ET.SubElement(existing_host, tag_name)
                el.text = tag_val
            changed_services.add("dnsmasq")

        if changed_services:
            tree.write(CONFIG_XML_PATH, encoding="utf-8", xml_declaration=True)
            # Reload active DHCP / DNS services so the static reservation takes effect immediately
            if "kea" in changed_services:
                subprocess.run(["/usr/local/sbin/configctl", "kea", "restart"], check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if "dhcpd" in changed_services:
                subprocess.run(["/usr/local/sbin/pluginctl", "-s", "dhcpd", "restart"], check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if "dnsmasq" in changed_services:
                subprocess.run(["/usr/local/sbin/pluginctl", "-s", "dnsmasq", "restart"], check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["/usr/local/sbin/configctl", "unbound", "reload"], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            log_info(f"Registered DHCP static reservation for {name_str} ({ip_clean} -> {mac_clean}) on {matched_iface}")

        return {
            "result": "ok",
            "interface": matched_iface,
            "ip_address": ip_clean,
            "mac_address": mac_clean,
            "hostname": safe_host,
            "services": list(changed_services)
        }
    except Exception as exc:
        log_info(f"Failed registering DHCP reservation: {exc}")
        return {"result": "failed", "reason": str(exc)}


def send_webhook_notification(title: str, message: str, sync_wait: bool = False, event_type: str = "security_alerts") -> Dict:
    """
    Send an optional HTTPS webhook notification (ntfy.sh, Discord, Slack, or generic JSON)
    and/or encrypted push notification to paired native mobile apps.
    SSRF-guarded via is_safe_public_https_url(); runs asynchronously by default so enforcement never blocks.
    """
    cfg = load_config()
    if cfg["general"].get("remote_relay_enabled") == "1":
        try:
            from kiddogate.relay import send_encrypted_push_to_paired_phones
            send_encrypted_push_to_paired_phones(
                title=title,
                body=message,
                event_type=event_type,
                relay_ws_url=cfg["general"].get("remote_relay_url", ""),
                sync_wait=False,
            )
        except Exception:
            pass
    url = str(cfg["general"].get("webhook_url", "") or "").strip()
    if not url:
        return {"result": "skipped", "reason": "No webhook_url configured"}
    if not is_safe_public_https_url(url):
        return {"result": "rejected", "reason": "webhook_url must be a public https:// URL"}

    clean_title = re.sub(r"[\r\n]+", " ", str(title or "KiddoGate Alert").strip())[:100]
    clean_msg = re.sub(r"[\r]+", "", str(message or "").strip())[:500]

    def _do_post() -> Dict:
        try:
            url_l = url.lower()
            headers = {"User-Agent": "KiddoGate-Notify/3.0"}
            if "discord.com/api/webhooks" in url_l or "discordapp.com/api/webhooks" in url_l:
                body = json.dumps({"content": f"**{clean_title}**\n{clean_msg}"}).encode("utf-8")
                headers["Content-Type"] = "application/json"
            elif "ntfy.sh/" in url_l or "/ntfy/" in url_l:
                body = clean_msg.encode("utf-8")
                headers["Title"] = clean_title.encode("ascii", errors="ignore").decode("ascii") or "KiddoGate"
                headers["Tags"] = "shield"
            else:
                body = json.dumps({
                    "title": clean_title,
                    "message": clean_msg,
                    "text": f"*{clean_title}*\n{clean_msg}"
                }).encode("utf-8")
                headers["Content-Type"] = "application/json"

            class _SafeWhRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                    if not is_safe_public_https_url(newurl):
                        return None
                    return super().redirect_request(req, fp, code, msg, hdrs, newurl)

            opener = urllib.request.build_opener(_SafeWhRedirect())
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            with opener.open(req, timeout=6.0) as resp:
                return {"result": "ok", "http_code": int(getattr(resp, "status", 200))}
        except Exception as exc:
            log_info(f"Webhook notification failed: {exc}")
            return {"result": "failed", "reason": str(exc)}

    if sync_wait:
        return _do_post()
    threading.Thread(target=_do_post, name="fs-webhook", daemon=True).start()
    return {"result": "queued"}


# Wire runtime hooks into kiddogate.portal (Block Page, Captive-Portal, iOS WebClip, Access Requests)
def _init_portal_hooks() -> None:
    configure_portal({
        "log_info": log_info,
        "load_config": load_config,
        "load_state": load_state,
        "save_state": save_state,
        "state_transaction": state_transaction,
        "evaluate_profiles": evaluate_profiles,
        "append_activity_event": append_activity_event,
        "clear_expired_pause_in_xml": clear_expired_pause_in_xml,
        "run_sync_cycle": run_sync_cycle,
        "trigger_async_sync": _trigger_async_sync,
        "get_primary_lan_ipv4": get_primary_lan_ipv4,
        "send_webhook": send_webhook_notification
    })

_init_portal_hooks()


def run_daemon(pidfile: str) -> None:
    # Fork into background daemon
    if os.fork() > 0:
        sys.exit(0)
    os.setsid()
    if os.fork() > 0:
        sys.exit(0)

    os.makedirs(os.path.dirname(pidfile), exist_ok=True)
    with open(pidfile, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))

    running = True

    def handle_sig(signum, frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    log_info("OPNsense Parental Control daemon started.")
    mcast_stop = threading.Event()
    start_passive_multicast_listener(mcast_stop)
    start_block_portal_server(mcast_stop)

    # Start optional Zero-Knowledge E2EE Remote Access relay thread (OFF by default)
    try:
        from kiddogate.relay import RelayClientThread, register_fast_bootstrap_hook

        def _fast_bootstrap(include_activity=False):
            cfg_f = load_config()
            st_f = load_state()
            ev_f = evaluate_profiles(cfg_f, st_f, elapsed_sec=0)
            try:
                unk_f = build_unknown_device_alerts(cfg_f, st_f)
            except Exception:
                unk_f = []
            prof_cfg_list = []
            prof_name_by_uid = {}
            for p_uid, p_obj in cfg_f.get("profiles", {}).items():
                prof_name_by_uid[p_uid] = p_obj.get("name", "")
                prof_cfg_list.append({
                    "uuid": p_uid,
                    "enabled": p_obj.get("enabled", "1"),
                    "name": p_obj.get("name", ""),
                    "paused": p_obj.get("paused", "0"),
                    "paused_until": p_obj.get("paused_until", ""),
                    "homework_mode": p_obj.get("homework_mode", "0"),
                    "homework_until": p_obj.get("homework_until", ""),
                    "daily_quota_minutes": safe_int(p_obj.get("daily_quota_minutes", 0)),
                    "weekend_quota_minutes": safe_int(p_obj.get("weekend_quota_minutes", 0)),
                    "app_quotas": p_obj.get("app_quotas", ""),
                    "safesearch": p_obj.get("safesearch", "1"),
                    "block_private_relay": p_obj.get("block_private_relay", "1"),
                    "blocked_categories": p_obj.get("blocked_categories", []),
                    "blocked_services": p_obj.get("blocked_services", []),
                    "custom_blocked_domains": p_obj.get("custom_blocked_domains", []),
                    "custom_allowed_domains": p_obj.get("custom_allowed_domains", []),
                })
            dev_list = []
            for d_uid, d_obj in cfg_f.get("devices", {}).items():
                p_u = d_obj.get("profile", "")
                dev_list.append({
                    "uuid": d_uid,
                    "enabled": d_obj.get("enabled", "1"),
                    "name": d_obj.get("name", ""),
                    "profile_uuid": p_u,
                    "profile_name": prof_name_by_uid.get(p_u, "Unassigned"),
                    "ip_address": d_obj.get("ip_address", ""),
                    "mac_address": d_obj.get("mac_address", ""),
                    "tracked_hostname": d_obj.get("tracked_hostname", ""),
                    "count_screen_time": d_obj.get("count_screen_time", "1"),
                })
            sched_list = []
            for s_uid, s_obj in cfg_f.get("schedules", {}).items():
                p_u = s_obj.get("profile", "")
                sched_list.append({
                    "uuid": s_uid,
                    "enabled": s_obj.get("enabled", "1"),
                    "name": s_obj.get("name", ""),
                    "profile_uuid": p_u,
                    "profile_name": prof_name_by_uid.get(p_u, "Unassigned"),
                    "mode": s_obj.get("mode", "block"),
                    "days": s_obj.get("days", []),
                    "start_time": s_obj.get("start_time", ""),
                    "end_time": s_obj.get("end_time", ""),
                    "start_date": s_obj.get("start_date", ""),
                    "end_date": s_obj.get("end_date", ""),
                })
            act_payload = None
            if include_activity:
                try:
                    act_payload = get_activity_logs_payload()
                except Exception:
                    act_payload = {"events": [], "history": [], "dates": []}
            return {
                "result": "ok",
                "platform": "opnsense",
                "api_version": "3.3",
                "live": {
                    "status": "running" if cfg_f["general"].get("enabled") == "1" else "disabled",
                    "profiles": list(ev_f.values()),
                    "unknown_devices": unk_f,
                    "access_requests": get_pending_access_requests(),
                },
                "profiles_config": prof_cfg_list,
                "devices": dev_list,
                "schedules": sched_list,
                "general": cfg_f.get("general", {}),
                "activity": act_payload,
            }

        register_fast_bootstrap_hook(_fast_bootstrap)

        def _get_relay_cfg():
            c = load_config()
            g = c.get("general", {})
            return (
                g.get("enabled") == "1" and g.get("remote_relay_enabled") == "1",
                g.get("remote_relay_url", "wss://relay.kiddogate.com/v1/router/ws"),
            )

        relay_thread = RelayClientThread(_get_relay_cfg, mcast_stop)
        relay_thread.start()
    except Exception as exc:
        log_info(f"Optional E2EE relay client unavailable: {exc}")

    last_tick = time.time()

    while running:
        now_ts = time.time()
        elapsed = max(0, int(now_ts - last_tick))
        last_tick = now_ts

        try:
            run_sync_cycle(elapsed_sec=elapsed)
            cfg = load_config()
            interval = int(cfg["general"].get("check_interval", 30))
        except Exception as exc:
            log_info(f"Error in daemon loop: {exc}")
            interval = 30

        for _ in range(interval):
            if not running:
                break
            time.sleep(1)

    mcast_stop.set()
    try:
        if os.path.exists(pidfile):
            os.remove(pidfile)
    except Exception:
        pass
    log_info("OPNsense Parental Control daemon stopped.")


def get_activity_logs_payload() -> Dict:
    """Return recent activity events, 7-day screen-time history per profile, and BGP ASN cache status."""
    cfg = load_config()
    state = load_state()
    evaluated = evaluate_profiles(cfg, state, elapsed_sec=0)

    # Build 7-day history table (including today's live usage)
    today_str = datetime.date.today().isoformat()
    hist_raw = dict(state.get("history_7d", {}))
    today_map = {}
    for uid, prof in evaluated.items():
        today_map[uid] = prof.get("used_minutes", 0)
    hist_raw[today_str] = today_map

    dev_hist_raw = dict(state.get("device_history_7d", {}))
    dev_today_map = {}
    for d_uid, d_secs in (state.get("device_usage_seconds") or {}).items():
        dev_today_map[d_uid] = round(int(d_secs) / 60.0, 1)
    dev_hist_raw[today_str] = dev_today_map

    dates_sorted = sorted(hist_raw.keys())[-7:]
    profile_history = []
    for uid, prof in evaluated.items():
        daily_series = []
        for d_str in dates_sorted:
            daily_series.append({
                "date": d_str,
                "minutes": hist_raw.get(d_str, {}).get(uid, 0)
            })
        dev_breakdown = []
        for dobj in prof.get("device_objects", []):
            if not isinstance(dobj, dict):
                continue
            d_uuid = dobj.get("uuid", "")
            if not d_uuid:
                continue
            d_days = []
            week_tot = 0.0
            for d_str in dates_sorted:
                m_d = float(dev_hist_raw.get(d_str, {}).get(d_uuid, 0) or 0)
                week_tot += m_d
                d_days.append({"date": d_str, "minutes": round(m_d, 1)})
            today_m = round(float(dev_today_map.get(d_uuid, 0) or 0), 1)
            dev_breakdown.append({
                "uuid": d_uuid,
                "name": dobj.get("name") or dobj.get("ip") or "Device",
                "ip": dobj.get("ip", ""),
                "active_now": bool(dobj.get("active_now", False)),
                "paused": dobj.get("paused") == "1",
                "today_minutes": today_m,
                "week_minutes": round(week_tot, 1),
                "days": d_days
            })
        dev_breakdown.sort(key=lambda x: (x["today_minutes"], x["week_minutes"], x["active_now"]), reverse=True)
        hr_raw = (state.get("hourly_usage_seconds") or {}).get(uid, {})
        hourly_today = [round(int(hr_raw.get(str(h), 0)) / 60.0, 1) for h in range(24)]
        profile_history.append({
            "uuid": uid,
            "name": prof["name"],
            "daily_quota_minutes": prof["daily_quota_minutes"],
            "days": daily_series,
            "hourly_today": hourly_today,
            "devices": dev_breakdown
        })

    # Build IP -> {hostname, device_name, profile_name} lookup from configured devices, DHCP leases, and hostname cache
    cached_names = load_hostname_cache()
    _, dhcp_by_ip = get_live_dhcp_hostnames()
    ip_meta: Dict[str, Dict[str, str]] = {}
    uid_to_hosts: Dict[str, List[str]] = {}
    for uid, prof in evaluated.items():
        if prof.get("enabled") == "1":
            dev_hosts = []
            for d in prof.get("device_objects", []):
                if not isinstance(d, dict):
                    continue
                d_ip = d.get("ip", "")
                d_host = d.get("tracked_hostname") or d.get("name") or dhcp_by_ip.get(d_ip) or cached_names.get(d_ip) or d_ip
                if d_ip:
                    ip_meta[d_ip] = {
                        "device_name": d.get("name") or d_host,
                        "hostname": f"{d_host} ({d_ip})" if d_host and d_host != d_ip else d_ip,
                        "profile": prof["name"]
                    }
                    dev_hosts.append(ip_meta[d_ip]["hostname"])
            uid_to_hosts[uid] = dev_hosts

    slot_to_profile: Dict[int, Dict[str, str]] = {}
    saved_slot_map = state.get("profile_slot_map", {})
    if saved_slot_map:
        for s_key, p_uid in saved_slot_map.items():
            if p_uid in evaluated:
                s_int = int(s_key)
                d_hosts = uid_to_hosts.get(p_uid, [])
                slot_to_profile[s_int] = {
                    "profile": evaluated[p_uid]["name"],
                    "hostname": ", ".join(d_hosts) if d_hosts else "No assigned devices"
                }
    else:
        slot_num = 0
        for uid, prof in evaluated.items():
            if prof.get("enabled") == "1" and prof.get("device_ips"):
                slot_num += 1
                d_hosts = uid_to_hosts.get(uid, [])
                slot_to_profile[slot_num] = {
                    "profile": prof["name"],
                    "hostname": ", ".join(d_hosts) if d_hosts else "No assigned devices"
                }

    # Also index any configured devices directly from cfg["devices"] so disabled or unassigned devices still resolve their hostname
    for dev_obj in cfg.get("devices", {}).values():
        d_ip = dev_obj.get("ip_address", "")
        if d_ip and d_ip not in ip_meta:
            p_uid = dev_obj.get("profile", "")
            p_name = cfg.get("profiles", {}).get(p_uid, {}).get("name", "Assigned Profile")
            d_host = dev_obj.get("tracked_hostname") or dev_obj.get("name") or dhcp_by_ip.get(d_ip) or cached_names.get(d_ip) or d_ip
            ip_meta[d_ip] = {
                "device_name": dev_obj.get("name") or d_host,
                "hostname": f"{d_host} ({d_ip})" if d_host and d_host != d_ip else d_ip,
                "profile": p_name
            }

    def resolve_ip_display(ip_str: str) -> Tuple[str, str]:
        if ip_str in ip_meta:
            return ip_meta[ip_str]["hostname"], ip_meta[ip_str]["profile"]
        h = dhcp_by_ip.get(ip_str) or cached_names.get(ip_str) or ""
        return (f"{h} ({ip_str})" if h else ip_str), "Assigned Profile"

    # Helper to inspect destination pf tables (`kg_dst_1..8`, `kg_app_dsts`) with per-IP/CIDR Out/Block packet & byte counters
    # and annotate each destination IP/CIDR with its matching service (TikTok, Instagram/Meta, Snapchat, Roblox, Apple Private Relay, DoH, etc.)
    asn_cache_map = load_asn_cache()
    cidr_to_service_label: List[Tuple[ipaddress.IPv4Network, str]] = []
    for pr_cidr in PRIVATE_RELAY_CIDRS:
        try:
            cidr_to_service_label.append((ipaddress.ip_network(pr_cidr, strict=False), "Apple iCloud Private Relay"))
        except Exception:
            pass
    for doh_ip in DOH_RESOLVER_IPS:
        try:
            cidr_to_service_label.append((ipaddress.ip_network(doh_ip, strict=False), "Public DoH / DNS Resolver"))
        except Exception:
            pass
    for svc_k, svc_v in BUILTIN_SERVICES.items():
        for sc in svc_v.get("cidrs", []):
            try:
                cidr_to_service_label.append((ipaddress.ip_network(sc, strict=False), svc_k.capitalize()))
            except Exception:
                pass
    for svc_k, asn_list in asn_cache_map.items():
        for ac in asn_list:
            try:
                cidr_to_service_label.append((ipaddress.ip_network(ac, strict=False), f"{svc_k.capitalize()} (BGP ASN)"))
            except Exception:
                pass

    SERVICE_DEFAULT_URL: Dict[str, str] = {
        "tiktok": "https://www.tiktok.com",
        "instagram": "https://www.instagram.com",
        "facebook": "https://www.facebook.com",
        "snapchat": "https://www.snapchat.com",
        "youtube": "https://www.youtube.com",
        "roblox": "https://www.roblox.com",
        "fortnite": "https://www.fortnite.com",
        "discord": "https://discord.com",
        "netflix": "https://www.netflix.com",
        "twitch": "https://www.twitch.tv",
        "steam": "https://store.steampowered.com",
        "reddit": "https://www.reddit.com",
        "x": "https://x.com",
        "apple icloud private relay": "https://mask.icloud.com",
        "public doh / dns resolver": "https://1.1.1.1"
    }

    ptr_cache: Dict[str, str] = state.setdefault("public_ip_ptr_cache", {})
    ptr_new_entries: Dict[str, str] = {}
    ptr_cache_dirty = False
    ptr_live_budget = [10]

    def _decode_dns_name(buf: bytes, offset: int) -> str:
        labels: List[str] = []
        jumped = False
        steps = 0
        pos = offset
        while pos < len(buf) and steps < 32:
            steps += 1
            ln = buf[pos]
            if ln == 0:
                break
            if (ln & 0xC0) == 0xC0 and pos + 1 < len(buf):
                pos = ((ln & 0x3F) << 8) | buf[pos + 1]
                jumped = True
                continue
            pos += 1
            if pos + ln > len(buf):
                break
            labels.append(buf[pos:pos + ln].decode("ascii", errors="ignore"))
            pos += ln
        return ".".join(labels).rstrip(".")

    def query_public_ptr(ip_str: str) -> str:
        """Fast non-blocking raw UDP reverse DNS (PTR) lookup against 1.1.1.1 (no blocking gethostbyaddr)."""
        nonlocal ptr_cache_dirty
        clean_ip = ip_str.split("/")[0].split(":")[0].strip()
        if not re.match(r"^\d+\.\d+\.\d+\.\d+$", clean_ip):
            return ""
        if clean_ip in ptr_cache:
            return ptr_cache[clean_ip]
        if ptr_live_budget[0] <= 0:
            return ""
        ptr_live_budget[0] -= 1
        rev_name = ".".join(reversed(clean_ip.split("."))) + ".in-addr.arpa"
        ptr_host = ""
        try:
            qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in rev_name.split(".") if p) + b"\x00"
            pkt = struct.pack(">HHHHHH", 0x5432, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 12, 1)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.14)
            sock.sendto(pkt, ("1.1.1.1", 53))
            data, _ = sock.recvfrom(1024)
            sock.close()
            if len(data) > 12:
                m_ptr = re.search(rb"\x00\x0c\x00\x01[\x00-\xff]{4}([\x00-\xff]{2})", data[12:])
                if m_ptr:
                    rdata_off = 12 + m_ptr.end()
                    ptr_host = _decode_dns_name(data, rdata_off)
        except Exception:
            pass
        ptr_cache[clean_ip] = ptr_host
        ptr_new_entries[clean_ip] = ptr_host
        ptr_cache_dirty = True
        return ptr_host

    def extract_domain_and_url(service_label: str, fallback_host: str = "") -> Tuple[str, str]:
        """Extract associated domain and clickable https:// URL from a service label or PTR hostname."""
        m_paren = re.search(r"\(([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})\)", service_label)
        if m_paren:
            dom = m_paren.group(1).lower()
            return dom, f"https://{dom}"
        svc_l = service_label.lower()
        for k, def_url in SERVICE_DEFAULT_URL.items():
            if k in svc_l:
                dom = def_url.replace("https://", "").replace("www.", "")
                return (fallback_host or dom), def_url
        if fallback_host and "." in fallback_host:
            return fallback_host, f"https://{fallback_host}"
        return "", ""

    def identify_blocked_target(ip_or_cidr: str, do_ptr: bool = False) -> Tuple[str, str, str]:
        """Return `(service_label, resolved_hostname, url)` for a blocked IP or CIDR."""
        saved_map = state.get("ip_to_domain_map", {})
        clean_ip = ip_or_cidr.split(":")[0].strip()
        if clean_ip in saved_map:
            lbl = saved_map[clean_ip]
            dom, url = extract_domain_and_url(lbl)
            return lbl, dom, url
        try:
            net_obj = ipaddress.ip_network(clean_ip, strict=False)
            first_ip = net_obj.network_address
            for ref_net, ref_lbl in cidr_to_service_label:
                if first_ip in ref_net:
                    ptr_h = query_public_ptr(clean_ip) if (do_ptr and "/" not in clean_ip) else ptr_cache.get(clean_ip, "")
                    dom, url = extract_domain_and_url(ref_lbl, ptr_h)
                    return ref_lbl, (ptr_h or dom), url
        except Exception:
            pass
        ptr_h = query_public_ptr(clean_ip) if (do_ptr and "/" not in clean_ip) else ptr_cache.get(clean_ip, "")
        dom, url = extract_domain_and_url("App / Category Server", ptr_h)
        return "App / Category Server", ptr_h, url

    # Also harvest actual blocked (src_ip -> dst_ip:dst_port) hits from OPNsense's firewall filter log (/var/log/filter/latest.log)
    # so we can show the EXACT blocked destination IPs that a child device actually attempted to connect to!
    live_blocked_dsts_by_src: Dict[str, Dict[str, Dict]] = {}
    filter_logs = sorted(glob.glob("/var/log/filter/*.log"), reverse=True)[:2]
    for f_log in filter_logs:
        if not os.path.exists(f_log):
            continue
        try:
            with open(f_log, "rb") as ff:
                ff.seek(0, os.SEEK_END)
                fsize = ff.tell()
                ff.seek(max(0, fsize - 225280), os.SEEK_SET)
                ftext = ff.read().decode("utf-8", errors="ignore")
            for fline in ftext.splitlines():
                if ",block," not in fline:
                    continue
                # OPNsense filterlog CSV format: accept any fields between `block,in,4` and `,<proto>,<pkt_len>,<src_ip>,<dst_ip>,`
                m_fl = re.search(r",block,(?:in|out),4,.*?,(tcp|udp|icmp|quic|\d+),(\d+),(\d+\.\d+\.\d+\.\d+),(\d+\.\d+\.\d+\.\d+)(?:,(\d+),(\d+))?", fline, re.IGNORECASE)
                if m_fl:
                    proto_s, pkt_len_s, s_ip, d_ip, _, d_port = m_fl.groups()
                    if s_ip in ip_meta:
                        port_part = f":{d_port}" if d_port else ""
                        target_key = f"{d_ip}{port_part}/{proto_s.upper()}"
                        src_bucket = live_blocked_dsts_by_src.setdefault(s_ip, {})
                        if target_key not in src_bucket:
                            svc_lbl, res_host, res_url = identify_blocked_target(d_ip, do_ptr=True)
                            src_bucket[target_key] = {
                                "target": target_key,
                                "raw_ip": d_ip,
                                "raw_port": str(d_port or ""),
                                "service": svc_lbl,
                                "resolved_host": res_host,
                                "url": res_url,
                                "packets": 0,
                                "bytes": 0,
                                "active_hit": True
                            }
                        src_bucket[target_key]["packets"] += 1
                        src_bucket[target_key]["bytes"] += int(pkt_len_s or 64)
        except Exception:
            pass

    def filter_live_hits_for_table(src_ip: str, tbl_name: str) -> List[Dict]:
        all_hits = list(live_blocked_dsts_by_src.get(src_ip, {}).values())
        matched: List[Dict] = []
        for h in all_hits:
            r_ip = h.get("raw_ip", "")
            r_port = h.get("raw_port", "")
            svc_l = (h.get("service") or "").lower()
            is_doh_hit = (r_port == "853" or r_ip in DOH_RESOLVER_IPS or "doh" in svc_l)
            is_dns_53 = (r_port == "53")
            if tbl_name == "kg_managed_devs":
                if is_doh_hit:
                    matched.append(h)
            elif tbl_name == "kg_dns_rdr":
                if is_dns_53:
                    matched.append(h)
            elif tbl_name.startswith("kg_src_") or tbl_name == "kiddogate_blocked":
                if not is_doh_hit and not is_dns_53:
                    matched.append(h)
        matched.sort(key=lambda x: (x["packets"], x["bytes"]), reverse=True)
        return matched

    dst_table_details_cache: Dict[str, List[Dict]] = {}

    def group_blocked_targets_by_service(raw_items: List[Dict]) -> List[Dict]:
        """
        Keep any destination IP/subnet with `packets > 0` as an individual highlighted entry at the top,
        and group 0-packet enforced IPs that share the exact same domain/service into a structured list entry
        with `resolved_host` and `url`!
        """
        active_items: List[Dict] = []
        grouped_zero: Dict[str, Dict] = {}
        for it in raw_items:
            if it.get("packets", 0) > 0 or it.get("active_hit"):
                active_items.append(it)
            else:
                svc = it.get("service") or "App / Category Server"
                tgt = it.get("target") or ""
                g = grouped_zero.setdefault(svc, {
                    "targets": [],
                    "service": svc,
                    "resolved_host": it.get("resolved_host", ""),
                    "url": it.get("url", ""),
                    "packets": 0,
                    "bytes": 0
                })
                g["targets"].append(tgt)
                if not g["resolved_host"] and it.get("resolved_host"):
                    g["resolved_host"] = it["resolved_host"]
                if not g["url"] and it.get("url"):
                    g["url"] = it["url"]
        active_items.sort(key=lambda x: (x.get("packets", 0), x.get("bytes", 0)), reverse=True)
        compact_zero: List[Dict] = []
        for svc_lbl, g_obj in sorted(grouped_zero.items(), key=lambda x: (not x[0].startswith("App:"), x[0])):
            tgts = g_obj["targets"]
            if len(tgts) == 1:
                disp_tgt = tgts[0]
            elif len(tgts) <= 3:
                disp_tgt = ", ".join(tgts)
            else:
                disp_tgt = f"{tgts[0]}, {tgts[1]} (+{len(tgts) - 2} more IPs/CIDRs)"
            compact_zero.append({
                "target": disp_tgt,
                "service": svc_lbl,
                "resolved_host": g_obj["resolved_host"],
                "url": g_obj["url"],
                "ip_count": len(tgts),
                "all_ips": ", ".join(tgts[:40]),
                "packets": 0,
                "bytes": 0
            })
        return active_items + compact_zero

    def get_dst_table_blocked_ips(dst_tbl: str) -> List[Dict]:
        if dst_tbl in dst_table_details_cache:
            return dst_table_details_cache[dst_tbl]
        items: List[Dict] = []
        try:
            out = subprocess.check_output(
                ["/sbin/pfctl", "-t", dst_tbl, "-T", "show", "-v"],
                text=True, stderr=subprocess.DEVNULL
            )
            curr_target = ""
            t_pkts = 0
            t_bytes = 0
            for line in out.splitlines():
                m_t = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+(?:/\d+)?)\s*$", line)
                if m_t:
                    if curr_target:
                        svc_lbl, res_host, res_url = identify_blocked_target(curr_target, do_ptr=(t_pkts > 0))
                        items.append({
                            "target": curr_target,
                            "service": svc_lbl,
                            "resolved_host": res_host,
                            "url": res_url,
                            "packets": t_pkts,
                            "bytes": t_bytes
                        })
                    curr_target = m_t.group(1)
                    t_pkts = 0
                    t_bytes = 0
                elif curr_target:
                    m_c = re.search(r"(?:In/Block|Out/Block):\s*\[\s*Packets:\s*(\d+)\s+Bytes:\s*(\d+)\s*\]", line)
                    if m_c:
                        t_pkts += int(m_c.group(1))
                        t_bytes += int(m_c.group(2))
            if curr_target:
                svc_lbl, res_host, res_url = identify_blocked_target(curr_target, do_ptr=(t_pkts > 0))
                items.append({
                    "target": curr_target,
                    "service": svc_lbl,
                    "resolved_host": res_host,
                    "url": res_url,
                    "packets": t_pkts,
                    "bytes": t_bytes
                })
        except Exception:
            pass
        dst_table_details_cache[dst_tbl] = group_blocked_targets_by_service(items)[:100]
        return dst_table_details_cache[dst_tbl]

    # 1. Inspect per-IP pf table statistics (`pfctl -t <table> -T show -v`) so we get exact per-device
    #    blocked/matched packet & byte counters along with each device's hostname and child profile!
    pf_rule_hits = []
    seen_entries: Set[str] = set()
    table_descriptions: List[Tuple[str, str, str, str]] = [
        ("kiddogate_blocked", "Paused / Bedtime / Quota / Device Block (kiddogate_blocked)", "in_out", "")
    ]
    for s_i in range(1, 13):
        if s_i in slot_to_profile:
            p_name = slot_to_profile[s_i]["profile"]
            table_descriptions.append((f"kg_src_{s_i}", f"Restricted Apps and Categories ({p_name}: kg_src_{s_i} to kg_dst_{s_i})", "in_block", f"kg_dst_{s_i}"))
    table_descriptions.extend([
        ("kg_managed_devs", "DNS-over-TLS / DoH Bypass Protection (kg_managed_devs)", "in_block", "doh"),
        ("kg_dns_rdr", "Transparent DNS Redirect Port 53 to Local Unbound (kg_dns_rdr)", "in_pass", "")
    ])

    doh_detail_items = group_blocked_targets_by_service(
        [{"target": d_ip, "service": "Public DoH / DoT Resolver (Port 443/853)", "packets": 0, "bytes": 0} for d_ip in DOH_RESOLVER_IPS]
    )

    for tbl_name, tbl_label, counter_mode, dst_ref in table_descriptions:
        try:
            t_out = subprocess.check_output(
                ["/sbin/pfctl", "-t", tbl_name, "-T", "show", "-v"],
                text=True, stderr=subprocess.DEVNULL
            )
            t_lines = t_out.splitlines()
            curr_ip = ""
            ip_pkts = 0
            ip_bytes = 0
            for t_line in t_lines:
                m_ip = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+)\s*$", t_line)
                if m_ip:
                    if curr_ip and curr_ip in ip_meta:
                        host_disp, prof_disp = resolve_ip_display(curr_ip)
                        key = f"{tbl_name}:{curr_ip}"
                        if key not in seen_entries:
                            seen_entries.add(key)
                            live_for_ip = filter_live_hits_for_table(curr_ip, tbl_name)
                            live_pkts = sum(x["packets"] for x in live_for_ip)
                            live_bytes = sum(x["bytes"] for x in live_for_ip)
                            eff_pkts = max(ip_pkts, live_pkts)
                            eff_bytes = max(ip_bytes, live_bytes)
                            base_details = doh_detail_items if dst_ref == "doh" else (get_dst_table_blocked_ips(dst_ref) if dst_ref else [])
                            pf_rule_hits.append({
                                "hostname": host_disp,
                                "profile": prof_disp,
                                "rule": tbl_label,
                                "packets": eff_pkts,
                                "bytes": eff_bytes,
                                "details": live_for_ip + base_details
                            })
                    curr_ip = m_ip.group(1)
                    ip_pkts = 0
                    ip_bytes = 0
                elif curr_ip:
                    # Match In/Block, Out/Block, or In/Pass depending on rule type
                    if counter_mode == "in_out":
                        m_cnt = re.search(r"(?:In/Block|Out/Block):\s*\[\s*Packets:\s*(\d+)\s+Bytes:\s*(\d+)\s*\]", t_line)
                    elif counter_mode == "in_pass":
                        m_cnt = re.search(r"(?:In/Pass|In/Block):\s*\[\s*Packets:\s*(\d+)\s+Bytes:\s*(\d+)\s*\]", t_line)
                    else:
                        m_cnt = re.search(r"In/Block:\s*\[\s*Packets:\s*(\d+)\s+Bytes:\s*(\d+)\s*\]", t_line)
                    if m_cnt:
                        ip_pkts += int(m_cnt.group(1))
                        ip_bytes += int(m_cnt.group(2))
            if curr_ip and curr_ip in ip_meta:
                host_disp, prof_disp = resolve_ip_display(curr_ip)
                key = f"{tbl_name}:{curr_ip}"
                if key not in seen_entries:
                    seen_entries.add(key)
                    live_for_ip = filter_live_hits_for_table(curr_ip, tbl_name)
                    live_pkts = sum(x["packets"] for x in live_for_ip)
                    live_bytes = sum(x["bytes"] for x in live_for_ip)
                    eff_pkts = max(ip_pkts, live_pkts)
                    eff_bytes = max(ip_bytes, live_bytes)
                    base_details = doh_detail_items if dst_ref == "doh" else (get_dst_table_blocked_ips(dst_ref) if dst_ref else [])
                    pf_rule_hits.append({
                        "hostname": host_disp,
                        "profile": prof_disp,
                        "rule": tbl_label,
                        "packets": eff_pkts,
                        "bytes": eff_bytes,
                        "details": live_for_ip + base_details
                    })
        except Exception:
            pass

    # 2. Also inspect QUIC / Port rules in `kiddogate/rules` anchor that have non-zero hits
    try:
        out = subprocess.check_output(["/sbin/pfctl", "-a", PF_ANCHOR_NAME, "-v", "-sr"], text=True, stderr=subprocess.DEVNULL)
        lines = out.splitlines()
        for i, line in enumerate(lines):
            if ":QUIC" in line or ":Ports" in line or ":DoT" in line or ":DoH" in line:
                pkt_count = 0
                byte_count = 0
                for look_ahead in range(1, 4):
                    if i + look_ahead < len(lines):
                        m_pkt = re.search(r"Packets:\s*(\d+)\s+Bytes:\s*(\d+)", lines[i + look_ahead])
                        if m_pkt:
                            pkt_count = int(m_pkt.group(1))
                            byte_count = int(m_pkt.group(2))
                            break
                if pkt_count > 0:
                    rule_clean = line.strip()
                    m_slot = re.search(r"<kg_src_(\d+)>", rule_clean)
                    if m_slot and int(m_slot.group(1)) in slot_to_profile:
                        s_meta = slot_to_profile[int(m_slot.group(1))]
                        host_disp = s_meta["hostname"]
                        prof_disp = s_meta["profile"]
                        m_label = re.search(r'label\s+"PC:([^"]+)"', rule_clean)
                        lbl_text = " — ".join(m_label.group(1).split(":")) if m_label else rule_clean[:90]
                        pf_rule_hits.append({
                            "hostname": host_disp,
                            "profile": prof_disp,
                            "rule": f"Protocol Block ({lbl_text})",
                            "packets": pkt_count,
                            "bytes": byte_count,
                            "details": []
                        })
    except Exception:
        pass

    # 3. Parse Unbound DNS Blocked / Redirected Domain Queries & Active Profile DNS Zone Policies per Device
    dns_blocks: List[Dict] = []
    dns_hit_counts: Dict[Tuple[str, str, str], Dict] = {}
    feeds_cache = load_feeds_cache() if cfg["general"].get("community_blocklists", "1") == "1" else {}

    # Build per-IP domain-to-reason classifier so every DNS NXDOMAIN / Redirect log shows WHY it was blocked
    # (e.g. "App: TikTok", "Category: Adult", "Apple iCloud Private Relay", "Custom Block", "SafeSearch Redirect")
    # and filters out normal OS/LAN NXDOMAIN noise (`_dns.resolver.arpa`, `_aaplcache._tcp.internal`, `wpad.internal`, etc.)!
    ip_to_domain_reason: Dict[str, Dict[str, str]] = {}
    for uid, prof in evaluated.items():
        if prof.get("enabled") != "1":
            continue
        dom_reason_map: Dict[str, str] = {}
        for cd in prof.get("custom_blocked_domains", []):
            cd_c = cd.lower().strip().lstrip("*.")
            if cd_c:
                dom_reason_map[cd_c] = "Custom Block"
        for s in prof.get("blocked_services", []):
            s_l = s.lower()
            if s_l in BUILTIN_SERVICES:
                for sd in BUILTIN_SERVICES[s_l]["domains"]:
                    dom_reason_map[sd.lower().strip()] = f"App: {s.capitalize()}"
        for c in prof.get("blocked_categories", []):
            c_l = c.lower()
            for cd in BUILTIN_CATEGORIES.get(c_l, []):
                dom_reason_map.setdefault(cd.lower().strip(), f"Category: {c.capitalize()}")
            for fd in feeds_cache.get(c_l, []):
                dom_reason_map.setdefault(fd.lower().strip(), f"Category: {c.capitalize()}")
        if cfg["general"].get("block_private_relay", "1") == "1" and prof.get("block_private_relay", "1") == "1":
            for pr_d in PRIVATE_RELAY_DOMAINS:
                dom_reason_map[pr_d.lower()] = "Apple Private Relay"
        for d_ip in prof.get("device_ips", []):
            ip_to_domain_reason[d_ip] = dom_reason_map

    def is_noisy_internal_domain(dom: str) -> bool:
        d = (dom or "").lower().strip().rstrip(".")
        if not d or "." not in d:
            return True
        if d.startswith("_") or "._tcp." in d or "._udp." in d:
            return True
        if d.endswith((".arpa", ".internal", ".local", ".lan", ".home", ".localdomain", ".home.arpa")):
            return True
        if d.startswith(("wpad.", "isatap.")):
            return True
        return False

    def classify_dns_block(client_ip: str, q_dom: str, raw_action: str) -> Tuple[str, str]:
        """Return `(badge_action, human_reason)` or `("", "")` if the domain is normal LAN/OS noise."""
        if is_noisy_internal_domain(q_dom):
            return "", ""
        d_map = ip_to_domain_reason.get(client_ip, {})
        parts = q_dom.split(".")
        for idx_p in range(len(parts) - 1):
            candidate = ".".join(parts[idx_p:])
            if candidate in d_map:
                reason_tag = d_map[candidate]
                p_name = ip_meta.get(client_ip, {}).get("profile", "Profile")
                return f"DNS Block • {reason_tag}", f"Blocked by {p_name}'s {reason_tag} filter (Unbound NXDOMAIN)"
        if "redirect" in raw_action.lower() or q_dom in SAFESEARCH_CNAME_MAP or q_dom in YOUTUBE_HOSTNAMES:
            return "SafeSearch Redirect", f"Enforced SafeSearch / Restricted Mode for {q_dom}"
        # Not matched by Parental Control policy — skip unrelated external typos/non-existent domains
        return "", ""

    # 3a. Query OPNsense's native Unbound DuckDB telemetry database (/var/unbound/data/unbound.duckdb) if available,
    #     PLUS scan Unbound resolver logs (/var/log/resolver/*.log) for Parental Control blocked & redirected queries!
    duckdb_path = "/var/unbound/data/unbound.duckdb"
    if os.path.exists(duckdb_path):
        try:
            import duckdb  # type: ignore
            con = duckdb.connect(duckdb_path, read_only=True, config={"memory_limit": "32MB", "threads": 1})
            rows = con.execute(
                "SELECT client, domain, rcode, COUNT(*) AS cnt, MAX(time) AS last_ts "
                "FROM query WHERE rcode = 3 OR action IN (2, 3, 4) "
                "GROUP BY client, domain, rcode ORDER BY last_ts DESC LIMIT 400"
            ).fetchall()
            con.close()
            for r_client, r_dom, r_rcode, r_cnt, r_ts in rows:
                c_ip = str(r_client or "").strip()
                q_dom = str(r_dom or "").strip().lower().rstrip(".")
                if c_ip and q_dom and c_ip in ip_meta:
                    raw_act = "DNS NXDOMAIN Block" if r_rcode == 3 else "Unbound Local Zone Block"
                    act_badge, desc_reason = classify_dns_block(c_ip, q_dom, raw_act)
                    if not act_badge:
                        continue
                    k = (c_ip, q_dom, act_badge)
                    entry = dns_hit_counts.setdefault(k, {"count": 0, "last_seen": "", "ts": 0, "reason": desc_reason})
                    entry["count"] += int(r_cnt or 1)
                    if r_ts:
                        try:
                            ts_i = int(r_ts)
                            if ts_i >= entry["ts"]:
                                entry["ts"] = ts_i
                                entry["last_seen"] = datetime.datetime.fromtimestamp(ts_i).strftime("%H:%M:%S")
                        except Exception:
                            if not entry["last_seen"]:
                                entry["last_seen"] = str(r_ts)
        except Exception:
            pass

    resolver_logs = sorted(glob.glob("/var/log/resolver/*.log"), reverse=True)[:2]
    for r_log in resolver_logs:
        if not os.path.exists(r_log):
            continue
        try:
            # Read tail (last 220 KB) of resolver log for fast parsing
            with open(r_log, "rb") as rf:
                rf.seek(0, os.SEEK_END)
                fsize = rf.tell()
                rf.seek(max(0, fsize - 225280), os.SEEK_SET)
                tail_text = rf.read().decode("utf-8", errors="ignore")
            for r_line in tail_text.splitlines():
                if not any(tok in r_line for tok in ("NXDOMAIN", "always_nxdomain", "redirect", "local-zone")):
                    continue
                c_ip = ""
                q_dom = ""
                m_rep = re.search(r"\b(\d+\.\d+\.\d+\.\d+)(?:[@#]\d+)?\s+([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})\.?\s+(?:A|AAAA|HTTPS|SVCB|TXT)\b", r_line)
                if m_rep:
                    c_ip, q_dom = m_rep.group(1), m_rep.group(2).lower().rstrip(".")
                else:
                    m_ip_any = re.search(r"\b(\d+\.\d+\.\d+\.\d+)(?:[@#]\d+)?\b", r_line)
                    m_dom_any = re.search(r"(?:local-zone|for|query)\s+([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})\.", r_line)
                    if m_ip_any and m_dom_any:
                        c_ip, q_dom = m_ip_any.group(1), m_dom_any.group(1).lower().rstrip(".")
                if c_ip and q_dom and c_ip in ip_meta:
                    raw_act = "SafeSearch Redirect" if "redirect" in r_line.lower() else "DNS NXDOMAIN Block"
                    act_badge, desc_reason = classify_dns_block(c_ip, q_dom, raw_act)
                    if not act_badge:
                        continue
                    k = (c_ip, q_dom, act_badge)
                    entry = dns_hit_counts.setdefault(k, {"count": 0, "last_seen": "", "ts": 0, "reason": desc_reason})
                    entry["count"] += 1
                    m_iso = re.search(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", r_line)
                    if m_iso:
                        try:
                            dt_parsed = datetime.datetime.strptime(m_iso.group(1), "%Y-%m-%dT%H:%M:%S")
                            ts_i = int(dt_parsed.timestamp())
                            if ts_i >= entry["ts"]:
                                entry["ts"] = ts_i
                                entry["last_seen"] = dt_parsed.strftime("%H:%M:%S")
                        except Exception:
                            if not entry["last_seen"]:
                                entry["last_seen"] = m_iso.group(1)[-8:]
                    else:
                        m_sys = re.search(r"([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})", r_line)
                        if m_sys:
                            try:
                                now_yr = datetime.datetime.now().year
                                dt_parsed = datetime.datetime.strptime(f"{now_yr} {m_sys.group(1)}", "%Y %b %d %H:%M:%S")
                                ts_i = int(dt_parsed.timestamp())
                                if ts_i >= entry["ts"]:
                                    entry["ts"] = ts_i
                                    entry["last_seen"] = dt_parsed.strftime("%H:%M:%S")
                            except Exception:
                                if not entry["last_seen"]:
                                    entry["last_seen"] = m_sys.group(1)[-8:]
        except Exception:
            pass

    for (c_ip, q_dom, act_type), d_stat in dns_hit_counts.items():
        h_disp, p_disp = resolve_ip_display(c_ip)
        dns_blocks.append({
            "hostname": h_disp,
            "profile": p_disp,
            "domain": q_dom,
            "reason": d_stat.get("reason", ""),
            "url": f"https://{q_dom}",
            "action": act_type,
            "hits": d_stat["count"],
            "last_seen": d_stat["last_seen"],
            "ts": int(d_stat.get("ts", 0) or 0)
        })

    # 3b. Also include each device's active Unbound DNS view policy summary (categories, apps, SafeSearch, total blocked domains)
    #     so every device collapsible group shows its active DNS blocks even when Unbound quiet logging is enabled!
    for uid, prof in evaluated.items():
        if prof.get("enabled") != "1":
            continue
        p_name = prof["name"]
        cats = prof.get("blocked_categories", [])
        svcs = prof.get("blocked_services", [])
        c_blk = prof.get("custom_blocked_domains", [])
        # Estimate total blocked DNS zones in this profile's Unbound view
        dom_set: Set[str] = set(c_blk)
        for c in cats:
            dom_set.update(BUILTIN_CATEGORIES.get(c.lower(), []))
            dom_set.update(feeds_cache.get(c.lower(), []))
        for s in svcs:
            if s.lower() in BUILTIN_SERVICES:
                dom_set.update(BUILTIN_SERVICES[s.lower()]["domains"])
        sample_doms = sorted(list(set(c_blk) | {BUILTIN_SERVICES[s.lower()]["domains"][0] for s in svcs if s.lower() in BUILTIN_SERVICES and BUILTIN_SERVICES[s.lower()]["domains"]} | {BUILTIN_CATEGORIES[c.lower()][0] for c in cats if c.lower() in BUILTIN_CATEGORIES and BUILTIN_CATEGORIES[c.lower()]}))[:8]
        summary_str = (
            f"Unbound DNS View Active: {len(dom_set)} domains blocked (NXDOMAIN)"
            + (f" • Categories: {', '.join(cats)}" if cats else "")
            + (f" • Apps: {', '.join(svcs)}" if svcs else "")
            + (f" • SafeSearch: ON" if prof.get("safesearch", "1") == "1" else "")
            + (f" • Examples: {', '.join(sample_doms)}" if sample_doms else "")
        )
        # Build expandable domain breakdown by app and category for this profile (with clickable URLs!)
        dns_detail_items: List[Dict] = []
        for cd in sorted(c_blk):
            dns_detail_items.append({"target": cd, "service": "Custom Blocked Domain", "resolved_host": cd, "url": f"https://{cd}", "packets": 0, "bytes": 0})
        for s in svcs:
            s_l = s.lower()
            if s_l in BUILTIN_SERVICES:
                for s_dom in BUILTIN_SERVICES[s_l]["domains"]:
                    dns_detail_items.append({"target": s_dom, "service": f"App: {s.capitalize()}", "resolved_host": s_dom, "url": f"https://{s_dom}", "packets": 0, "bytes": 0})
        for c in cats:
            c_l = c.lower()
            for c_dom in BUILTIN_CATEGORIES.get(c_l, [])[:45]:
                dns_detail_items.append({"target": c_dom, "service": f"Category: {c.capitalize()}", "resolved_host": c_dom, "url": f"https://{c_dom}", "packets": 0, "bytes": 0})

        for d_ip in prof.get("device_ips", []):
            h_disp, _ = resolve_ip_display(d_ip)
            dns_blocks.append({
                "hostname": h_disp,
                "profile": p_name,
                "domain": summary_str,
                "action": "Active Unbound DNS Policy",
                "hits": len(dom_set),
                "last_seen": "Enforced",
                "details": dns_detail_items[:120]
            })

    if ptr_cache_dirty and ptr_new_entries:
        with state_transaction() as tx:
            c_map = tx.setdefault("public_ip_ptr_cache", {})
            c_map.update(ptr_new_entries)
            if len(c_map) > 500:
                for old_k in list(c_map.keys())[:-500]:
                    c_map.pop(old_k, None)

    dns_blocks.sort(
        key=lambda x: (
            0 if x.get("action") == "Active Unbound DNS Policy" else 1,
            int(x.get("ts", 0) or 0),
            int(x.get("hits", 0) or 0)
        ),
        reverse=True
    )

    # Sort so rules with active blocked packets appear at the top
    pf_rule_hits.sort(key=lambda x: (x.get("packets", 0), x.get("bytes", 0)), reverse=True)

    asn_meta = {"updated_at": "Never", "services": {}}
    if os.path.exists(ASN_CACHE_PATH):
        try:
            with open(ASN_CACHE_PATH, "r", encoding="utf-8") as f:
                raw_asn = json.load(f)
                asn_meta["updated_at"] = raw_asn.get("updated_at", "Unknown")
                asn_meta["services"] = {k: len(v) for k, v in raw_asn.get("prefixes", {}).items()}
        except Exception:
            pass

    feeds_meta = {"updated_at": "Never", "categories": {}}
    if os.path.exists(FEEDS_CACHE_PATH):
        try:
            with open(FEEDS_CACHE_PATH, "r", encoding="utf-8") as f:
                raw_feeds = json.load(f)
                feeds_meta["updated_at"] = raw_feeds.get("updated_at", "Unknown")
                feeds_meta["categories"] = {k: len(v) for k, v in raw_feeds.get("categories", {}).items()}
        except Exception:
            pass

    # 4. Aggregate Top Sites & Apps Used Today per Child Profile (blending Unbound DuckDB + Suricata L7 SNI,
    #    filtering out noisy CDN / OS telemetry / captive-portal plumbing domains)
    TOP_SITES_NOISE_DOMAINS = {
        "aaplimg.com", "apple-dns.net", "akadns.net", "akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net",
        "edgekey.net", "edgesuite.net", "fastly.net", "cloudfront.net", "ota-cloudfront.net", "msftncsi.com", "msftconnecttest.com",
        "tabletcaptiveportal.com", "firetvcaptiveportal.com", "pv-cdn.net", "digicert.com", "lencr.org",
        "pki.goog", "gstatic.com", "gvt1.com", "gvt2.com", "doubleclick.net", "googlesyndication.com",
        "googleadservices.com", "crashlytics.com", "app-measurement.com", "sentry.io", "scorecardresearch.com",
        "amazonaws.com", "azureedge.net", "trafficmanager.net", "windowsupdate.com", "cloudflare.net",
        "cloudflaressl.com", "cdn77.org", "llnwd.net", "footprint.net", "a2z.com", "cdn-apple.com",
        "mzstatic.com", "push.apple.com", "ess.apple.com", "ls.apple.com", "mesu.apple.com",
        "office.net", "live.net", "msedge.net", "sfx.ms", "virtualearth.net", "googleapis.com",
        "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "ttwstatic.com", "snssdk.com",
        "dns.msftncsi.com", "connectivitycheck.gstatic.com", "captive.apple.com",
        "googleusercontent.com", "fastly-edge.com", "edge.apple", "media-amazon.com",
        "ssl-images-amazon.com", "yastatic.net", "samsungcloud.com", "samsungapps.com",
        "samsungosp.com", "samsungqbe.com", "apple-cloudkit.com", "icloud-content.com",
        "cloudflare-ech.com", "appsflyersdk.com", "rtbcdn.ru", "dv.tech",
        "bytepluscdn.com", "app-ads-services.com", "amazoncrl.com"
    }
    FRIENDLY_SITE_MAP = {
        "youtube.com": "YouTube", "googlevideo.com": "YouTube", "ytimg.com": "YouTube", "youtu.be": "YouTube",
        "roblox.com": "Roblox", "rbxcdn.com": "Roblox",
        "tiktok.com": "TikTok", "tiktokv.com": "TikTok", "tiktokcdn.com": "TikTok", "tiktokcdn-eu.com": "TikTok",
        "tiktokcdn-us.com": "TikTok", "tiktok-minis.us": "TikTok", "musical.ly": "TikTok",
        "instagram.com": "Instagram", "cdninstagram.com": "Instagram",
        "snapchat.com": "Snapchat", "sc-cdn.net": "Snapchat", "snap.com": "Snapchat",
        "discord.com": "Discord", "discordapp.com": "Discord", "discord.gg": "Discord",
        "netflix.com": "Netflix", "nflxvideo.net": "Netflix", "nflximg.net": "Netflix",
        "amazonvideo.com": "Prime Video", "primevideo.com": "Prime Video",
        "disneyplus.com": "Disney+", "bamgrid.com": "Disney+", "hulu.com": "Hulu", "max.com": "Max",
        "twitch.tv": "Twitch", "ttvnw.net": "Twitch",
        "steamstatic.com": "Steam", "steampowered.com": "Steam", "steamserver.net": "Steam", "steamcommunity.com": "Steam",
        "epicgames.com": "Epic / Fortnite", "fortnite.com": "Fortnite", "minecraft.net": "Minecraft",
        "algodoo.com": "Algodoo", "gamepass.com": "Xbox Game Pass",
        "reddit.com": "Reddit", "redd.it": "Reddit",
        "vk.com": "VK", "vkuser.net": "VK",
        "facebook.com": "Facebook", "fbcdn.net": "Facebook", "whatsapp.net": "WhatsApp", "whatsapp.com": "WhatsApp",
        "google.com": "Google", "classroom.google.com": "Google Classroom", "docs.google.com": "Google Docs",
        "drive.google.com": "Google Drive", "mail.google.com": "Gmail",
        "apple.com": "Apple", "icloud.com": "iCloud",
        "microsoft.com": "Microsoft", "xboxlive.com": "Xbox Live", "xbox.com": "Xbox",
        "nintendo.net": "Nintendo", "nintendowifi.net": "Nintendo", "nintendo.com": "Nintendo",
        "playstation.net": "PlayStation", "playstation.com": "PlayStation",
        "amazon.com": "Amazon", "spotify.com": "Spotify", "scdn.co": "Spotify",
        "linkedin.com": "LinkedIn", "licdn.com": "LinkedIn", "rockstargames.com": "GTA / Rockstar",
        "wikipedia.org": "Wikipedia", "khanacademy.org": "Khan Academy", "duolingo.com": "Duolingo"
    }

    def map_top_site_label(raw_dom: str) -> str:
        q_dom = str(raw_dom or "").strip().lower().rstrip(".")
        if not q_dom or "." not in q_dom or is_noisy_internal_domain(q_dom):
            return ""
        parts = q_dom.split(".")
        if re.match(r"^\d+(\.\d+)+$", q_dom):
            return ""
        base_dom = ".".join(parts[-2:]) if len(parts) >= 2 else q_dom
        if q_dom in TOP_SITES_NOISE_DOMAINS or base_dom in TOP_SITES_NOISE_DOMAINS:
            return ""
        if q_dom in FRIENDLY_SITE_MAP:
            return FRIENDLY_SITE_MAP[q_dom]
        if base_dom in FRIENDLY_SITE_MAP:
            return FRIENDLY_SITE_MAP[base_dom]
        return base_dom

    prof_site_counts: Dict[str, Dict[str, int]] = {}
    if os.path.exists(duckdb_path):
        try:
            import duckdb  # type: ignore
            midnight_dt = datetime.datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
            midnight_ts = int(midnight_dt.timestamp())
            con = duckdb.connect(duckdb_path, read_only=True, config={"memory_limit": "32MB", "threads": 1})
            t_rows = con.execute(
                "SELECT client, domain, COUNT(*) AS cnt "
                "FROM query WHERE rcode = 0 AND time >= ? "
                "GROUP BY client, domain ORDER BY cnt DESC LIMIT 1500",
                [midnight_ts]
            ).fetchall()
            con.close()

            for r_client, r_dom, r_cnt in t_rows:
                c_ip = str(r_client or "").strip()
                if not c_ip or c_ip not in ip_meta:
                    continue
                site_key = map_top_site_label(r_dom)
                if not site_key:
                    continue
                p_name = ip_meta[c_ip]["profile"]
                bucket = prof_site_counts.setdefault(p_name, {})
                bucket[site_key] = bucket.get(site_key, 0) + int(r_cnt or 1)
        except Exception:
            pass

    # Blend Suricata L7 TLS/QUIC SNI usage + Flow bandwidth into Top Sites & Apps Today
    prof_site_bytes: Dict[str, Dict[str, int]] = {}
    for p_name, bw_counts in (state.get("suricata_app_bandwidth") or {}).items():
        bw_b = prof_site_bytes.setdefault(p_name, {})
        for raw_d, b_val in bw_counts.items():
            site_key = map_top_site_label(raw_d)
            if not site_key:
                continue
            bw_b[site_key] = bw_b.get(site_key, 0) + int(b_val or 0)

    for p_name, s_counts in (state.get("suricata_app_usage") or {}).items():
        bucket = prof_site_counts.setdefault(p_name, {})
        for raw_d, cnt in s_counts.items():
            site_key = map_top_site_label(raw_d)
            if not site_key:
                continue
            bucket[site_key] = bucket.get(site_key, 0) + int(cnt or 1)

    SITE_CATEGORY_MAP = {
        "YouTube": "Video", "Netflix": "Video", "Prime Video": "Video", "Disney+": "Video",
        "Hulu": "Video", "Max": "Video", "Twitch": "Video", "TikTok": "Video",
        "Roblox": "Gaming", "Fortnite": "Gaming", "Epic / Fortnite": "Gaming", "Minecraft": "Gaming",
        "Steam": "Gaming", "Xbox": "Gaming", "Xbox Live": "Gaming", "Xbox Game Pass": "Gaming",
        "Nintendo": "Gaming", "PlayStation": "Gaming", "GTA / Rockstar": "Gaming", "Algodoo": "Gaming",
        "Instagram": "Social", "Snapchat": "Social", "Discord": "Social", "Reddit": "Social",
        "Facebook": "Social", "WhatsApp": "Social", "LinkedIn": "Social", "VK": "Social",
        "Google Classroom": "Education", "Google Docs": "Education", "Google Drive": "Education",
        "Wikipedia": "Education", "Khan Academy": "Education", "Duolingo": "Education",
    }
    SITE_SERVICE_KEY_MAP = {
        "YouTube": "youtube", "TikTok": "tiktok", "Instagram": "instagram", "Snapchat": "snapchat",
        "Roblox": "roblox", "Fortnite": "fortnite", "Epic / Fortnite": "fortnite", "Minecraft": "minecraft",
        "Discord": "discord", "Netflix": "netflix", "Twitch": "twitch", "Steam": "steam",
        "Reddit": "reddit", "Facebook": "facebook", "WhatsApp": "whatsapp", "Spotify": "spotify",
        "Disney+": "disneyplus", "Prime Video": "primevideo", "Xbox": "xbox", "Xbox Live": "xbox",
        "Nintendo": "nintendo", "PlayStation": "playstation",
    }

    prof_site_minutes: Dict[str, Dict[str, float]] = {}
    for p_name, act_map in (state.get("app_active_seconds") or {}).items():
        m_b = prof_site_minutes.setdefault(p_name, {})
        for raw_d, secs in act_map.items():
            site_key = map_top_site_label(raw_d)
            if not site_key:
                continue
            m_b[site_key] = round(m_b.get(site_key, 0.0) + (float(secs or 0) / 60.0), 1)
            prof_site_counts.setdefault(p_name, {}).setdefault(site_key, 1)

    top_sites_list: List[Dict] = []
    category_breakdown: Dict[str, List[Dict]] = {}
    for p_name, s_counts in prof_site_counts.items():
        bw_b = prof_site_bytes.get(p_name, {})
        min_b = prof_site_minutes.get(p_name, {})
        all_keys = set(s_counts.keys()) | set(bw_b.keys()) | set(min_b.keys())
        sorted_keys = sorted(
            all_keys,
            key=lambda k: (min_b.get(k, 0.0), bw_b.get(k, 0), s_counts.get(k, 0)),
            reverse=True
        )[:12]
        if sorted_keys:
            top_sites_list.append({
                "profile": p_name,
                "sites": [
                    {
                        "site": k,
                        "queries": s_counts.get(k, 0),
                        "bytes": bw_b.get(k, 0),
                        "minutes": round(min_b.get(k, 0.0), 1),
                        "category": SITE_CATEGORY_MAP.get(k, "Web"),
                        "service_key": SITE_SERVICE_KEY_MAP.get(k, ""),
                    }
                    for k in sorted_keys
                ]
            })
        # Roll up into 5 high-level categories for stacked Screen Time breakdown
        cat_agg: Dict[str, Dict] = {}
        for k in all_keys:
            c_name = SITE_CATEGORY_MAP.get(k, "Web")
            entry = cat_agg.setdefault(c_name, {"category": c_name, "minutes": 0.0, "bytes": 0, "queries": 0})
            entry["minutes"] = round(entry["minutes"] + min_b.get(k, 0.0), 1)
            entry["bytes"] += bw_b.get(k, 0)
            entry["queries"] += s_counts.get(k, 0)
        tot_min = sum(x["minutes"] for x in cat_agg.values())
        tot_bytes = sum(x["bytes"] for x in cat_agg.values())
        tot_q = sum(x["queries"] for x in cat_agg.values())
        cat_list = sorted(cat_agg.values(), key=lambda x: (x["minutes"], x["bytes"], x["queries"]), reverse=True)
        for c_item in cat_list:
            if tot_min >= 10:
                c_item["pct"] = round((c_item["minutes"] / tot_min) * 100)
            elif tot_bytes > 0:
                c_item["pct"] = round((c_item["bytes"] / tot_bytes) * 100)
            elif tot_min > 0:
                c_item["pct"] = round((c_item["minutes"] / tot_min) * 100)
            elif tot_q > 0:
                c_item["pct"] = round((c_item["queries"] / tot_q) * 100)
            else:
                c_item["pct"] = 0
        if cat_list:
            category_breakdown[p_name] = cat_list

    # 4b. Live Active Kid Connections snapshot (for OPNsense WebGUI Live Traffic panel)
    live_connections: List[Dict] = []
    try:
        ip_app_lookup = state.get("suricata_ip_to_app") or {}
        st_out = subprocess.check_output(["/sbin/pfctl", "-vss"], text=True, stderr=subprocess.DEVNULL)
        ip_port_re = re.compile(r"\b(\d+\.\d+\.\d+\.\d+):(\d+)")
        bytes_re = re.compile(r"\b(\d+):(\d+)\s+bytes\b")
        cur_src = ""
        cur_dst = ""
        cur_dport = ""
        cur_proto = ""
        conn_agg: Dict[Tuple[str, str], Dict] = {}
        for ln in st_out.splitlines():
            if not ln.startswith(" ") and not ln.startswith("\t"):
                cur_src = ""
                if "ESTABLISHED" not in ln and "MULTIPLE" not in ln:
                    continue
                pairs = ip_port_re.findall(ln)
                if len(pairs) < 2:
                    continue
                p_match = re.match(r"^\S+\s+(tcp|udp)\s+", ln)
                cur_proto = (p_match.group(1).upper() if p_match else "TCP")
                for ip_s, p_s in pairs:
                    if ip_s in ip_meta:
                        cur_src = ip_s
                    else:
                        try:
                            a = ipaddress.IPv4Address(ip_s)
                            if not a.is_private and not a.is_loopback and not a.is_multicast:
                                cur_dst = ip_s
                                cur_dport = p_s
                        except ValueError:
                            pass
            elif cur_src and cur_dst:
                mb = bytes_re.search(ln)
                if mb:
                    tb = int(mb.group(1)) + int(mb.group(2))
                    if tb >= 4096:
                        rec = ip_app_lookup.get(f"{cur_src}|{cur_dst}")
                        raw_app = str(rec[0]) if isinstance(rec, list) and rec else ""
                        app_lbl = map_top_site_label(raw_app) if raw_app else ""
                        if not app_lbl:
                            if cur_dst.startswith("17."):
                                app_lbl = "Apple"
                            else:
                                svc_lbl, res_h, _ = identify_blocked_target(cur_dst, do_ptr=False)
                                friendly_h = map_top_site_label(res_h) if res_h else ""
                                app_lbl = friendly_h or res_h or (svc_lbl if svc_lbl != "App / Category Server" else cur_dst)
                        ck = (cur_src, app_lbl)
                        ce = conn_agg.setdefault(ck, {
                            "profile": ip_meta[cur_src]["profile"],
                            "device": ip_meta[cur_src]["device_name"],
                            "src_ip": cur_src,
                            "app": app_lbl,
                            "category": SITE_CATEGORY_MAP.get(app_lbl, "Web"),
                            "dst": f"{cur_dst}:{cur_dport}",
                            "proto": cur_proto,
                            "bytes": 0,
                            "flows": 0,
                        })
                        ce["bytes"] += tb
                        ce["flows"] += 1
                cur_src = ""
        live_connections = sorted(conn_agg.values(), key=lambda x: x["bytes"], reverse=True)[:25]
    except Exception:
        pass

    # 5. Suricata Layer-7 NGFW Status & Recent L7 SNI / Protocol Blocks (with resolved device hostnames)
    eve_paths = find_suricata_eve_paths()
    dyn_total = sum(len(v) for v in state.get("suricata_dynamic_blocks", {}).values() if isinstance(v, dict))
    suricata_blocks_out: List[Dict] = []
    sb_dedup: Dict[Tuple[str, str], Dict] = {}
    sb_order: List[Tuple[str, str]] = []
    for sb in state.get("suricata_l7_blocks", [])[:100]:
        s_ip = sb.get("src_ip", "")
        h_disp, p_disp = resolve_ip_display(s_ip)
        prof_name = sb.get("profile") or p_disp
        sni_val = (sb.get("sni") or "").strip()
        dedup_k = (prof_name.lower(), sni_val.lower())
        sb_ts = int(sb.get("ts", 0) or 0)
        sb_hits = int(sb.get("hits", 1) or 1)
        if dedup_k in sb_dedup:
            ex = sb_dedup[dedup_k]
            ex["hits"] += sb_hits
            if sb_ts > ex["ts"]:
                ex["ts"] = sb_ts
                ex["timestamp"] = sb.get("timestamp", "") or ex["timestamp"]
                ex["dst_ip"] = sb.get("dst_ip", "") or ex["dst_ip"]
        else:
            sb_order.append(dedup_k)
            sb_dedup[dedup_k] = {
                "hostname": h_disp,
                "profile": prof_name,
                "layer": sb.get("layer", "Suricata L7"),
                "sni": sni_val,
                "dst_ip": sb.get("dst_ip", ""),
                "reason": sb.get("reason", ""),
                "url": sb.get("url", ""),
                "timestamp": sb.get("timestamp", ""),
                "ts": sb_ts,
                "hits": sb_hits
            }
    for dk in sb_order[:50]:
        suricata_blocks_out.append(sb_dedup[dk])
    suricata_blocks_out.sort(key=lambda x: int(x.get("ts", 0) or 0), reverse=True)

    suricata_meta = {
        "enabled": cfg["general"].get("suricata_l7_enabled", "1") == "1",
        "mode": cfg["general"].get("suricata_mode", "ids"),
        "rules_count": int(state.get("suricata_rules_count", 0) or 0),
        "detected": bool(eve_paths),
        "eve_paths": eve_paths,
        "dynamic_ip_count": dyn_total,
        "l7_block_count": len(suricata_blocks_out)
    }

    return {
        "events": state.get("activity_events", [])[:100],
        "history": profile_history,
        "dates": dates_sorted,
        "pf_hits": pf_rule_hits,
        "dns_blocks": dns_blocks,
        "suricata_blocks": suricata_blocks_out,
        "suspicious_domains": state.get("suspicious_domains", [])[:40],
        "suricata_status": suricata_meta,
        "top_sites": top_sites_list,
        "category_breakdown": category_breakdown,
        "live_connections": live_connections,
        "quarantined_ips": state.get("quarantined_ips", []),
        "asn_status": asn_meta,
        "feeds_status": feeds_meta
    }


def main() -> None:
    sync_process_timezone()
    parser = argparse.ArgumentParser(description="OPNsense Parental Control Daemon")
    parser.add_argument("--daemon", action="store_true", help="Run as background enforcement daemon")
    parser.add_argument("--pidfile", default=DEFAULT_PIDFILE, help="PID file path")
    parser.add_argument("--sync-once", action="store_true", help="Synchronize pf and Unbound rules once and exit")
    parser.add_argument("--live-status", action="store_true", help="Output JSON live status for dashboard")
    parser.add_argument("--discover-devices", action="store_true", help="Output JSON list of online ARP/DHCP devices")
    parser.add_argument("--activity-logs", action="store_true", help="Output JSON activity log, 7-day history, and ASN status")
    parser.add_argument("--update-asn", action="store_true", help="Refresh BGP ASN prefixes from RIPE Stat API")
    parser.add_argument("--update-feeds", action="store_true", help="Refresh community category blocklist feeds")
    parser.add_argument("--reserve-dhcp", nargs=3, metavar=("IP", "MAC", "NAME"),
                        help="Register a DHCPv4 static lease reservation in OPNsense")
    parser.add_argument("--adjust-quota", nargs=3, metavar=("UUID", "RESET", "BONUS"),
                        help="Reset or add bonus minutes to a profile's daily quota")
    parser.add_argument("--unlock-app", nargs=3, metavar=("UUID", "APP", "MINUTES"),
                        help="Temporarily unlock a blocked app for a profile (0 = relock)")
    parser.add_argument("--relink-device", nargs=3, metavar=("DEV_UUID", "NEW_MAC", "NEW_IP"),
                        help="Relink a rotated randomized MAC/IP to an existing managed device")
    parser.add_argument("--trust-mac", metavar="MAC",
                        help="Trust/ignore an unknown MAC address (or __ALL__) so it no longer triggers New Device alerts")
    parser.add_argument("--resolve-request", nargs=2, metavar=("REQ_ID", "ACTION"),
                        help="Approve (+15m/+30m/resume) or dismiss a child Access Request from the Block Page")
    parser.add_argument("--notify", nargs=2, metavar=("TITLE", "MESSAGE"),
                        help="Send a KiddoGate webhook notification alert")
    parser.add_argument("--clear-logs", action="store_true",
                        help="Zero all pf packet counters and clear activity event history")
    args = parser.parse_args()

    if args.notify:
        n_title, n_msg = args.notify
        print(json.dumps(send_webhook_notification(n_title, n_msg, sync_wait=True)))
        return

    if args.resolve_request:
        rq_id, rq_act = args.resolve_request
        print(json.dumps(resolve_access_request(rq_id, rq_act)))
        return

    if args.trust_mac:
        print(json.dumps(trust_device_mac(args.trust_mac)))
        return

    if args.relink_device:
        r_uuid, r_mac, r_ip = args.relink_device
        print(json.dumps(relink_rotated_device(r_uuid, r_mac, r_ip)))
        return

    if args.clear_logs:
        print(json.dumps(clear_logs_and_counters()))
        return

    if args.unlock_app:
        u_uuid, u_app, u_min = args.unlock_app
        print(json.dumps(unlock_app(u_uuid, u_app, int(u_min))))
        return

    if args.update_feeds:
        state = load_state()
        res = update_community_feeds(state)
        with state_transaction() as st_tx:
            st_tx["dns_hash"] = ""
        run_sync_cycle(elapsed_sec=0)
        print(json.dumps(res))
        return

    if args.update_asn:
        state = load_state()
        res = update_asn_prefixes_from_bgp(state)
        run_sync_cycle(elapsed_sec=0)
        print(json.dumps(res))
        return

    if args.activity_logs:
        print(json.dumps(get_activity_logs_payload()))
        return

    if args.reserve_dhcp:
        ip_arg, mac_arg, name_arg = args.reserve_dhcp
        print(json.dumps(register_dhcp_reservation(ip_arg, mac_arg, name_arg)))
        return

    if args.discover_devices:
        print(json.dumps(discover_network_devices()))
        return

    if args.adjust_quota:
        uuid, reset_str, bonus_str = args.adjust_quota
        res = adjust_quota(uuid, int(reset_str), int(bonus_str))
        print(json.dumps(res))
        return

    if args.live_status:
        cfg = load_config()
        state = load_state()
        evaluated = evaluate_profiles(cfg, state, elapsed_sec=0)
        try:
            unk_alerts = build_unknown_device_alerts(cfg, state)
        except Exception:
            unk_alerts = []
        print(json.dumps({
            "status": "running" if cfg["general"]["enabled"] == "1" else "disabled",
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "router_clock": datetime.datetime.now().strftime("%a %H:%M %Z"),
            "profiles": list(evaluated.values()),
            "unknown_devices": unk_alerts,
            "access_requests": get_pending_access_requests(),
            "block_portal_url": f"http://{get_primary_lan_ipv4()}:{BLOCK_PORTAL_PORT}/"
        }))
        return

    if args.sync_once:
        res = run_sync_cycle(elapsed_sec=0, coalesce=True)
        print(json.dumps(res))
        return

    if args.daemon:
        run_daemon(args.pidfile)
        return

    parser.print_help()


if __name__ == "__main__":
    main()
