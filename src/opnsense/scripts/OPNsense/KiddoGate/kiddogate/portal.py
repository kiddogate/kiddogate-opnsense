"""KiddoGate LAN-only Block Page, Captive-Portal Responder, iOS WebClip (.mobileconfig), and Child Access Requests."""
import base64
import datetime
import fcntl
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import ssl
import tempfile
import threading
import time
import urllib.parse
import uuid as uuid_lib
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Tuple

REQUESTS_FILE_PATH = "/var/db/kiddogate_requests.json"
BLOCK_PORTAL_PORT = 8088
BLOCK_PORTAL_HTTPS_PORT = 8448
CONFIG_XML_PATH = "/conf/config.xml"
PORTAL_CERT_PATH = "/var/db/kiddogate_portal_cert.pem"
PORTAL_KEY_PATH = "/var/db/kiddogate_portal_key.pem"
PORTAL_SS_CERT_PATH = "/var/db/kiddogate_portal_selfsigned.pem"
PORTAL_SS_KEY_PATH = "/var/db/kiddogate_portal_selfsigned.key"

# Injected runtime hooks from kiddogated.py (avoids circular imports and allows OPNsense/pfSense reuse)
_HOOKS: Dict[str, Any] = {}

def configure_portal(hooks: Dict[str, Any]) -> None:
    _HOOKS.update(hooks)

def log_info(msg: str, enabled: bool = True) -> None:
    fn = _HOOKS.get("log_info")
    if fn: fn(msg, enabled)

import contextlib


def load_config() -> Dict: return _HOOKS["load_config"]()
def load_state() -> Dict: return _HOOKS["load_state"]()
def save_state(st: Dict) -> None: _HOOKS["save_state"](st)


@contextlib.contextmanager
def state_transaction():
    tx_fn = _HOOKS.get("state_transaction")
    if tx_fn is not None:
        with tx_fn() as st:
            yield st
        return
    st = load_state()
    yield st
    save_state(st)
def evaluate_profiles(cfg: Dict, st: Dict, elapsed_sec: int = 0) -> Dict: return _HOOKS["evaluate_profiles"](cfg, st, elapsed_sec=elapsed_sec)
def append_activity_event(st: Dict, target: str, action: str, details: str, log_enabled: bool = True) -> None:
    _HOOKS["append_activity_event"](st, target, action, details, log_enabled)
def clear_expired_pause_in_xml(uid: str, f1: str, f2: str) -> None:
    fn = _HOOKS.get("clear_expired_pause_in_xml")
    if fn: fn(uid, f1, f2)
def run_sync_cycle(elapsed_sec: int = 0) -> Dict: return _HOOKS["run_sync_cycle"](elapsed_sec=elapsed_sec)
def trigger_async_sync() -> None:
    fn = _HOOKS.get("trigger_async_sync")
    if fn:
        fn()
    else:
        run_sync_cycle(elapsed_sec=0)
def get_primary_lan_ipv4() -> str: return _HOOKS["get_primary_lan_ipv4"]()

# ==============================================================================
# KiddoGate Block Page, Captive-Portal Responder & Child Access Requests
# ==============================================================================

def _is_private_or_loopback_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip().split("%")[0])
        return bool(ip_obj.is_private or ip_obj.is_loopback)
    except Exception:
        return False


_REQUESTS_THREAD_LOCK = threading.Lock()


def _read_access_requests_unlocked() -> List[Dict]:
    if not os.path.exists(REQUESTS_FILE_PATH):
        return []
    try:
        with open(REQUESTS_FILE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return data
    except Exception:
        pass
    return []


def _write_access_requests_unlocked(reqs: List[Dict]) -> None:
    os.makedirs(os.path.dirname(REQUESTS_FILE_PATH), exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(REQUESTS_FILE_PATH), prefix=".pc_req_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tf:
            json.dump(reqs[-50:], tf, indent=2)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, REQUESTS_FILE_PATH)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def load_access_requests() -> List[Dict]:
    return _read_access_requests_unlocked()


def save_access_requests(reqs: List[Dict]) -> None:
    try:
        os.makedirs(os.path.dirname(REQUESTS_FILE_PATH), exist_ok=True)
        lock_path = REQUESTS_FILE_PATH + ".lock"
        with _REQUESTS_THREAD_LOCK:
            with open(lock_path, "a+", encoding="utf-8") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                try:
                    _write_access_requests_unlocked(reqs)
                finally:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    except Exception as exc:
        log_info(f"Failed saving access requests: {exc}")


def get_pending_access_requests() -> List[Dict]:
    now_ts = time.time()
    out: List[Dict] = []
    for r in load_access_requests():
        if not isinstance(r, dict):
            continue
        if r.get("status") != "pending":
            continue
        if now_ts - float(r.get("created_ts", 0) or 0) > 12 * 3600:
            continue
        out.append(r)
    out.sort(key=lambda x: float(x.get("created_ts", 0) or 0), reverse=True)
    return out


def create_access_request(client_ip: str, profile_uid: str, profile_name: str, device_name: str,
                          reason_code: str, req_type: str, requested_host: str, note: str,
                          requested_app: str = "") -> Dict:
    now_ts = time.time()
    clean_req_type = req_type if req_type in ("extra_15", "extra_30", "unblock", "unlock_app") else "extra_15"
    clean_app = re.sub(r"[^a-z0-9_-]", "", str(requested_app or "").strip().lower())[:32]
    if clean_req_type == "unlock_app" and not clean_app:
        clean_req_type = "unblock"
    clean_host = re.sub(r"[^a-zA-Z0-9._:-]", "", str(requested_host or "").strip())[:120]
    clean_note = re.sub(r"[\r\n\t]+", " ", str(note or "").strip())[:120]
    req_id = uuid_lib.uuid4().hex[:12]

    # Atomic read-check-modify-write under cross-process flock (released BEFORE any state/webhook work)
    os.makedirs(os.path.dirname(REQUESTS_FILE_PATH), exist_ok=True)
    lock_path = REQUESTS_FILE_PATH + ".lock"
    with _REQUESTS_THREAD_LOCK:
        with open(lock_path, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                reqs = _read_access_requests_unlocked()
                # Rate-limit: at most 1 pending request per 180 seconds per profile/IP so kids cannot spam
                for r in reqs:
                    if r.get("status") == "pending" and (r.get("profile_uuid") == profile_uid or r.get("client_ip") == client_ip):
                        age = now_ts - float(r.get("created_ts", 0) or 0)
                        if age < 180:
                            wait_s = max(1, int(180 - age))
                            return {"result": "rate_limited", "message": f"You already sent a request. Please wait {wait_s}s before sending another."}

                entry = {
                    "id": req_id,
                    "profile_uuid": profile_uid,
                    "profile_name": profile_name or "Managed Child",
                    "device_name": device_name or client_ip,
                    "client_ip": client_ip,
                    "block_reason": reason_code,
                    "request_type": clean_req_type,
                    "requested_app": clean_app,
                    "requested_host": clean_host,
                    "note": clean_note,
                    "status": "pending",
                    "created_ts": int(now_ts),
                    "created_at": datetime.datetime.now().strftime("%H:%M")
                }
                reqs.append(entry)
                _write_access_requests_unlocked(reqs)
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    app_disp = clean_app.capitalize() if clean_app else ""
    try:
        with state_transaction() as state:
            act_lbl = f"unlock {app_disp}" if (clean_req_type == "unlock_app" and app_disp) else clean_req_type.replace("_", " ")
            append_activity_event(
                state,
                profile_name or device_name or client_ip,
                "Access Request Sent",
                f"{device_name or client_ip} requested {act_lbl}"
                + (f" ({clean_host})" if clean_host and not app_disp else "")
                + (f": {clean_note}" if clean_note else ""),
                True
            )
    except Exception:
        pass
    try:
        wh_fn = _HOOKS.get("send_webhook")
        if wh_fn:
            if clean_req_type == "unlock_app" and app_disp:
                req_lbl = f"Unlock {app_disp}"
            elif clean_req_type == "extra_30":
                req_lbl = "+30 min"
            elif clean_req_type == "unblock":
                req_lbl = "Resume/Unblock"
            else:
                req_lbl = "+15 min"
            wh_msg = f"{profile_name or 'Child'} ({device_name or client_ip}) requested {req_lbl}" + (f" for {clean_host}" if clean_host and not app_disp else "") + (f": \"{clean_note}\"" if clean_note else "")
            try:
                wh_fn("KiddoGate Access Request", wh_msg, False, "access_requests")
            except TypeError:
                wh_fn("KiddoGate Access Request", wh_msg, False)
    except Exception:
        pass
    return {"result": "ok", "id": req_id, "message": "Request sent to your parent!"}


def resolve_access_request(req_id: str, action: str) -> Dict:
    req_id = re.sub(r"[^a-zA-Z0-9_-]", "", str(req_id or "").strip())
    action = str(action or "").strip().lower()
    if not req_id or action not in ("approve_15", "approve_30", "approve_resume", "dismiss"):
        return {"result": "failed", "reason": "Invalid request ID or action"}

    mins = 15 if action == "approve_15" else (30 if action == "approve_30" else 60)
    new_status = "dismissed" if action == "dismiss" else "approved"

    # Atomic read-check(pending)-transition-write under cross-process flock (released BEFORE sync/state work)
    os.makedirs(os.path.dirname(REQUESTS_FILE_PATH), exist_ok=True)
    lock_path = REQUESTS_FILE_PATH + ".lock"
    target_snap: Optional[Dict] = None
    with _REQUESTS_THREAD_LOCK:
        with open(lock_path, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                reqs = _read_access_requests_unlocked()
                target = None
                for r in reqs:
                    if r.get("id") == req_id:
                        target = r
                        break
                if not target:
                    return {"result": "failed", "reason": "Access request not found"}
                if target.get("status") != "pending":
                    return {
                        "result": "failed",
                        "reason": f"Access request already {target.get('status')}",
                        "status": target.get("status"),
                    }
                target["status"] = new_status
                if new_status == "approved":
                    target["granted_minutes"] = mins
                target["resolved_at"] = datetime.datetime.now().strftime("%H:%M")
                _write_access_requests_unlocked(reqs)
                target_snap = dict(target)
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    if new_status == "dismissed":
        return {"result": "ok", "status": "dismissed"}

    prof_uid = (target_snap or {}).get("profile_uuid", "")
    prof_name = (target_snap or {}).get("profile_name", "Profile")
    req_app = re.sub(r"[^a-z0-9_-]", "", str((target_snap or {}).get("requested_app") or "").strip().lower())
    if prof_uid:
        if (target_snap or {}).get("request_type") != "unlock_app" and action == "approve_resume":
            clear_expired_pause_in_xml(prof_uid, "paused", "paused_until")
        with state_transaction() as state:
            if (target_snap or {}).get("request_type") == "unlock_app" and req_app:
                state.setdefault("temp_app_unlocks", {}).setdefault(prof_uid, {})[req_app] = time.time() + (mins * 60)
                append_activity_event(
                    state,
                    prof_name,
                    "App Unlock Approved",
                    f"Parent unlocked {req_app.capitalize()} for +{mins}m for {(target_snap or {}).get('device_name', prof_name)}.",
                    True
                )
            else:
                state.setdefault("temp_bypass_until", {})[prof_uid] = time.time() + (mins * 60)
                append_activity_event(
                    state,
                    prof_name,
                    "Access Request Approved",
                    f"Parent granted +{mins}m temporary access to {(target_snap or {}).get('device_name', prof_name)}.",
                    True
                )
        trigger_async_sync()

    return {"result": "ok", "status": "approved", "granted_minutes": mins}


# Fast 5-second in-memory snapshot cache so port 8088 never forks arp/ndp or parses config.xml per HTTP hit
_PORTAL_SNAP_LOCK = threading.Lock()
_PORTAL_SNAP: Dict[str, Any] = {"ts": 0.0, "evaluated": {}}
_PORTAL_CONCURRENCY = threading.Semaphore(16)


def _get_portal_evaluated_snapshot() -> Dict:
    now_t = time.time()
    with _PORTAL_SNAP_LOCK:
        if now_t - float(_PORTAL_SNAP.get("ts", 0.0)) < 5.0 and isinstance(_PORTAL_SNAP.get("evaluated"), dict):
            return _PORTAL_SNAP["evaluated"]
    cfg = load_config()
    state = load_state()
    ev = evaluate_profiles(cfg, state, elapsed_sec=0)
    with _PORTAL_SNAP_LOCK:
        _PORTAL_SNAP["ts"] = time.time()
        _PORTAL_SNAP["evaluated"] = ev
    return ev


def _lookup_client_portal_context(client_ip: str) -> Dict:
    """Resolve ONLY the requesting LAN client's own KiddoGate profile and block reason."""
    evaluated = _get_portal_evaluated_snapshot()
    for uid, prof in evaluated.items():
        if client_ip in prof.get("device_ips", []):
            dev_name = client_ip
            dev_indiv_paused = client_ip in prof.get("paused_device_ips", [])
            for d in prof.get("device_objects", []):
                if isinstance(d, dict) and d.get("ip") == client_ip:
                    dev_name = d.get("name") or d.get("tracked_hostname") or client_ip
                    break
            eff = prof.get("effective_state", "allowed")
            is_blocked = eff in ("paused", "bedtime", "quota_exceeded") or dev_indiv_paused
            reason_code = "device_paused" if (dev_indiv_paused and eff == "allowed") else eff
            return {
                "matched": True,
                "client_ip": client_ip,
                "profile_uuid": uid,
                "profile_name": prof.get("name", "Child Profile"),
                "device_name": dev_name,
                "effective_state": eff,
                "reason_code": reason_code,
                "is_blocked": is_blocked,
                "paused_until": prof.get("paused_until", ""),
                "active_schedule": prof.get("active_schedule", ""),
                "active_schedule_end": prof.get("active_schedule_end", ""),
                "temp_bypass_until": prof.get("temp_bypass_until", ""),
                "used_minutes": prof.get("used_minutes", 0),
                "daily_quota_minutes": prof.get("daily_quota_minutes", 0),
                "homework_until": prof.get("homework_until", ""),
                "blocked_services": prof.get("blocked_services", []),
                "blocked_categories": prof.get("blocked_categories", []),
                "app_quotas_status": prof.get("app_quotas_status", []),
                "router_clock": datetime.datetime.now().strftime("%a %H:%M %Z")
            }
    return {
        "matched": False,
        "client_ip": client_ip,
        "profile_uuid": "",
        "profile_name": "Unassigned Device",
        "device_name": client_ip,
        "effective_state": "allowed",
        "reason_code": "allowed",
        "is_blocked": False,
        "router_clock": datetime.datetime.now().strftime("%a %H:%M %Z")
    }


def _render_block_portal_html(ctx: Dict, requested_host: str = "") -> str:
    prof_name = html.escape(str(ctx.get("profile_name") or "Family Device"))
    dev_name = html.escape(str(ctx.get("device_name") or ctx.get("client_ip") or ""))
    clock_str = html.escape(str(ctx.get("router_clock") or ""))
    reason = str(ctx.get("reason_code") or "allowed")
    clean_host = html.escape(re.sub(r"[^a-zA-Z0-9._:-]", "", str(requested_host or "").strip())[:100])

    if reason in ("paused", "device_paused"):
        icon = "⏸️"
        badge_cls = "badge-red"
        badge_txt = "INTERNET PAUSED"
        title = "Internet Access Is Paused"
        until_s = ctx.get("paused_until") or ""
        desc = (f"Access for <strong>{prof_name}</strong> is paused by KiddoGate"
                + (f" until <strong>{html.escape(until_s)}</strong>." if until_s else " by a parent."))
    elif reason == "bedtime":
        icon = "🌙"
        badge_cls = "badge-purple"
        badge_txt = "BEDTIME SCHEDULE"
        title = "It's Bedtime — Internet Is Resting"
        sched_name = html.escape(str(ctx.get("active_schedule") or "Bedtime"))
        sched_end = html.escape(str(ctx.get("active_schedule_end") or ""))
        desc = (f"<strong>{sched_name}</strong> is active for <strong>{prof_name}</strong>."
                + (f" Internet automatically resumes at <strong>{sched_end}</strong>." if sched_end else ""))
    elif reason == "quota_exceeded":
        icon = "⏱️"
        badge_cls = "badge-amber"
        badge_txt = "DAILY LIMIT REACHED"
        title = "Daily Screen-Time Limit Reached"
        used_m = ctx.get("used_minutes", 0)
        lim_m = ctx.get("daily_quota_minutes", 0)
        desc = f"<strong>{prof_name}</strong> has used <strong>{used_m}m</strong> of today's <strong>{lim_m}m</strong> daily screen-time allowance."
    elif reason == "homework":
        icon = "📚"
        badge_cls = "badge-blue"
        badge_txt = "HOMEWORK / FOCUS MODE"
        title = "Homework Mode Is Active"
        hw_until = html.escape(str(ctx.get("homework_until") or ""))
        desc = (f"Distracting apps and games are paused for <strong>{prof_name}</strong> so you can focus on schoolwork"
                + (f" until <strong>{hw_until}</strong>." if hw_until else "."))
    else:
        icon = "🛡️"
        badge_cls = "badge-green"
        badge_txt = "PROTECTED BY KIDDOGATE"
        title = "Internet Access Is Active"
        bypass_u = html.escape(str(ctx.get("temp_bypass_until") or ""))
        if bypass_u:
            desc = f"Parent-approved extra time is active for <strong>{prof_name}</strong> until <strong>{bypass_u}</strong>."
        elif ctx.get("matched"):
            desc = f"<strong>{prof_name}</strong> is currently online and protected by KiddoGate policies."
        else:
            desc = "This device is connected to your home network protected by KiddoGate."

    stats_html = ""
    if ctx.get("matched"):
        used_m = ctx.get("used_minutes", 0)
        lim_m = ctx.get("daily_quota_minutes", 0)
        quota_txt = f"{used_m}m / {lim_m}m" if lim_m > 0 else f"{used_m}m (Unlimited)"
        stats_html += f'<div class="stat-row"><span>Device</span><strong>{dev_name}</strong></div>'
        stats_html += f'<div class="stat-row"><span>Screen Time Today</span><strong>{html.escape(quota_txt)}</strong></div>'
        if clean_host and clean_host not in ("kiddogate.lan", "ask.kiddogate.lan", "blocked.kiddogate.lan"):
            stats_html += f'<div class="stat-row"><span>Requested Site</span><strong>{clean_host}</strong></div>'

        exceeded_apps = [aq for aq in (ctx.get("app_quotas_status") or []) if aq.get("exceeded")]
        if exceeded_apps:
            pills = "".join(
                f'<button type="button" class="pill pill-red pill-btn" onclick="sendReq(\'unlock_app\', \'{html.escape(str(a["app"]).lower())}\')">🔓 {html.escape(str(a["app"]).capitalize())}: {a["used_minutes"]}m / {a["limit_minutes"]}m</button>'
                for a in exceeded_apps
            )
            stats_html += f'<div class="section-lbl">App Limits Reached (Tap to Request Unlock)</div><div class="pills">{pills}</div>'

        blk_svcs = ctx.get("blocked_services") or []
        if blk_svcs:
            pills = "".join(
                f'<button type="button" class="pill pill-btn" onclick="sendReq(\'unlock_app\', \'{html.escape(str(s).lower())}\')">🔓 {html.escape(str(s).capitalize())}</button>'
                for s in blk_svcs[:12]
            )
            stats_html += f'<div class="section-lbl">Restricted Apps (Tap to Ask Parent)</div><div class="pills">{pills}</div>'

    req_form_html = ""
    if ctx.get("matched"):
        req_form_html = f"""
        <div class="req-box" id="reqBox">
          <div class="req-title">🙋 Need More Time or Access?</div>
          <div class="req-sub">Send a quick request directly to your parent's KiddoGate app.</div>
          <div class="btn-row">
            <button type="button" class="btn btn-primary" onclick="sendReq('extra_15')">+15 Min</button>
            <button type="button" class="btn btn-primary" onclick="sendReq('extra_30')">+30 Min</button>
            <button type="button" class="btn btn-ghost" onclick="sendReq('unblock')">Ask to Resume</button>
          </div>
          <input type="text" id="reqNote" maxlength="120" placeholder="Optional note (e.g., finishing math homework)..." />
          <div id="reqMsg" class="req-msg"></div>
        </div>
        """

    req_host_js = (
        json.dumps(str(requested_host or "")[:100])
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1" />
<meta name="apple-mobile-web-app-capable" content="yes" />
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
<meta name="apple-mobile-web-app-title" content="KiddoGate" />
<meta name="theme-color" content="#0b1120" />
<link rel="manifest" href="/manifest.json" />
<link rel="apple-touch-icon" href="/apple-touch-icon.png" />
<title>KiddoGate — Ask Parent</title>
<style>
  :root {{ --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#f3f4f6; --muted:#9ca3af; --accent:#38bdf8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; min-height:100vh; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
         background:radial-gradient(circle at top,#1e293b 0%,#0b1120 65%); color:var(--text);
         display:flex; align-items:center; justify-content:center; padding:20px; }}
  .card {{ width:100%; max-width:460px; background:var(--card); border:1px solid var(--border);
           border-radius:20px; padding:26px 22px; box-shadow:0 24px 60px rgba(0,0,0,0.45); text-align:center; }}
  .brand {{ font-size:12px; font-weight:700; letter-spacing:0.12em; text-transform:uppercase; color:var(--accent); margin-bottom:10px; }}
  .icon {{ font-size:52px; line-height:1; margin:6px 0 12px; }}
  .badge {{ display:inline-block; padding:4px 12px; border-radius:999px; font-size:11px; font-weight:700; letter-spacing:0.06em; margin-bottom:12px; }}
  .badge-red {{ background:rgba(239,68,68,0.18); color:#f87171; border:1px solid rgba(239,68,68,0.35); }}
  .badge-purple {{ background:rgba(168,85,247,0.18); color:#c084fc; border:1px solid rgba(168,85,247,0.35); }}
  .badge-amber {{ background:rgba(245,158,11,0.18); color:#fbbf24; border:1px solid rgba(245,158,11,0.35); }}
  .badge-blue {{ background:rgba(56,189,248,0.18); color:#38bdf8; border:1px solid rgba(56,189,248,0.35); }}
  .badge-green {{ background:rgba(34,197,94,0.18); color:#4ade80; border:1px solid rgba(34,197,94,0.35); }}
  h1 {{ margin:0 0 8px; font-size:22px; font-weight:700; }}
  p.desc {{ margin:0 0 18px; color:var(--muted); font-size:14px; line-height:1.5; }}
  p.desc strong {{ color:var(--text); }}
  .stats {{ background:#0f172a; border:1px solid var(--border); border-radius:14px; padding:12px 14px; text-align:left; margin-bottom:16px; }}
  .stat-row {{ display:flex; justify-content:space-between; gap:10px; padding:6px 0; font-size:13px; border-bottom:1px solid rgba(255,255,255,0.05); }}
  .stat-row:last-child {{ border-bottom:none; }}
  .stat-row span {{ color:var(--muted); }}
  .section-lbl {{ font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); margin:10px 0 6px; }}
  .pills {{ display:flex; flex-wrap:wrap; gap:6px; }}
  .pill {{ font-size:11px; padding:3px 9px; border-radius:999px; background:#1e293b; color:#cbd5e1; border:1px solid #334155; }}
  .pill-red {{ background:rgba(239,68,68,0.15); color:#fca5a5; border-color:rgba(239,68,68,0.35); }}
  .req-box {{ background:#0f172a; border:1px solid var(--border); border-radius:14px; padding:14px; text-align:left; }}
  .req-title {{ font-size:14px; font-weight:700; margin-bottom:4px; }}
  .req-sub {{ font-size:12px; color:var(--muted); margin-bottom:10px; }}
  .btn-row {{ display:grid; grid-template-columns:1fr 1fr 1fr; gap:8px; margin-bottom:10px; }}
  .btn {{ border:none; border-radius:10px; padding:10px 8px; font-size:13px; font-weight:700; cursor:pointer; transition:transform 0.1s; }}
  .btn:active {{ transform:scale(0.96); }}
  .btn-primary {{ background:#0284c7; color:#fff; }}
  .btn-ghost {{ background:#1e293b; color:#e2e8f0; border:1px solid #334155; }}
  input[type=text] {{ width:100%; padding:10px 12px; border-radius:10px; border:1px solid #334155; background:#111827; color:#f3f4f6; font-size:13px; outline:none; }}
  .req-msg {{ margin-top:8px; font-size:12px; font-weight:600; min-height:16px; color:#38bdf8; }}
  .foot {{ margin-top:16px; font-size:11px; color:#64748b; display:flex; justify-content:space-between; }}
  .pill-btn {{ cursor:pointer; font-family:inherit; transition:transform .12s,border-color .12s; }}
  .pill-btn:hover,.pill-btn:active {{ border-color:#38bdf8; color:#f8fafc; transform:scale(0.97); }}
  .hs-tip {{ margin-top:14px; padding:10px 12px; border-radius:12px; background:rgba(56,189,248,0.08); border:1px solid rgba(56,189,248,0.22); font-size:12px; color:#94a3b8; line-height:1.45; }}
</style>
</head>
<body>
  <div class="card">
    <div style="display:flex; align-items:center; justify-content:center; gap:9px; margin-bottom:10px;">
      <svg width="36" height="36" viewBox="0 0 128 128" fill="none" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <linearGradient id="kgS" x1="20" y1="10" x2="108" y2="118" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#0ea5e9"/><stop offset="50%" stop-color="#14b8a6"/><stop offset="100%" stop-color="#22c55e"/>
          </linearGradient>
          <mask id="kgC">
            <rect width="128" height="128" fill="white"/>
            <path d="M40 40 A32 32 0 0 1 88 40" stroke="black" stroke-width="7" stroke-linecap="round" fill="none"/>
            <path d="M49 50 A20 20 0 0 1 79 50" stroke="black" stroke-width="7" stroke-linecap="round" fill="none"/>
            <circle cx="63" cy="63" r="9.5" fill="black"/>
            <path d="M41 94 L46 80 C48 75 52.5 72.5 58 72.5 H65 C62.8 76.2 62 80.5 63.6 85 C60.8 87.5 59.5 91.2 59.5 96.5 V107.5 C51.5 103.8 45 99.5 41 94 Z" fill="black"/>
            <circle cx="77" cy="76.5" r="7" fill="black"/>
            <path d="M64.5 107.5 V97.5 C64.5 89.5 69.5 85 77 85 C83.8 85 88.2 88.8 89.5 94 C85 99.5 75.2 104.5 64.5 107.5 Z" fill="black"/>
          </mask>
        </defs>
        <path d="M64 8 C68 8 99 19 103 23 C107 27 107 32 107 38 V66 C107 93 88 112 64 123 C40 112 21 93 21 66 V38 C21 32 21 27 25 23 C29 19 60 8 64 8 Z" fill="url(#kgS)" mask="url(#kgC)"/>
      </svg>
      <div style="font-size:18px; font-weight:800; letter-spacing:-0.01em; color:#f8fafc;">Kiddo<span style="color:#38bdf8;">Gate</span></div>
    </div>
    <div class="icon">{icon}</div>
    <div class="badge {badge_cls}">{badge_txt}</div>
    <h1>{title}</h1>
    <p class="desc">{desc}</p>
    {f'<div class="stats">{stats_html}</div>' if stats_html else ''}
    {req_form_html}
    <div id="hsTip" class="hs-tip">📲 <strong>Tip:</strong> Tap <strong>Share → Add to Home Screen</strong> to keep a 1-tap <strong>KiddoGate</strong> icon on this device.</div>
    <div class="foot"><span>Profile: {prof_name}</span><span>🕒 {clock_str}</span></div>
  </div>
<script>
if (window.navigator.standalone || (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches)) {{
  const t = document.getElementById('hsTip'); if (t) t.style.display = 'none';
}}
const REQ_HOST = {req_host_js};
async function sendReq(reqType, appId) {{
  const msgEl = document.getElementById('reqMsg');
  const noteEl = document.getElementById('reqNote');
  if (msgEl) {{ msgEl.style.color = '#38bdf8'; msgEl.textContent = appId ? ('Requesting unlock for ' + appId + '...') : 'Sending request to parent...'; }}
  try {{
    const r = await fetch('/request', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ request_type: reqType, requested_app: appId || '', host: REQ_HOST, note: noteEl ? noteEl.value : '' }})
    }});
    const d = await r.json();
    if (d.result === 'ok') {{
      msgEl.style.color = '#4ade80';
      msgEl.textContent = '✅ Request sent! This page will automatically refresh when approved.';
      if (noteEl) noteEl.value = '';
    }} else {{
      msgEl.style.color = '#fbbf24';
      msgEl.textContent = d.message || 'Could not send request.';
    }}
  }} catch (e) {{
    if (msgEl) {{ msgEl.style.color = '#f87171'; msgEl.textContent = 'Connection error. Please try again.'; }}
  }}
}}
const WAS_BLOCKED = {json.dumps(bool(ctx.get("is_blocked")))};
if (WAS_BLOCKED) {{
  setInterval(async () => {{
    try {{
      const r = await fetch('/status');
      const d = await r.json();
      if (d && d.is_blocked === false) location.reload();
    }} catch (e) {{}}
  }}, 10000);
}}
</script>
</body>
</html>"""


class _KiddoGateHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _is_kids_portal_enabled() -> bool:
    try:
        cfg = load_config() if _HOOKS.get("load_config") else {}
        return str((cfg.get("general") or {}).get("kids_portal_enabled", "1")) != "0"
    except Exception:
        return True


def _get_portal_tls_settings() -> Tuple[bool, str, str]:
    try:
        cfg = load_config() if _HOOKS.get("load_config") else {}
        g = cfg.get("general") or {}
        en = str(g.get("kids_portal_enabled", "1")) != "0"
        mode = str(g.get("kids_portal_tls_mode", "http") or "http").strip().lower()
        certref = str(g.get("kids_portal_certref", "") or "").strip()
        return en, mode, certref
    except Exception:
        return True, "http", ""


def _write_pem_0600(path: str, data: bytes) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _export_opnsense_cert(certref: str) -> Tuple[str, str]:
    """Export a certificate + optional CA chain + private key from OPNsense /conf/config.xml."""
    if not os.path.exists(CONFIG_XML_PATH):
        return "", ""
    try:
        root = ET.parse(CONFIG_XML_PATH).getroot()
        target_ref = certref
        if not target_ref:
            target_ref = (root.findtext("./system/webgui/ssl-certref") or "").strip()
        if not target_ref:
            return "", ""
        cert_el = None
        for c in root.findall("./cert"):
            if (c.findtext("refid") or "").strip() == target_ref:
                cert_el = c
                break
        if cert_el is None:
            return "", ""
        crt_b64 = (cert_el.findtext("crt") or "").strip()
        prv_b64 = (cert_el.findtext("prv") or "").strip()
        if not crt_b64 or not prv_b64:
            return "", ""
        crt_pem = base64.b64decode(crt_b64)
        prv_pem = base64.b64decode(prv_b64)
        caref = (cert_el.findtext("caref") or "").strip()
        if caref:
            for ca in root.findall("./ca"):
                if (ca.findtext("refid") or "").strip() == caref:
                    ca_b64 = (ca.findtext("crt") or "").strip()
                    if ca_b64:
                        crt_pem = crt_pem.rstrip() + b"\n" + base64.b64decode(ca_b64).strip() + b"\n"
                    break
        _write_pem_0600(PORTAL_CERT_PATH, crt_pem)
        _write_pem_0600(PORTAL_KEY_PATH, prv_pem)
        return PORTAL_CERT_PATH, PORTAL_KEY_PATH
    except Exception as exc:
        log_info(f"Could not export OPNsense certificate {certref}: {exc}")
        return "", ""


def _ensure_self_signed_cert() -> Tuple[str, str]:
    """Generate a local self-signed ECDSA P-256 certificate for LAN HTTPS Kids Portal if needed."""
    if os.path.exists(PORTAL_SS_CERT_PATH) and os.path.exists(PORTAL_SS_KEY_PATH):
        return PORTAL_SS_CERT_PATH, PORTAL_SS_KEY_PATH
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        key = ec.generate_private_key(ec.SECP256R1())
        lan_ip = get_primary_lan_ipv4() if _HOOKS.get("get_primary_lan_ipv4") else "192.168.1.1"
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"KiddoGate Portal ({lan_ip})"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "KiddoGate"),
        ])
        now_u = datetime.datetime.now(datetime.timezone.utc)
        san_list: List[Any] = [x509.DNSName("kiddogate.lan"), x509.DNSName("ask.kiddogate.lan"), x509.DNSName("localhost")]
        try:
            san_list.append(x509.IPAddress(ipaddress.ip_address(lan_ip)))
        except Exception:
            pass
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now_u - datetime.timedelta(days=1))
            .not_valid_after(now_u + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
            .sign(key, hashes.SHA256())
        )
        crt_pem = cert.public_bytes(serialization.Encoding.PEM)
        prv_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        _write_pem_0600(PORTAL_SS_CERT_PATH, crt_pem)
        _write_pem_0600(PORTAL_SS_KEY_PATH, prv_pem)
        return PORTAL_SS_CERT_PATH, PORTAL_SS_KEY_PATH
    except Exception as exc:
        log_info(f"Could not generate self-signed Kids Portal cert: {exc}")
        return "", ""


def _resolve_portal_tls_cert(tls_mode: str, certref: str) -> Tuple[str, str]:
    if tls_mode == "custom_cert" and certref:
        c, k = _export_opnsense_cert(certref)
        if c and k:
            return c, k
    if tls_mode in ("self_signed", "custom_cert"):
        c, k = _export_opnsense_cert(certref if tls_mode == "custom_cert" else "")
        if c and k:
            return c, k
        return _ensure_self_signed_cert()
    return "", ""


def start_block_portal_server(stop_event: threading.Event) -> None:
    """
    Start lightweight LAN-only HTTP server on port 8088 for KiddoGate Block Page,
    native OS captive-portal popups (iOS/Android/Windows), and child Access Requests.
    Strictly rejects non-RFC1918/non-loopback clients and exposes zero OPNsense admin data.
    """
    CAPTIVE_PATHS = {
        "/hotspot-detect.html", "/library/test/success.html", "/generate_204",
        "/gen_204", "/connecttest.txt", "/ncsi.txt", "/canonical.html", "/success.txt",
        "/redirect", "/kindle-wifi/wifistub.html", "/mobile/status.php", "/check_network_status.txt"
    }

    class PortalHandler(BaseHTTPRequestHandler):
        timeout = 5.0

        def setup(self):
            super().setup()
            self.connection.settimeout(5.0)

        def log_message(self, fmt, *args):
            return

        def _send_sec_headers(self):
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; manifest-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")

        def _client_ip(self) -> str:
            return str(self.client_address[0] or "").strip()

        def do_GET(self):
            if not _PORTAL_CONCURRENCY.acquire(blocking=False):
                self.send_response(503)
                self.end_headers()
                return
            try:
                self._handle_get()
            finally:
                _PORTAL_CONCURRENCY.release()

        def _handle_get(self):
            cip = self._client_ip()
            if not _is_private_or_loopback_ip(cip):
                self.send_response(403)
                self._send_sec_headers()
                self.end_headers()
                self.wfile.write(b"Forbidden")
                return

            parsed = urllib.parse.urlparse(self.path)
            path_l = (parsed.path or "/").lower()
            qs = urllib.parse.parse_qs(parsed.query or "")
            host_hdr = (self.headers.get("Host") or "").split(":")[0].strip().lower()
            orig_host = (qs.get("from", [""])[0] or host_hdr).strip()

            if path_l != "/kiddogate.mobileconfig" and not _is_kids_portal_enabled():
                self.send_response(404)
                self._send_sec_headers()
                self.end_headers()
                return

            if path_l == "/manifest.json":
                man = json.dumps({
                    "name": "KiddoGate — Ask Parent",
                    "short_name": "KiddoGate",
                    "start_url": "/",
                    "display": "standalone",
                    "background_color": "#0b1120",
                    "theme_color": "#0b1120",
                    "icons": [{"src": "/apple-touch-icon.png", "sizes": "180x180", "type": "image/png"}],
                }).encode("utf-8")
                self.send_response(200)
                self._send_sec_headers()
                self.send_header("Content-Type", "application/manifest+json; charset=utf-8")
                self.send_header("Content-Length", str(len(man)))
                self.end_headers()
                self.wfile.write(man)
                return

            if path_l == "/apple-touch-icon.png":
                icon_bytes = b""
                for ic_path in ("/usr/local/www/kiddogate/apple-touch-icon.png", "/usr/local/opnsense/www/kiddogate/apple-touch-icon.png"):
                    if os.path.exists(ic_path):
                        try:
                            with open(ic_path, "rb") as icf:
                                icon_bytes = icf.read()
                            break
                        except Exception:
                            pass
                if icon_bytes:
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Cache-Control", "public, max-age=86400")
                    self.send_header("Content-Length", str(len(icon_bytes)))
                    self.end_headers()
                    self.wfile.write(icon_bytes)
                else:
                    self.send_response(404)
                    self.end_headers()
                return

            if path_l == "/kiddogate.mobileconfig":
                # Pin target URL strictly to the router's primary LAN IP (prevents Host header spoofing)
                lan_ip = get_primary_lan_ipv4()
                req_host = lan_ip
                target_url = f"https://{req_host}/kiddogate/index.php"
                icon_b64 = ""
                for ic_path in ("/usr/local/www/kiddogate/apple-touch-icon.png", "/usr/local/opnsense/www/kiddogate/apple-touch-icon.png"):
                    if os.path.exists(ic_path):
                        try:
                            with open(ic_path, "rb") as icf:
                                raw_b64 = base64.b64encode(icf.read()).decode("ascii")
                            icon_b64 = "\n".join(raw_b64[i:i+68] for i in range(0, len(raw_b64), 68))
                            break
                        except Exception:
                            pass
                root_uuid = str(uuid_lib.uuid5(uuid_lib.NAMESPACE_DNS, f"kiddogate-root-{req_host}")).upper()
                clip_uuid = str(uuid_lib.uuid5(uuid_lib.NAMESPACE_DNS, f"kiddogate-clip-{req_host}")).upper()
                xml_url = html.escape(target_url, quote=True)
                xml_host = html.escape(req_host, quote=True)
                plist_xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                    '<plist version="1.0">\n<dict>\n'
                    '  <key>PayloadContent</key>\n  <array>\n    <dict>\n'
                    '      <key>FullScreen</key>\n      <true/>\n'
                    + (f'      <key>Icon</key>\n      <data>\n{icon_b64}\n      </data>\n' if icon_b64 else '')
                    + '      <key>IsRemovable</key>\n      <true/>\n'
                    '      <key>Label</key>\n      <string>KiddoGate</string>\n'
                    f'      <key>PayloadDescription</key>\n      <string>KiddoGate Home Screen app for {xml_host}</string>\n'
                    '      <key>PayloadDisplayName</key>\n      <string>KiddoGate Web App</string>\n'
                    '      <key>PayloadIdentifier</key>\n      <string>com.kiddogate.webclip.app</string>\n'
                    '      <key>PayloadType</key>\n      <string>com.apple.webClip.managed</string>\n'
                    f'      <key>PayloadUUID</key>\n      <string>{clip_uuid}</string>\n'
                    '      <key>PayloadVersion</key>\n      <integer>1</integer>\n'
                    '      <key>Precomposed</key>\n      <true/>\n'
                    f'      <key>URL</key>\n      <string>{xml_url}</string>\n'
                    '    </dict>\n  </array>\n'
                    '  <key>PayloadDescription</key>\n  <string>Adds the KiddoGate Home Screen icon in full-screen mode.</string>\n'
                    '  <key>PayloadDisplayName</key>\n  <string>KiddoGate Home Screen Icon</string>\n'
                    '  <key>PayloadIdentifier</key>\n  <string>com.kiddogate.webclip.profile</string>\n'
                    '  <key>PayloadOrganization</key>\n  <string>KiddoGate</string>\n'
                    '  <key>PayloadRemovalDisallowed</key>\n  <false/>\n'
                    '  <key>PayloadType</key>\n  <string>Configuration</string>\n'
                    f'  <key>PayloadUUID</key>\n  <string>{root_uuid}</string>\n'
                    '  <key>PayloadVersion</key>\n  <integer>1</integer>\n'
                    '</dict>\n</plist>\n'
                ).encode("utf-8")
                self.send_response(200)
                self._send_sec_headers()
                self.send_header("Content-Type", "application/x-apple-aspen-config; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="KiddoGate.mobileconfig"')
                self.send_header("Content-Length", str(len(plist_xml)))
                self.end_headers()
                self.wfile.write(plist_xml)
                return

            ctx = _lookup_client_portal_context(cip)

            if path_l == "/capport":
                # RFC 8910 Captive Portal API JSON for modern iOS 14+ / Android 11+ / macOS sheets
                lan_ip = get_primary_lan_ipv4()
                en_p, tls_m, _ = _get_portal_tls_settings()
                portal_url = (
                    f"https://{lan_ip}:{BLOCK_PORTAL_HTTPS_PORT}/blocked"
                    if (en_p and tls_m in ("self_signed", "custom_cert"))
                    else f"http://{lan_ip}:{BLOCK_PORTAL_PORT}/blocked"
                )
                cap_obj = (
                    {
                        "captive": True,
                        "user-portal-url": portal_url,
                        "can-extend-session": True,
                    }
                    if ctx.get("is_blocked")
                    else {"captive": False}
                )
                payload = json.dumps(cap_obj).encode("utf-8")
                self.send_response(200)
                self._send_sec_headers()
                self.send_header("Content-Type", "application/captive+json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if path_l == "/status":
                payload = json.dumps({
                    "is_blocked": ctx.get("is_blocked", False),
                    "effective_state": ctx.get("effective_state", "allowed"),
                    "profile_name": ctx.get("profile_name", ""),
                    "temp_bypass_until": ctx.get("temp_bypass_until", "")
                }).encode("utf-8")
                self.send_response(200)
                self._send_sec_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            # Captive-portal probe handling: redirect blocked devices to trigger native OS sheet
            if path_l in CAPTIVE_PATHS:
                if ctx.get("is_blocked"):
                    lan_ip = get_primary_lan_ipv4()
                    redir = f"http://{lan_ip}:{BLOCK_PORTAL_PORT}/blocked"
                    self.send_response(302)
                    self._send_sec_headers()
                    self.send_header("Location", redir)
                    self.end_headers()
                    return
                if path_l in ("/generate_204", "/gen_204"):
                    self.send_response(204)
                    self.end_headers()
                    return
                ok_body = b"<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"
                if path_l == "/connecttest.txt":
                    ok_body = b"Microsoft Connect Test"
                elif path_l == "/ncsi.txt":
                    ok_body = b"Microsoft NCSI"
                self.send_response(200)
                self.send_header("Content-Type", "text/html" if ok_body.startswith(b"<") else "text/plain")
                self.send_header("Content-Length", str(len(ok_body)))
                self.end_headers()
                self.wfile.write(ok_body)
                return

            body = _render_block_portal_html(ctx, orig_host).encode("utf-8")
            self.send_response(200)
            self._send_sec_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if not _PORTAL_CONCURRENCY.acquire(blocking=False):
                self.send_response(503)
                self.end_headers()
                return
            try:
                self._handle_post()
            finally:
                _PORTAL_CONCURRENCY.release()

        def _handle_post(self):
            cip = self._client_ip()
            if not _is_private_or_loopback_ip(cip):
                self.send_response(403)
                self._send_sec_headers()
                self.end_headers()
                return

            parsed = urllib.parse.urlparse(self.path)
            path_l = (parsed.path or "").lower()

            # Native Mobile App LAN Pairing & E2EE RPC (no self-signed HTTPS cert errors on iOS/Android;
            # all RPC payloads are End-to-End Encrypted with X25519 + ChaCha20-Poly1305 + Ed25519)
            if path_l in ("/api/complete_pairing", "/api/rpc"):
                ctype = (self.headers.get("Content-Type") or "").lower()
                if "application/json" not in ctype:
                    self.send_response(415)
                    self._send_sec_headers()
                    self.end_headers()
                    return
                try:
                    raw_clen = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    raw_clen = 0
                if raw_clen > 262144:
                    err_body = json.dumps({"error": "Payload too large"}).encode("utf-8")
                    self.send_response(413)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_body)))
                    self._send_sec_headers()
                    self.end_headers()
                    self.wfile.write(err_body)
                    return
                try:
                    clen = max(0, raw_clen)
                    raw = self.rfile.read(clen) if clen > 0 else b"{}"
                    body_json = json.loads(raw.decode("utf-8", errors="ignore"))
                    if not isinstance(body_json, dict):
                        body_json = {}
                except Exception:
                    body_json = {}

                status_code = 200
                try:
                    from kiddogate import relay as kg_relay
                    if path_l == "/api/complete_pairing":
                        cfg = load_config() if _HOOKS.get("load_config") else {}
                        relay_url = (cfg.get("general", {}).get("remote_relay_url") or kg_relay.DEFAULT_RELAY_URL).strip()
                        if int(body_json.get("v") or 0) != 2 or not body_json.get("ciphertext"):
                            raise ValueError("Encrypted pairing v2 is required (please update the KiddoGate app to 1.0.2+)")
                        out_obj = kg_relay.complete_pairing_v2(
                            phone_id=str(body_json.get("phone_id") or ""),
                            phone_box_pub=str(body_json.get("phone_box_pub") or ""),
                            nonce_b64=str(body_json.get("nonce") or ""),
                            ciphertext_b64=str(body_json.get("ciphertext") or ""),
                            relay_url=relay_url,
                        )
                    else:
                        if not hasattr(start_block_portal_server, "_lan_dispatcher"):
                            start_block_portal_server._lan_dispatcher = kg_relay.RelayDispatcher()
                        resp_env = start_block_portal_server._lan_dispatcher.handle_rpc_envelope(body_json)
                        if resp_env is None:
                            err_code = getattr(start_block_portal_server._lan_dispatcher, "last_error", "")
                            if err_code == "phone_revoked":
                                status_code = 401
                                out_obj = {
                                    "result": "unauthorized",
                                    "error": "phone_revoked",
                                    "message": "This phone was revoked from the router",
                                }
                            else:
                                status_code = 400
                                out_obj = {
                                    "result": "error",
                                    "error": err_code or "request_rejected",
                                    "message": "Invalid or replayed E2EE envelope",
                                }
                        else:
                            out_obj = resp_env
                except Exception as exc:
                    status_code = 400
                    out_obj = {"result": "error", "message": str(exc)}

                payload = json.dumps(out_obj).encode("utf-8")
                self.send_response(status_code)
                self._send_sec_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if path_l != "/request" or not _is_kids_portal_enabled():
                self.send_response(404)
                self._send_sec_headers()
                self.end_headers()
                return

            ctype = (self.headers.get("Content-Type") or "").lower()
            if "application/json" not in ctype:
                self.send_response(415)
                self._send_sec_headers()
                self.end_headers()
                return

            try:
                clen = min(4096, max(0, int(self.headers.get("Content-Length") or "0")))
                raw = self.rfile.read(clen) if clen > 0 else b"{}"
                data = json.loads(raw.decode("utf-8", errors="ignore"))
                if not isinstance(data, dict):
                    data = {}
            except Exception:
                data = {}

            ctx = _lookup_client_portal_context(cip)
            if not ctx.get("matched"):
                res = {"result": "failed", "message": "This device is not assigned to a managed KiddoGate profile."}
            else:
                res = create_access_request(
                    cip,
                    ctx.get("profile_uuid", ""),
                    ctx.get("profile_name", ""),
                    ctx.get("device_name", cip),
                    ctx.get("reason_code", "blocked"),
                    str(data.get("request_type", "extra_15")),
                    str(data.get("host", "")),
                    str(data.get("note", "")),
                    str(data.get("requested_app", "")),
                )
            payload = json.dumps(res).encode("utf-8")
            self.send_response(200)
            self._send_sec_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    def _serve_loop():
        try:
            srv = _KiddoGateHTTPServer(("0.0.0.0", BLOCK_PORTAL_PORT), PortalHandler)
            srv.timeout = 1.0
            log_info(f"KiddoGate Block Page & Captive-Portal HTTP server listening on LAN port {BLOCK_PORTAL_PORT}.")
            while not stop_event.is_set():
                srv.handle_request()
            srv.server_close()
        except Exception as exc:
            log_info(f"Block portal server error: {exc}")

    def _https_serve_loop():
        srv = None
        active_sig = None
        while not stop_event.is_set():
            en, mode, certref = _get_portal_tls_settings()
            want_https = en and mode in ("self_signed", "custom_cert")
            sig = (mode, certref) if want_https else None
            if sig != active_sig:
                if srv is not None:
                    try:
                        srv.server_close()
                    except Exception:
                        pass
                    srv = None
                active_sig = sig
                if want_https:
                    c_path, k_path = _resolve_portal_tls_cert(mode, certref)
                    if c_path and k_path:
                        try:
                            s = _KiddoGateHTTPServer(("0.0.0.0", BLOCK_PORTAL_HTTPS_PORT), PortalHandler)
                            s.timeout = 1.0
                            ctx_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                            ctx_tls.minimum_version = ssl.TLSVersion.TLSv1_2
                            ctx_tls.load_cert_chain(certfile=c_path, keyfile=k_path)
                            s.socket = ctx_tls.wrap_socket(s.socket, server_side=True)
                            srv = s
                            log_info(f"KiddoGate HTTPS Kids Portal listening on LAN port {BLOCK_PORTAL_HTTPS_PORT} (mode={mode}).")
                        except Exception as exc:
                            log_info(f"HTTPS Kids Portal startup error: {exc}")
                            active_sig = None
                            time.sleep(5.0)
                            continue
                    else:
                        active_sig = None
                        time.sleep(5.0)
                        continue
            if srv is not None:
                try:
                    srv.handle_request()
                except Exception:
                    pass
            else:
                stop_event.wait(3.0)
        if srv is not None:
            try:
                srv.server_close()
            except Exception:
                pass

    t = threading.Thread(target=_serve_loop, name="pc-block-portal", daemon=True)
    t.start()
    t_https = threading.Thread(target=_https_serve_loop, name="pc-block-portal-https", daemon=True)
    t_https.start()

