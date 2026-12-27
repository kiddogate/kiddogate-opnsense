#!/usr/local/bin/python3
"""
Pre-Release Live OPNsense Smoke & Regression Gate for os-kiddogate.
Zero external dependencies (Python 3.9+ stdlib only).

Run directly on an OPNsense router:
    python3 /root/os-kiddogate/scripts/smoke-test-router.py
Or pipe over SSH from a workstation:
    python3 - < scripts/smoke-test-router.py
"""

import hashlib
import inspect
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

SCRIPTS_DIR = "/usr/local/opnsense/scripts/OPNsense/KiddoGate"
DAEMON_PATH = os.path.join(SCRIPTS_DIR, "kiddogated.py")
STATE_PATH = "/var/db/kiddogate_state.json"
PHP_ERRORS_LOG = "/tmp/PHP_errors.log"
RL_DIR = "/var/db/kiddogate_rl"
PUSH_RL_FILE = "/tmp/kg_signin_push.ts"

DICT_KEYS = (
    "bonus_minutes",
    "quota_usage_seconds",
    "device_usage_seconds",
    "hourly_usage_seconds",
    "suricata_dynamic_blocks",
    "history_7d",
    "last_effective_state",
)

PASSES = 0
FAILS = 0


def ok(msg):
    global PASSES
    PASSES += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global FAILS
    FAILS += 1
    print(f"  [FAIL] {msg}")


def run_cmd(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def ssl_unverified_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def check_daemon_and_logs():
    print("\n[1/6] Daemon & PHP Log Health")
    ps = run_cmd(["ps", "auxww"])
    daemons = [ln for ln in ps.stdout.splitlines() if "kiddogated.py --daemon" in ln and "grep" not in ln]
    if len(daemons) == 1:
        ok("Exactly 1 kiddogated.py --daemon process running")
    else:
        fail(f"Expected 1 kiddogated.py --daemon process, found {len(daemons)}")

    # Wait briefly in case a background --sync-once is finishing
    sync_procs = []
    for _ in range(4):
        ps_s = run_cmd(["ps", "auxww"])
        sync_procs = [ln for ln in ps_s.stdout.splitlines() if "kiddogated.py --sync-once" in ln and "grep" not in ln]
        if not sync_procs:
            break
        time.sleep(0.5)
    if not sync_procs:
        ok("Zero lingering kiddogated.py --sync-once processes")
    else:
        fail(f"Found {len(sync_procs)} lingering --sync-once process(es)")

    if not os.path.exists(PHP_ERRORS_LOG):
        ok("No /tmp/PHP_errors.log present")
    else:
        try:
            tail = open(PHP_ERRORS_LOG, "r", encoding="utf-8", errors="ignore").read()[-2000:]
            bad_lines = [ln for ln in tail.splitlines() if re.search(r"Fatal error|Parse error|Uncaught", ln, re.I)]
            if bad_lines:
                fail(f"Recent PHP errors in {PHP_ERRORS_LOG}: {bad_lines[-1][:140]}")
            else:
                ok(f"{PHP_ERRORS_LOG} has no fatal/parse/uncaught errors")
        except Exception as exc:
            fail(f"Could not inspect {PHP_ERRORS_LOG}: {exc}")


def check_opnsense_integration():
    print("\n[2/6] OPNsense Firewall & Web Integration")
    r_nm = run_cmd(["configctl", "filter", "list", "non_mvc_rules"], timeout=20)
    try:
        rows = json.loads(r_nm.stdout)
        if not isinstance(rows, list):
            raise ValueError("expected JSON list")
        bad = [r for r in rows if not str(r.get("sort_order", "")).startswith(("0", "1", "2", "3", "4", "5", "6"))]
        if not bad:
            ok(f"Firewall Rules UI non_mvc_rules valid ({len(rows)} rules, 0 bad sort_order)")
        else:
            fail(f"Firewall Rules UI has {len(bad)} rule(s) with invalid sort_order (e.g. {bad[0].get('sort_order')!r})")
    except Exception as exc:
        fail(f"configctl filter list non_mvc_rules failed: {exc}")

    r_pf = run_cmd(["pfctl", "-sr"], timeout=10)
    pf_lines = [ln.strip() for ln in r_pf.stdout.splitlines() if ln.strip()]
    anchor_pos = next((i + 1 for i, ln in enumerate(pf_lines) if 'anchor "kiddogate/*"' in ln), None)
    if anchor_pos is not None and anchor_pos <= 10:
        ok(f'pfctl -sr contains anchor "kiddogate/*" at line {anchor_pos}')
    else:
        fail(f'anchor "kiddogate/*" missing or below line 10 in pfctl -sr (pos={anchor_pos})')

    r_anc = run_cmd(["pfctl", "-a", "kiddogate/rules", "-sr"], timeout=10)
    anc_lines = [ln.strip() for ln in r_anc.stdout.splitlines() if ln.strip()]
    divert_idxs = [i for i, ln in enumerate(anc_lines) if "divert-to 8000" in ln]
    if not divert_idxs:
        ok("kiddogate/rules anchor has no divert-to 8000 (IDS/inactive — ordering OK)")
    elif divert_idxs == [len(anc_lines) - 1]:
        divert_line = anc_lines[divert_idxs[0]]
        if "<kg_private_nets>" in divert_line:
            r_pn = run_cmd(["pfctl", "-t", "kg_private_nets", "-T", "show"], timeout=10)
            pn_entries = {ln.strip() for ln in r_pn.stdout.splitlines() if ln.strip()}
            missing_pn = [c for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16") if c not in pn_entries]
            if not missing_pn:
                ok(f"divert-to 8000 is last in kiddogate/rules and excludes <kg_private_nets> ({len(anc_lines)} rules)")
            else:
                fail(f"kg_private_nets missing RFC1918 entries: {missing_pn}")
        else:
            fail(f"divert-to 8000 does not reference <kg_private_nets>: {divert_line}")
    else:
        fail(f"divert-to 8000 is NOT last in kiddogate/rules (idx={divert_idxs}, total={len(anc_lines)})")

    try:
        req = urllib.request.Request("https://127.0.0.1/kiddogate/", method="GET")
        with urllib.request.urlopen(req, context=ssl_unverified_ctx(), timeout=8) as resp:
            if resp.status == 200:
                ok("GET https://127.0.0.1/kiddogate/ -> HTTP 200")
            else:
                fail(f"GET https://127.0.0.1/kiddogate/ -> HTTP {resp.status}")
    except Exception as exc:
        fail(f"GET https://127.0.0.1/kiddogate/ failed: {exc}")


def check_cli_and_latency():
    print("\n[3/6] CLI & Latency Budget Checks")
    first_profile_uuid = None

    t0 = time.monotonic()
    r_live = run_cmd([DAEMON_PATH, "--live-status"], timeout=20)
    dt_live = time.monotonic() - t0
    if r_live.returncode == 0:
        try:
            j = json.loads(r_live.stdout)
            profs = j.get("profiles")
            if isinstance(profs, list):
                if profs and isinstance(profs[0], dict):
                    first_profile_uuid = profs[0].get("uuid")
                if dt_live < 3.5:
                    ok(f"--live-status OK ({len(profs)} profiles, {dt_live:.2f}s < 3.5s)")
                else:
                    fail(f"--live-status too slow ({dt_live:.2f}s >= 3.5s)")
            else:
                fail("--live-status missing profiles list")
        except Exception as exc:
            fail(f"--live-status invalid JSON: {exc}")
    else:
        fail(f"--live-status exited {r_live.returncode}: {r_live.stderr.strip()[:160]}")

    t0 = time.monotonic()
    r_act = run_cmd([DAEMON_PATH, "--activity-logs"], timeout=25)
    dt_act = time.monotonic() - t0
    if r_act.returncode == 0:
        try:
            j = json.loads(r_act.stdout)
            evs = j.get("events")
            if isinstance(evs, list):
                if dt_act < 6.0:
                    ok(f"--activity-logs OK ({len(evs)} events, {dt_act:.2f}s < 6.0s)")
                else:
                    fail(f"--activity-logs too slow ({dt_act:.2f}s >= 6.0s)")
            else:
                fail("--activity-logs missing events list")
        except Exception as exc:
            fail(f"--activity-logs invalid JSON: {exc}")
    else:
        fail(f"--activity-logs exited {r_act.returncode}: {r_act.stderr.strip()[:160]}")

    if first_profile_uuid:
        t0 = time.monotonic()
        r_aq = run_cmd([DAEMON_PATH, "--adjust-quota", first_profile_uuid, "0", "0"], timeout=15)
        dt_aq = time.monotonic() - t0
        try:
            j_aq = json.loads(r_aq.stdout)
            if r_aq.returncode == 0 and j_aq.get("result") == "ok" and dt_aq < 2.5:
                ok(f"--adjust-quota no-op OK ({dt_aq:.2f}s < 2.5s)")
            else:
                fail(f"--adjust-quota failed/slow: rc={r_aq.returncode} dt={dt_aq:.2f}s out={r_aq.stdout.strip()[:120]}")
        except Exception as exc:
            fail(f"--adjust-quota invalid output: {exc}")
    else:
        ok("No profiles configured — skipped --adjust-quota latency check")


def _cleanup_smoke_signin_event(kiddogated_mod, start_ts_str):
    """Remove only the synthetic 127.0.0.1 failed sign-in event created by this smoke run."""
    with kiddogated_mod.state_transaction() as tx:
        evs = tx.get("activity_events")
        if isinstance(evs, list):
            kept = []
            removed = False
            for ev in evs:
                if (
                    not removed
                    and isinstance(ev, dict)
                    and ev.get("profile") == "Security"
                    and "127.0.0.1" in str(ev.get("detail", ""))
                    and str(ev.get("timestamp", "")) >= start_ts_str
                ):
                    removed = True
                    continue
                kept.append(ev)
            tx["activity_events"] = kept


def _cleanup_loopback_rl():
    ip_hash = hashlib.sha256(socket.inet_pton(socket.AF_INET, "127.0.0.1")).hexdigest()[:32]
    rl_file = os.path.join(RL_DIR, f"ip_{ip_hash}.json")
    if os.path.exists(rl_file):
        try:
            os.remove(rl_file)
        except Exception:
            pass


def check_failed_auth_e2e(kiddogated_mod):
    print("\n[4/6] Failed-Auth Cross-Boundary E2E Check (v3.3.8 Regression)")
    if not os.path.exists(STATE_PATH):
        fail(f"{STATE_PATH} does not exist")
        return

    # Suppress push alert notification during smoke test
    try:
        with open(PUSH_RL_FILE, "w", encoding="utf-8") as f:
            f.write(str(int(time.time())))
    except Exception:
        pass

    start_ts_str = time.strftime("%Y-%m-%d %H:%M:%S")
    resp_text = ""
    try:
        payload = json.dumps({"pin": "000000-smoke-test-wrong-pin"}).encode("utf-8")
        req = urllib.request.Request(
            "https://127.0.0.1/kiddogate/api.php?action=auth",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, context=ssl_unverified_ctx(), timeout=8) as resp:
                resp_text = resp.read().decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as he:
            resp_text = he.read().decode("utf-8", errors="ignore")

        parsed = json.loads(resp_text)
        res_code = parsed.get("result")
        if res_code in ("unauthorized", "rate_limited"):
            ok(f"POST /kiddogate/api.php?action=auth rejected wrong PIN ({res_code})")
        else:
            fail(f"Unexpected wrong-PIN auth response: {resp_text[:160]}")

        st = json.load(open(STATE_PATH, "r", encoding="utf-8"))
        bad_types = [k for k in DICT_KEYS if k in st and not isinstance(st[k], dict)]
        if not bad_types:
            ok("State JSON dict types preserved after wrong-PIN POST")
        else:
            fail(f"Corrupted dict keys after wrong-PIN POST: {bad_types}")

        if res_code == "unauthorized":
            evs = st.get("activity_events", [])
            sec_ev = next(
                (e for e in evs[:5] if isinstance(e, dict) and e.get("profile") == "Security" and "127.0.0.1" in str(e.get("detail", ""))),
                None,
            )
            if sec_ev and "type" in sec_ev and "detail" in sec_ev and "action" not in sec_ev and "details" not in sec_ev:
                ok("Failed sign-in event uses type/detail keys (not action/details)")
            else:
                fail(f"Failed sign-in event missing or wrong keys: {sec_ev}")
            _cleanup_smoke_signin_event(kiddogated_mod, start_ts_str)
            _cleanup_loopback_rl()

        r_live = run_cmd([DAEMON_PATH, "--live-status"], timeout=20)
        if r_live.returncode == 0:
            ok("--live-status exits 0 immediately after wrong-PIN POST")
        else:
            fail(f"--live-status crashed after wrong-PIN POST: {r_live.stderr.strip()[:160]}")
    except Exception as exc:
        fail(f"Failed-auth E2E test error: {exc} (resp={resp_text[:120]!r})")


def check_isolated_regressions(kiddogated_mod, portal_mod):
    print("\n[5/6] Isolated Concurrency & State Self-Healing Tests (/tmp)")
    tmp_dir = tempfile.mkdtemp(prefix="kg_smoke_")
    orig_state = kiddogated_mod.STATE_FILE_PATH
    orig_trusted = kiddogated_mod.TRUSTED_DEVICES_PATH
    orig_lock = kiddogated_mod.SYNC_LOCK_PATH
    orig_pending = kiddogated_mod.SYNC_PENDING_PATH
    try:
        t_state = os.path.join(tmp_dir, "state.json")
        t_trusted = os.path.join(tmp_dir, "trusted.json")
        kiddogated_mod.STATE_FILE_PATH = t_state
        kiddogated_mod.TRUSTED_DEVICES_PATH = t_trusted

        # 5a. load_state() self-healing + float timestamp preservation
        with open(t_state, "w", encoding="utf-8") as f:
            json.dump({
                "date": kiddogated_mod.datetime.date.today().isoformat(),
                "bonus_minutes": [],
                "suricata_dynamic_blocks": [],
                "hourly_usage_seconds": {"u1": []},
                "activity_events": {},
                "last_asn_update_ts": 1798000000.5,
            }, f)
        healed = kiddogated_mod.load_state()
        if (
            isinstance(healed["bonus_minutes"], dict)
            and isinstance(healed["suricata_dynamic_blocks"], dict)
            and isinstance(healed["hourly_usage_seconds"]["u1"], dict)
            and isinstance(healed["activity_events"], list)
            and healed["last_asn_update_ts"] == 1798000000.5
        ):
            ok("load_state() self-heals corrupted []/{} fields and preserves float timestamps")
        else:
            fail("load_state() self-healing check failed")

        # 5b. state_reset_epoch prevents stale in-flight sync from reverting reset
        seed = kiddogated_mod.load_state()
        seed["bonus_minutes"] = {"prof-a": 45}
        seed["quota_usage_seconds"] = {"prof-a": 1200}
        seed["state_reset_epoch"] = 0
        kiddogated_mod.save_state(seed)

        orig_fns = {
            "load_config": kiddogated_mod.load_config,
            "evaluate_profiles": kiddogated_mod.evaluate_profiles,
            "sync_suricata_opnsense_conf": kiddogated_mod.sync_suricata_opnsense_conf,
            "sync_suricata_rules": kiddogated_mod.sync_suricata_rules,
            "process_suricata_eve": kiddogated_mod.process_suricata_eve,
            "sync_pf_firewall": kiddogated_mod.sync_pf_firewall,
            "sync_unbound_dns": kiddogated_mod.sync_unbound_dns,
            "check_high_priority_dns_block_pushes": kiddogated_mod.check_high_priority_dns_block_pushes,
        }
        kiddogated_mod.SYNC_LOCK_PATH = os.path.join(tmp_dir, "sync.lock")
        kiddogated_mod.SYNC_PENDING_PATH = os.path.join(tmp_dir, "sync.pending")
        passes = [0]

        def mock_eval(cfg, st, elapsed_sec=0, allow_side_effects=False):
            passes[0] += 1
            if passes[0] == 1:
                with kiddogated_mod.state_transaction() as tx:
                    tx["quota_usage_seconds"] = {"prof-a": 0}
                    tx["bonus_minutes"] = {"prof-a": 0}
                    tx["state_reset_epoch"] = int(tx.get("state_reset_epoch", 0) or 0) + 1
            return {}

        try:
            kiddogated_mod.load_config = lambda: {"general": {"enabled": "1"}, "profiles": {}, "devices": {}}
            kiddogated_mod.evaluate_profiles = mock_eval
            kiddogated_mod.sync_suricata_opnsense_conf = lambda *a, **kw: False
            kiddogated_mod.sync_suricata_rules = lambda *a, **kw: False
            kiddogated_mod.process_suricata_eve = lambda *a, **kw: None
            kiddogated_mod.sync_pf_firewall = lambda *a, **kw: None
            kiddogated_mod.sync_unbound_dns = lambda *a, **kw: None
            kiddogated_mod.check_high_priority_dns_block_pushes = lambda *a, **kw: None
            kiddogated_mod.run_sync_cycle(elapsed_sec=0, coalesce=False)
        finally:
            for k, v in orig_fns.items():
                setattr(kiddogated_mod, k, v)

        after = kiddogated_mod.load_state()
        if passes[0] == 2 and after["quota_usage_seconds"]["prof-a"] == 0 and after["bonus_minutes"]["prof-a"] == 0:
            ok("state_reset_epoch guard prevents stale sync overwrite and reruns cleanly")
        else:
            fail(f"state_reset_epoch check failed: passes={passes[0]} after={after.get('quota_usage_seconds')}")

        # 5c. portal.py async sync hook wiring
        src_res = inspect.getsource(portal_mod.resolve_access_request)
        if callable(portal_mod._HOOKS.get("trigger_async_sync")) and "trigger_async_sync()" in src_res and "run_sync_cycle(" not in src_res:
            ok("portal.py resolve_access_request uses trigger_async_sync hook")
        else:
            fail("portal.py resolve_access_request async hook check failed")

        # 5d. trust_device_mac() locking with 6 concurrent threads
        errs = []

        def add_mac(i):
            try:
                kiddogated_mod.trust_device_mac(f"aa:bb:cc:dd:ee:{i:02x}")
            except Exception as exc:
                errs.append(exc)

        ths = [threading.Thread(target=add_mac, args=(i,)) for i in range(6)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        t_macs, _ = kiddogated_mod.load_trusted_devices()
        missing = [i for i in range(6) if f"aa:bb:cc:dd:ee:{i:02x}" not in t_macs]
        if not errs and os.path.exists(t_trusted + ".lock") and not missing:
            ok("trust_device_mac() flock preserves all 6 concurrent MAC additions")
        else:
            fail(f"trust_device_mac() concurrency failed: errs={errs} missing={missing}")

        # 5e. Every active <kg_dst_N> must have 0 collisions with shared Google/TSN/Sportsnet services
        import ipaddress as _ipaddr
        critical_hosts = (
            "play.google.com", "play-fe.googleapis.com", "dl.google.com", "android.clients.google.com",
            "classroom.google.com", "mail.google.com",
            "www.tsn.ca", "tsn.ca", "www.sportsnet.ca", "watch.sportsnet.ca",
        )
        host_ips = {}
        for host in critical_hosts:
            try:
                host_ips[host] = sorted({ai[4][0] for ai in socket.getaddrinfo(host, 443, socket.AF_INET)})
            except Exception:
                host_ips[host] = []

        collisions = []
        all_dst_entries = set()
        for slot in range(1, 13):
            raw_tbl = run_cmd(["pfctl", "-t", f"kg_dst_{slot}", "-T", "show"], timeout=10).stdout.splitlines()
            nets = []
            for entry in raw_tbl:
                e = entry.strip()
                if not e:
                    continue
                all_dst_entries.add(e)
                try:
                    nets.append(_ipaddr.ip_network(e, strict=False))
                except Exception:
                    pass
            if not nets:
                continue
            for host, ips in host_ips.items():
                for ip in ips:
                    a = _ipaddr.ip_address(ip)
                    hits = [str(n) for n in nets if a in n]
                    if hits:
                        collisions.append((f"kg_dst_{slot}", host, ip, hits))
        if not collisions:
            ok("Active <kg_dst_1..12> have 0 collisions with Play Store, Classroom, Gmail, TSN & Sportsnet")
        else:
            fail(f"Active <kg_dst_N> collides with critical services: {collisions[:5]}")

        # 5f. Live suricata_dynamic_blocks must contain ONLY DoH / Apple Private Relay entries
        # and <kg_dst_N> must retain ByteDance dedicated CIDRs whenever TikTok is actively blocked
        live_st = json.load(open(STATE_PATH, "r", encoding="utf-8"))
        non_bypass = []
        for p_uid, d_map in (live_st.get("suricata_dynamic_blocks") or {}).items():
            if not isinstance(d_map, dict):
                continue
            for d_ip, meta in d_map.items():
                r_l = str((meta or {}).get("reason") or "").lower()
                if "doh" not in r_l and "private relay" not in r_l:
                    non_bypass.append((p_uid[:8], d_ip, r_l))
        live_cfg = kiddogated_mod.load_config()
        tiktok_active = any(
            p.get("enabled", "1") == "1"
            and (
                "tiktok" in [s.strip().lower() for s in (p.get("blocked_services") or [])]
                or p.get("homework_mode", "0") == "1"
            )
            for p in (live_cfg.get("profiles") or {}).values()
        )
        bd_cidrs = ("130.44.212.0/22", "139.177.224.0/19", "147.160.176.0/20", "161.117.0.0/16", "192.64.14.0/23")
        missing_bd = [c for c in bd_cidrs if c not in all_dst_entries] if tiktok_active else []
        if not non_bypass and not missing_bd:
            if tiktok_active:
                ok("suricata_dynamic_blocks holds only DoH/Private Relay & <kg_dst_N> keeps 5/5 ByteDance CIDRs")
            else:
                ok("suricata_dynamic_blocks holds only DoH/Private Relay (no active TikTok block configured)")
        else:
            fail(f"State/CIDR check failed: non_bypass={non_bypass[:5]} missing_bd={missing_bd}")

        # 5g. ASN cache must retain full ByteDance AS396986 prefixes and prune stale non-SERVICE_ASNS keys
        asn_cache_path = kiddogated_mod.ASN_CACHE_PATH
        if os.path.exists(asn_cache_path):
            asn_data = json.load(open(asn_cache_path, "r", encoding="utf-8"))
            asn_pfxs = asn_data.get("prefixes") if isinstance(asn_data, dict) else {}
            tiktok_pfxs = asn_pfxs.get("tiktok", []) if isinstance(asn_pfxs, dict) else []
            stale_keys = [k for k in ("facebook", "instagram") if isinstance(asn_pfxs, dict) and k in asn_pfxs]
            if isinstance(tiktok_pfxs, list) and "71.18.94.0/24" in tiktok_pfxs and len(tiktok_pfxs) >= 100 and not stale_keys:
                ok(f"ASN cache intact (tiktok={len(tiktok_pfxs)} prefixes incl. 71.18.94.0/24, 0 stale keys)")
            else:
                fail(f"ASN cache check failed: tiktok_count={len(tiktok_pfxs) if isinstance(tiktok_pfxs, list) else -1} has_71_18_94={'71.18.94.0/24' in tiktok_pfxs if isinstance(tiktok_pfxs, list) else False} stale_keys={stale_keys}")
        else:
            fail(f"ASN cache missing at {asn_cache_path}")
    except Exception as exc:
        fail(f"Isolated regression test error: {exc}")
    finally:
        kiddogated_mod.STATE_FILE_PATH = orig_state
        kiddogated_mod.TRUSTED_DEVICES_PATH = orig_trusted
        kiddogated_mod.SYNC_LOCK_PATH = orig_lock
        kiddogated_mod.SYNC_PENDING_PATH = orig_pending
        shutil.rmtree(tmp_dir, ignore_errors=True)

    # 5e. 4 concurrent real --sync-once processes coalesce cleanly
    try:
        procs = [
            subprocess.Popen([DAEMON_PATH, "--sync-once"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for _ in range(4)
        ]
        statuses = []
        bad_rc = []
        for p in procs:
            out, err = p.communicate(timeout=45)
            if p.returncode != 0:
                bad_rc.append(err.strip()[:80])
            else:
                statuses.append(json.loads(out).get("status"))
        if not bad_rc and "coalesced" in statuses:
            ok(f"4 concurrent --sync-once calls coalesced cleanly ({statuses})")
        else:
            fail(f"Concurrent --sync-once failed: bad_rc={bad_rc} statuses={statuses}")
    except Exception as exc:
        fail(f"Concurrent --sync-once test error: {exc}")


def check_optional_unit_tests():
    print("\n[6/6] Relay / Pairing Unit Tests")
    try:
        script_file = globals().get("__file__", "")
        sibling = os.path.join(os.path.dirname(os.path.abspath(script_file)), "test-relay-e2ee.py") if script_file else ""
    except Exception:
        sibling = ""
    if sibling and os.path.exists(sibling):
        env = os.environ.copy()
        env["PYTHONPATH"] = SCRIPTS_DIR
        r = subprocess.run([sys.executable, sibling], env=env, capture_output=True, text=True, timeout=30, check=False)
        if r.returncode == 0:
            ok("test-relay-e2ee.py passed")
        else:
            fail(f"test-relay-e2ee.py failed:\n{r.stderr[-400:]}")
    else:
        ok("test-relay-e2ee.py not colocated (skipped; run separately when verifying repo checkout)")


def main():
    print("================================================================")
    print("  os-kiddogate — Live OPNsense Pre-Release Smoke Gate")
    print("================================================================")
    check_daemon_and_logs()
    check_opnsense_integration()
    check_cli_and_latency()

    sys.path.insert(0, SCRIPTS_DIR)
    import kiddogated
    from kiddogate import portal

    check_failed_auth_e2e(kiddogated)
    check_isolated_regressions(kiddogated, portal)
    check_optional_unit_tests()

    print("\n================================================================")
    print(f"  Smoke Gate Summary: PASS={PASSES}  FAIL={FAILS}")
    print("================================================================")
    sys.exit(0 if FAILS == 0 else 1)


if __name__ == "__main__":
    main()
