#!/bin/sh
# Non-destructive Diagnostic & Integration Test Suite for os-kiddogate on OPNsense
# Run via SSH: sh /root/os-kiddogate/scripts/run-diagnostics.sh

PASS=0
WARN=0
FAIL=0

ok()   { PASS=$((PASS + 1)); printf "  [PASS] %s\n" "$1"; }
warn() { WARN=$((WARN + 1)); printf "  [WARN] %s\n" "$1"; }
fail() { FAIL=$((FAIL + 1)); printf "  [FAIL] %s\n" "$1"; }

echo "================================================================"
echo "  os-kiddogate — On-Router Diagnostic & Test Suite"
echo "  Router Time: $(date)"
echo "================================================================"

echo ""
echo "[1/7] Python & PHP Syntax Checks"
if python3 -m py_compile /usr/local/opnsense/scripts/OPNsense/KiddoGate/kiddogated.py 2>/tmp/pc_diag_err; then
    ok "kiddogated.py compiles cleanly"
else
    fail "kiddogated.py syntax error: $(cat /tmp/pc_diag_err)"
fi

for phpfile in \
    /usr/local/opnsense/www/kiddogate/api.php \
    /usr/local/opnsense/www/kiddogate/index.php \
    /usr/local/opnsense/mvc/app/controllers/OPNsense/KiddoGate/Api/ServiceController.php \
    /usr/local/opnsense/mvc/app/controllers/OPNsense/KiddoGate/Api/SettingsController.php \
    /usr/local/etc/inc/plugins.inc.d/kiddogate.inc; do
    if [ -f "$phpfile" ]; then
        if php -l "$phpfile" >/dev/null 2>&1; then
            ok "PHP syntax OK: $(basename "$phpfile")"
        else
            fail "PHP syntax error in $phpfile"
        fi
    else
        warn "Missing expected file: $phpfile"
    fi
done

echo ""
echo "[2/7] Daemon Process, Memory & State File Health"
PID="$(pgrep -f 'kiddogated.py --daemon' | head -n 1)"
if [ -n "$PID" ]; then
    RSS_KB="$(ps -o rss= -p "$PID" | tr -d ' ')"
    ok "kiddogated running (PID $PID, RSS ${RSS_KB} KB)"
else
    fail "kiddogated --daemon is NOT running"
fi

if [ -f /var/db/kiddogate_state.json ]; then
    if python3 -c "import json; json.load(open('/var/db/kiddogate_state.json'))" 2>/dev/null; then
        PERM="$(stat -f '%Lp' /var/db/kiddogate_state.json 2>/dev/null || echo 'unknown')"
        ok "kiddogate_state.json valid JSON (mode $PERM)"
    else
        fail "kiddogate_state.json is corrupted JSON"
    fi
else
    warn "kiddogate_state.json does not exist yet"
fi

echo ""
echo "[3/7] pf Firewall Anchor & Per-Profile Isolation"
ANCHOR_RULES="$(pfctl -a kiddogate/rules -sr 2>/dev/null | wc -l | tr -d ' ')"
if [ "$ANCHOR_RULES" -gt 0 ]; then
    ok "pf anchor kiddogate/rules active ($ANCHOR_RULES rules)"
else
    warn "pf anchor kiddogate/rules has 0 rules (normal if no blocks configured)"
fi

LEGACY_CNT="$(pfctl -t kg_app_dsts -T show 2>/dev/null | wc -l | tr -d ' ')"
if [ "$LEGACY_CNT" -eq 0 ]; then
    ok "Legacy global <kg_app_dsts> is empty (strict per-profile isolation active)"
else
    fail "Legacy <kg_app_dsts> has $LEGACY_CNT IPs (cross-profile leak risk!)"
fi

ACTIVE_SLOTS=0
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    SC="$(pfctl -t "kg_src_${i}" -T show 2>/dev/null | wc -l | tr -d ' ')"
    DC="$(pfctl -t "kg_dst_${i}" -T show 2>/dev/null | wc -l | tr -d ' ')"
    if [ "$SC" -gt 0 ] || [ "$DC" -gt 0 ]; then
        ACTIVE_SLOTS=$((ACTIVE_SLOTS + 1))
        ok "Slot $i: <kg_src_${i}>=$SC device(s), <kg_dst_${i}>=$DC blocked IP/CIDR(s)"
    fi
done
if [ "$ACTIVE_SLOTS" -eq 0 ]; then
    warn "No active per-profile pf slots populated yet"
fi

echo ""
echo "[4/7] Unbound DNS Views & Validation"
if [ -f /usr/local/etc/unbound.opnsense.d/kiddogate_dns.conf ]; then
    fail "Duplicate legacy file /usr/local/etc/unbound.opnsense.d/kiddogate_dns.conf exists!"
else
    ok "No duplicate legacy Unbound config"
fi

if (cd /var/unbound && unbound-checkconf /var/unbound/unbound.conf >/dev/null 2>&1); then
    ok "unbound-checkconf passed"
else
    fail "unbound-checkconf FAILED"
fi

if [ -f /var/unbound/etc/kiddogate_dns.conf ]; then
    VIEWS="$(grep -c '^view:' /var/unbound/etc/kiddogate_dns.conf 2>/dev/null || echo 0)"
    ok "kiddogate_dns.conf present ($VIEWS isolated DNS view(s))"
else
    warn "kiddogate_dns.conf not written yet"
fi

echo ""
echo "[5/7] Suricata Layer-7 NGFW Status (or Graceful Fallback)"
if pgrep -x suricata >/dev/null 2>&1; then
    if suricata -T -c /usr/local/etc/suricata/suricata.yaml >/dev/null 2>&1; then
        ok "Suricata running & suricata -T config test passed"
    else
        fail "Suricata running but suricata -T failed!"
    fi
    if [ -f /var/log/suricata/kiddogate-eve.json ]; then
        SZ="$(ls -lh /var/log/suricata/kiddogate-eve.json | awk '{print $5}')"
        EVS="$(tail -n 50 /var/log/suricata/kiddogate-eve.json | grep -o '"event_type":"[^"]*"' | sort | uniq -c | tr '\n' ' ')"
        ok "kiddogate-eve.json active ($SZ) — recent: $EVS"
    else
        warn "Suricata running, waiting for kiddogate-eve.json to be created"
    fi
else
    ok "Suricata not running — DNS + pf Fallback Mode active"
fi

echo ""
echo "[6/7] configd JSON API Endpoints"
for act in live_status discover_devices activity_logs; do
    OUT="$(configctl kiddogate "$act" 2>/dev/null)"
    if printf "%s" "$OUT" | python3 -c "import sys,json; d=json.load(sys.stdin); assert isinstance(d, dict)" 2>/dev/null; then
        ok "configctl kiddogate $act -> valid JSON ($(printf '%s' "$OUT" | wc -c | tr -d ' ') bytes)"
    else
        fail "configctl kiddogate $act returned invalid JSON!"
    fi
done

echo ""
echo "[7/7] Recent Daemon Syslog Errors (Last 50 lines)"
if [ -f /var/log/system/latest.log ]; then
    ERRS="$(grep -i 'kiddogated' /var/log/system/latest.log | grep -iE 'error|failed|traceback|exception' | tail -n 5)"
    if [ -z "$ERRS" ]; then
        ok "Zero kiddogated errors in /var/log/system/latest.log"
    else
        warn "Recent kiddogated warnings/errors found:"
        printf "%s\n" "$ERRS"
    fi
else
    warn "/var/log/system/latest.log not found"
fi

rm -f /tmp/pc_diag_err
echo ""
echo "================================================================"
echo "  Summary:  PASS=$PASS   WARN=$WARN   FAIL=$FAIL"
echo "================================================================"
[ "$FAIL" -eq 0 ]
