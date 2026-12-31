#!/usr/local/bin/python3
"""
Unit tests for KiddoGate state persistence, diff-based sync merge, and router self-filtering.
Runs cleanly against temp files without touching /var/db/kiddogate_state.json.
"""

import copy
import datetime
import json
import os
import sys
import tempfile
import unittest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
KG_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "src", "opnsense", "scripts", "OPNsense", "KiddoGate"))
if KG_DIR not in sys.path:
    sys.path.insert(0, KG_DIR)

import kiddogated  # noqa: E402


class TestStateHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.orig_state_path = kiddogated.STATE_FILE_PATH
        kiddogated.STATE_FILE_PATH = os.path.join(self.tmp.name, "kiddogate_state.json")

    def tearDown(self):
        kiddogated.STATE_FILE_PATH = self.orig_state_path
        self.tmp.cleanup()

    def test_load_state_persists_self_healed_types_immediately(self):
        today = datetime.date.today().isoformat()
        bad = {
            "date": today,
            "bonus_minutes": [],
            "hourly_usage_seconds": {"p1": []},
            "suricata_l7_blocks": {},
        }
        with open(kiddogated.STATE_FILE_PATH, "w", encoding="utf-8") as f:
            json.dump(bad, f)

        loaded = kiddogated.load_state()
        self.assertEqual(loaded["bonus_minutes"], {})
        self.assertEqual(loaded["hourly_usage_seconds"]["p1"], {})
        self.assertEqual(loaded["suricata_l7_blocks"], [])

        with open(kiddogated.STATE_FILE_PATH, "r", encoding="utf-8") as f:
            on_disk = json.load(f)
        self.assertEqual(on_disk["bonus_minutes"], {})
        self.assertEqual(on_disk["hourly_usage_seconds"]["p1"], {})
        self.assertEqual(on_disk["suricata_l7_blocks"], [])

    def test_load_state_persists_corrupt_json_and_no_deadlock_in_transaction(self):
        with open(kiddogated.STATE_FILE_PATH, "w", encoding="utf-8") as f:
            f.write("{corrupt json")

        with kiddogated.state_transaction() as st:
            self.assertIsInstance(st, dict)
            st["bonus_minutes"]["p1"] = 15

        with open(kiddogated.STATE_FILE_PATH, "r", encoding="utf-8") as f:
            on_disk = json.load(f)
        self.assertEqual(on_disk["bonus_minutes"], {"p1": 15})
        self.assertIsInstance(on_disk["quota_usage_seconds"], dict)

    def test_merge_sync_state_preserves_concurrent_external_writes(self):
        initial = {
            "date": "2026-12-28",
            "bonus_minutes": {"p1": 10},
            "temp_bypass_until": {"p1": 100.0},
            "temp_app_unlocks": {"p1": {"tiktok": 200.0}},
            "activity_events": [
                {"timestamp": "2026-12-28 01:00:00", "profile": "p1", "type": "A", "detail": "old"}
            ],
            "dns_hash": "hash-old",
            "pf_rules_hash": "pf-old",
            "quota_usage_seconds": {"p1": 60},
            "state_reset_epoch": 1,
        }
        updated = copy.deepcopy(initial)
        updated["quota_usage_seconds"]["p1"] = 90
        updated["bonus_minutes"]["p1"] = 15
        updated["temp_app_unlocks"]["p1"]["youtube"] = 300.0
        updated["activity_events"].append(
            {"timestamp": "2026-12-28 01:01:00", "profile": "p1", "type": "B", "detail": "sync"}
        )
        updated["dns_hash"] = "hash-new"
        updated["state_reset_epoch"] = 0  # must never overwrite disk epoch

        disk = copy.deepcopy(initial)
        disk["external_concurrent_key"] = {"keep": True}
        disk["bonus_minutes"]["p2"] = 30
        disk["temp_bypass_until"]["p2"] = 999.0
        disk["temp_app_unlocks"]["p1"]["roblox"] = 500.0
        disk["activity_events"].append(
            {"timestamp": "2026-12-28 01:02:00", "profile": "p2", "type": "C", "detail": "external"}
        )
        disk["dns_hash"] = ""  # concurrent invalidation
        disk["state_reset_epoch"] = 1

        needs_resync = kiddogated._merge_sync_state_into_disk(initial, updated, disk)
        self.assertTrue(needs_resync)
        self.assertEqual(disk["external_concurrent_key"], {"keep": True})
        self.assertEqual(disk["quota_usage_seconds"]["p1"], 90)
        self.assertEqual(disk["bonus_minutes"], {"p1": 15, "p2": 30})
        self.assertEqual(disk["temp_bypass_until"]["p2"], 999.0)
        self.assertEqual(disk["temp_app_unlocks"]["p1"], {"tiktok": 200.0, "youtube": 300.0, "roblox": 500.0})
        self.assertEqual(disk["dns_hash"], "")
        self.assertEqual(disk["state_reset_epoch"], 1)
        details = {e["detail"] for e in disk["activity_events"]}
        self.assertEqual(details, {"old", "sync", "external"})

    def test_unknown_devices_excludes_router_own_ip_and_mac(self):
        orig_arp = kiddogated.get_arp_mac_to_ip
        orig_own = kiddogated._get_router_own_ips_and_macs
        orig_dhcp = kiddogated.get_live_dhcp_hostnames
        orig_cache = kiddogated.load_hostname_cache
        orig_trusted = kiddogated.load_trusted_devices
        try:
            kiddogated.get_arp_mac_to_ip = lambda: {
                "00:4b:47:00:09:01": "10.99.0.1",
                "aa:bb:cc:dd:ee:01": "10.99.0.99",
            }
            kiddogated._get_router_own_ips_and_macs = lambda: (
                {"127.0.0.1", "10.99.0.1"},
                {"00:4b:47:00:09:01"},
            )
            kiddogated.get_live_dhcp_hostnames = lambda: ({}, {})
            kiddogated.load_hostname_cache = lambda: {}
            kiddogated.load_trusted_devices = lambda _st: (set(), set())

            alerts = kiddogated.build_unknown_device_alerts({"devices": {}, "profiles": {}}, {})
            ips = [a["ip_address"] for a in alerts]
            self.assertEqual(ips, ["10.99.0.99"])
        finally:
            kiddogated.get_arp_mac_to_ip = orig_arp
            kiddogated._get_router_own_ips_and_macs = orig_own
            kiddogated.get_live_dhcp_hostnames = orig_dhcp
            kiddogated.load_hostname_cache = orig_cache
            kiddogated.load_trusted_devices = orig_trusted

    def test_parse_local_server_targets_and_anti_lockout(self):
        raw = (
            "http://192.168.1.50:8096/, jellyfin.home.lan, "
            "10.10.10.20:32400, 10.10.10.30, 10.10.10.40:8096-8097, "
            "https://plex.home.lan:32400/web, "
            "192.168.1.1:443, 192.168.1.1:8088, 192.168.1.1:53, 192.168.1.1, "
            "192.168.1.1:8096, 192.168.1.50:8096; rm -rf /"
        )
        domains, host_cidrs, ip_ports = kiddogated._parse_local_server_targets(
            raw, {"127.0.0.1", "192.168.1.1"}
        )
        self.assertEqual(domains, {"jellyfin.home.lan", "plex.home.lan"})
        self.assertEqual(host_cidrs, {"10.10.10.30/32"})
        self.assertEqual(
            ip_ports,
            {
                ("192.168.1.50", "8096"),
                ("10.10.10.20", "32400"),
                ("10.10.10.40", "8096:8097"),
                ("192.168.1.1", "8096"),
            },
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
