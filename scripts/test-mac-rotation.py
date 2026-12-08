#!/usr/local/bin/python3
"""
Non-destructive Unit & Scenario Test Suite for os-kiddogate MAC Rotation,
Multicast Artifact Parsing, Multi-Signal Scoring, and Schedule/Quota Logic.

Run on OPNsense via SSH:
    python3 /root/os-kiddogate/scripts/test-mac-rotation.py
"""

import datetime
import importlib.util
import os
import sys
import time
import unittest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DAEMON_CANDIDATES = [
    os.path.join(SCRIPT_DIR, "..", "src", "opnsense", "scripts", "OPNsense", "KiddoGate", "kiddogated.py"),
    "/usr/local/opnsense/scripts/OPNsense/KiddoGate/kiddogated.py",
]
DAEMON_PATH = next((p for p in DAEMON_CANDIDATES if os.path.exists(p)), None)
if not DAEMON_PATH:
    print("FAIL: Could not locate kiddogated.py")
    sys.exit(1)

spec = importlib.util.spec_from_file_location("kiddogated", DAEMON_PATH)
pc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pc)


class TestMacRotationAndIdentity(unittest.TestCase):
    def setUp(self):
        self.now = time.time()
        self.profs = {
            "p-alex": {"name": "Alex"},
            "p-sam": {"name": "Sam"},
            "p-jamie": {"name": "Jamie"},
        }

    # 1. Randomized MAC bit & hypervisor OUI exclusion
    def test_randomized_mac_detection(self):
        self.assertTrue(pc.is_randomized_mac("06:11:22:33:44:55"))   # LAA bit set (6)
        self.assertTrue(pc.is_randomized_mac("9a:11:22:33:44:55"))   # LAA bit set (a)
        self.assertTrue(pc.is_randomized_mac("2e:11:22:33:44:55"))   # LAA bit set (e)
        self.assertTrue(pc.is_randomized_mac("52:11:22:33:44:55"))   # LAA bit set (2)
        self.assertFalse(pc.is_randomized_mac("00:11:22:33:44:55"))  # Hardware MAC
        self.assertFalse(pc.is_randomized_mac("a0:11:22:33:44:55"))  # Hardware MAC
        # Hypervisors must NOT be flagged as randomized mobile phones
        self.assertFalse(pc.is_randomized_mac("bc:24:11:00:00:01"))  # Proxmox VE
        self.assertFalse(pc.is_randomized_mac("00:50:56:aa:bb:cc"))  # VMware
        self.assertFalse(pc.is_randomized_mac("52:54:00:12:34:56"))  # QEMU/KVM

    # 2. Generic vs unique DHCP hostnames
    def test_generic_hostname_filter(self):
        for g in ("iPhone", "iPad", "android", "Galaxy", "Pixel", "Apple iPhone / iPad (.101)", ""):
            self.assertTrue(pc.is_generic_device_hostname(g), f"Expected generic: {g}")
        for u in ("Jamie-Galaxy-A17", "Alex-Laptop", "Sams-iPad", "Doorbell_00112233", "Watch"):
            self.assertFalse(pc.is_generic_device_hostname(u), f"Expected unique: {u}")

    # 3. mDNS TXT artifact extraction (Apple rpMd/rpVr + Cast id)
    def test_mdns_txt_parsing(self):
        raw = b"\x00\x00_companion-link._tcp\x00rpMd=iPhone15,2\x00rpVr=540.5\x00id=0123456789abcdef0123456789abcdef"
        hw, build, uuids, svcs = pc._parse_mdns_txt_artifacts(raw)
        self.assertEqual(hw, "iPhone15,2")
        self.assertEqual(build, "540.5")
        self.assertIn("mdns:0123456789abcdef0123456789abcdef", uuids)
        self.assertIn("_companion-link", svcs)

    # 4. Deterministic Hard-UUID Match (+100%) beats everything
    def test_hard_uuid_match_returns_100(self):
        offline = [
            ("dev-1", {"name": "Alex's Switch", "profile": "p-alex"}, {
                "os_family": "nintendo", "os_label": "Nintendo Switch",
                "uuids": ["ssdp:4f1ff3ce-e678-464b-8362-407169acc254"],
                "profile_name": "Alex"
            }),
            ("dev-2", {"name": "Alex's PC", "profile": "p-alex"}, {
                "os_family": "windows", "os_label": "Windows 10/11 PC",
                "uuids": ["wsd:11111111-2222-3333-4444-555555555555"],
                "profile_name": "Alex"
            }),
        ]
        cur_fp = {"os_family": "", "uuids": ["ssdp:4f1ff3ce-e678-464b-8362-407169acc254"]}
        res = pc.score_rotated_mac_match("02:aa:bb:cc:dd:ee", cur_fp, offline, self.profs, {}, self.now)
        self.assertIsNotNone(res)
        self.assertEqual(res["dev_uuid"], "dev-1")
        self.assertEqual(res["confidence"], 100)
        self.assertTrue(res["hard_uuid"])

    # 5. Identical iPhones ambiguity guard -> MUST return None (Zero False Positives!)
    def test_two_identical_offline_iphones_no_false_positive(self):
        offline = [
            ("dev-alex", {"name": "Alex's iPhone", "profile": "p-alex"}, {
                "os_family": "apple", "os_label": "Apple iPhone", "ua_sig": "iphone_18_3",
                "hw_model": "iPhone15,2", "apps": ["YouTube"], "snis": ["youtube.com"], "profile_name": "Alex"
            }),
            ("dev-sam", {"name": "Sam's iPhone", "profile": "p-sam"}, {
                "os_family": "apple", "os_label": "Apple iPhone", "ua_sig": "iphone_18_3",
                "hw_model": "iPhone15,2", "apps": ["YouTube"], "snis": ["youtube.com"], "profile_name": "Sam"
            }),
        ]
        state = {
            "managed_device_last_online": {"dev-alex": self.now - 120, "dev-sam": self.now - 120},
            "unknown_mac_first_seen": {"06:11:22:33:44:55": self.now}
        }
        cur_fp = {
            "os_family": "apple", "ua_sig": "iphone_18_3", "hw_model": "iPhone15,2",
            "apps": ["YouTube"], "snis": ["youtube.com"]
        }
        res = pc.score_rotated_mac_match("06:11:22:33:44:55", cur_fp, offline, self.profs, state, self.now)
        self.assertIsNone(res, "Two identical offline iPhones must NOT produce a false-positive relink!")

    # 6. Disambiguating two offline iPhones via mDNS rpMd + Apps + Temporal Handoff
    def test_disambiguate_two_iphones_by_model_apps_and_timing(self):
        offline = [
            ("dev-alex", {"name": "Alex's iPhone", "profile": "p-alex"}, {
                "os_family": "apple", "os_label": "Apple iPhone", "hw_model": "iPhone13,2", "os_build": "540.5",
                "dhcp_prl": "1,121,3,6,15,114,119,252",
                "apps": ["Roblox", "Discord", "YouTube"],
                "snis": ["roblox.com", "rbxcdn.com", "discord.com", "youtube.com"],
                "profile_name": "Alex"
            }),
            ("dev-sam", {"name": "Sam's iPhone", "profile": "p-sam"}, {
                "os_family": "apple", "os_label": "Apple iPhone", "hw_model": "iPhone16,1", "os_build": "610.1",
                "apps": ["WhatsApp"],
                "snis": ["slack.com", "whatsapp.net"],
                "profile_name": "Sam"
            }),
        ]
        state = {
            "managed_device_last_online": {"dev-alex": self.now - 180, "dev-sam": self.now - 36000},
            "unknown_mac_first_seen": {"06:aa:bb:cc:dd:ee": self.now - 170}
        }
        cur_fp = {
            "os_family": "apple", "hw_model": "iPhone13,2", "os_build": "540.5",
            "dhcp_prl": "1,121,3,6,15,114,119,252",
            "apps": ["Roblox", "Discord"],
            "snis": ["roblox.com", "rbxcdn.com", "discord.com"]
        }
        res = pc.score_rotated_mac_match("06:aa:bb:cc:dd:ee", cur_fp, offline, self.profs, state, self.now)
        self.assertIsNotNone(res)
        self.assertEqual(res["dev_uuid"], "dev-alex")
        self.assertGreaterEqual(res["confidence"], 85)
        self.assertFalse(res["hard_uuid"])

    # 7. Weak OS-only match (<55) must NOT trigger noisy relink suggestions
    def test_weak_os_only_match_rejected(self):
        offline = [
            ("dev-alex", {"name": "Alex's iPhone", "profile": "p-alex"}, {
                "os_family": "apple", "os_label": "Apple iPhone", "apps": [], "snis": [], "profile_name": "Alex"
            })
        ]
        state = {
            "managed_device_last_online": {"dev-alex": self.now - 86400},
            "unknown_mac_first_seen": {"06:99:88:77:66:55": self.now}
        }
        cur_fp = {"os_family": "apple", "apps": [], "snis": ["google.com", "apple.com"]}
        res = pc.score_rotated_mac_match("06:99:88:77:66:55", cur_fp, offline, self.profs, state, self.now)
        self.assertIsNone(res, "OS-only match from >24h ago (35 pts) should not trigger relink!")

    # 8. Cross-OS never matches (Apple vs Android)
    def test_cross_os_never_matches(self):
        offline = [
            ("dev-jamie", {"name": "Jamie-Galaxy-A17", "profile": "p-jamie"}, {
                "os_family": "android", "os_label": "Android 17 (Samsung)",
                "apps": ["YouTube", "Instagram"], "snis": ["youtube.com", "instagram.com"], "profile_name": "Jamie"
            })
        ]
        cur_fp = {"os_family": "apple", "apps": ["YouTube", "Instagram"], "snis": ["youtube.com", "instagram.com"]}
        res = pc.score_rotated_mac_match("06:12:34:56:78:90", cur_fp, offline, self.profs, {}, self.now)
        self.assertIsNone(res)

    # 9. Overnight bedtime schedule & per-app quota parsing sanity
    def test_bedtime_schedule_and_app_quotas(self):
        sched = {"enabled": "1", "days": ["sun", "mon", "tue", "wed", "thu"], "start_time": "21:00", "end_time": "07:00"}
        # Sunday 21:30 -> inside bedtime
        self.assertTrue(pc.is_time_in_schedule(sched, datetime.datetime(2026, 11, 29, 21, 30)))
        # Monday 06:30 -> still inside Sunday's overnight bedtime
        self.assertTrue(pc.is_time_in_schedule(sched, datetime.datetime(2026, 11, 30, 6, 30)))
        # Monday 07:05 -> outside bedtime
        self.assertFalse(pc.is_time_in_schedule(sched, datetime.datetime(2026, 11, 30, 7, 5)))
        # Friday 22:00 -> outside school-night bedtime
        self.assertFalse(pc.is_time_in_schedule(sched, datetime.datetime(2026, 12, 4, 22, 0)))

        parsed_q = pc.parse_app_quotas("roblox=60, youtube=45, bad=abc, tiktok=0, steam=9999")
        self.assertEqual(parsed_q, {"roblox": 60, "youtube": 45, "steam": 1440})


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestMacRotationAndIdentity)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
