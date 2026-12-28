#!/usr/local/bin/python3
"""
Unit tests for KiddoGate Zero-Knowledge E2EE Relay & Pairing (kiddogate/relay.py).
Tests Ed25519 + X25519 + HKDF-SHA256 + ChaCha20-Poly1305 round-trip, anti-replay,
tamper detection, single-use pairing nonces, and per-phone revocation.
"""

import json
import multiprocessing
import os
import sys
import tempfile
import time
import unittest
import uuid

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
KG_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "src", "opnsense", "scripts", "OPNsense", "KiddoGate"))
if KG_DIR not in sys.path:
    sys.path.insert(0, KG_DIR)

try:
    from kiddogate import relay
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


def _mp_replay_worker(
    kg_dir, id_path, phones_path, replay_path, effect_path, env, barrier, out_q, idx
):
    if kg_dir not in sys.path:
        sys.path.insert(0, kg_dir)
    from kiddogate import relay as mp_relay

    def exec_with_effect(act, params):
        time.sleep(0.05)
        with open(effect_path, "a", encoding="utf-8") as f:
            f.write(f"{idx}:{act}\n")
        return {"result": "ok", "winner": idx}

    disp = mp_relay.RelayDispatcher(
        identity_path=id_path,
        phones_path=phones_path,
        replay_path=replay_path,
        action_executor=exec_with_effect,
    )
    barrier.wait(timeout=15)
    resp = disp.handle_rpc_envelope(env)
    out_q.put((idx, resp))


@unittest.skipUnless(HAS_CRYPTO, "cryptography package not installed")
class TestRelayE2EE(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.id_path = os.path.join(self.tmp.name, "identity.json")
        self.sess_path = os.path.join(self.tmp.name, "session.json")
        self.phones_path = os.path.join(self.tmp.name, "phones.json")
        self.lock_path = os.path.join(self.tmp.name, "store.lock")

    def tearDown(self):
        self.tmp.cleanup()

    def _make_phone_keys(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        sp = Ed25519PrivateKey.generate()
        bp = X25519PrivateKey.generate()
        return {
            "phone_id": str(uuid.uuid4()),
            "sign_priv": relay._b64e(sp.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())),
            "sign_pub": relay._b64e(sp.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
            "box_priv": relay._b64e(bp.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())),
            "box_pub": relay._b64e(bp.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
        }

    def test_pairing_single_use_and_e2ee_roundtrip(self):
        qr = relay.create_pairing_session(
            lan_url="https://192.168.1.1/kiddogate/api.php",
            identity_path=self.id_path,
            session_path=self.sess_path,
        )
        phone = self._make_phone_keys()
        res = relay.complete_pairing(
            pairing_nonce=qr["pairing_nonce"],
            phone_id=phone["phone_id"],
            label="Mom's iPhone",
            phone_sign_pub=phone["sign_pub"],
            phone_box_pub=phone["box_pub"],
            platform="ios",
            identity_path=self.id_path,
            session_path=self.sess_path,
            phones_path=self.phones_path,
            lock_path=self.lock_path,
        )
        self.assertEqual(res["result"], "ok")
        self.assertEqual(res["router_id"], qr["router_id"])

        # Single-use nonce MUST fail if reused
        with self.assertRaises(ValueError):
            relay.complete_pairing(
                pairing_nonce=qr["pairing_nonce"],
                phone_id=str(uuid.uuid4()),
                label="Attacker",
                phone_sign_pub=phone["sign_pub"],
                phone_box_pub=phone["box_pub"],
                identity_path=self.id_path,
                session_path=self.sess_path,
                phones_path=self.phones_path,
                lock_path=self.lock_path,
            )

        # Phone sends E2EE RPC to router dispatcher
        dispatcher = relay.RelayDispatcher(
            identity_path=self.id_path,
            phones_path=self.phones_path,
            action_executor=lambda act, params: {"result": "ok", "echo_action": act, "echo_params": params},
        )
        req_id = "req_1234567890abcdef"
        env = relay.encrypt_envelope(
            kind="req",
            router_id=qr["router_id"],
            phone_id=phone["phone_id"],
            req_id=req_id,
            payload={"action": "pause", "params": {"profile_uuid": "p-1", "minutes": 30}},
            my_box_priv_b64=phone["box_priv"],
            peer_box_pub_b64=qr["router_box_pub"],
            my_sign_priv_b64=phone["sign_priv"],
        )
        # Forged/invalid signature with same req_id MUST be rejected AND MUST NOT poison replay cache!
        forged_env = dict(env)
        forged_env["sig"] = "A" * len(env["sig"])
        self.assertIsNone(dispatcher.handle_rpc_envelope(forged_env))

        # Genuine signed request with that exact req_id MUST still succeed
        resp_env = dispatcher.handle_rpc_envelope(env)
        self.assertIsNotNone(resp_env)

        # Phone decrypts and verifies router's signed response
        resp_plain = relay.decrypt_envelope(
            kind="res",
            envelope=resp_env,
            my_box_priv_b64=phone["box_priv"],
            peer_box_pub_b64=qr["router_box_pub"],
            peer_sign_pub_b64=qr["router_sign_pub"],
        )
        self.assertEqual(resp_plain["result"], "ok")
        self.assertEqual(resp_plain["echo_action"], "pause")

        # Exact retry of identical signed envelope MUST return the exact cached response without re-executing!
        cached_resp = dispatcher.handle_rpc_envelope(env)
        self.assertEqual(cached_resp, resp_env)
        restarted_dispatcher = relay.RelayDispatcher(
            identity_path=self.id_path,
            phones_path=self.phones_path,
            action_executor=lambda act, params: {"result": "ok", "reexecuted": True},
        )
        cached_after_restart = restarted_dispatcher.handle_rpc_envelope(env)
        self.assertEqual(cached_after_restart, resp_env)

        # Different envelope reusing the same req_id MUST be strictly rejected!
        env_reuse_req = relay.encrypt_envelope(
            kind="req",
            router_id=qr["router_id"],
            phone_id=phone["phone_id"],
            req_id=req_id,
            payload={"action": "pause", "params": {"profile_uuid": "p-1", "minutes": 60}},
            my_box_priv_b64=phone["box_priv"],
            peer_box_pub_b64=qr["router_box_pub"],
            my_sign_priv_b64=phone["sign_priv"],
        )
        self.assertIsNone(restarted_dispatcher.handle_rpc_envelope(env_reuse_req))

        # Revoked phone MUST be rejected
        self.assertTrue(relay.revoke_paired_phone(phone["phone_id"], self.phones_path, self.lock_path))
        env2 = relay.encrypt_envelope(
            kind="req",
            router_id=qr["router_id"],
            phone_id=phone["phone_id"],
            req_id="req_abcdef1234567890",
            payload={"action": "bootstrap_lite", "params": {}},
            my_box_priv_b64=phone["box_priv"],
            peer_box_pub_b64=qr["router_box_pub"],
            my_sign_priv_b64=phone["sign_priv"],
        )
        self.assertIsNone(dispatcher.handle_rpc_envelope(env2))

    def test_suspicious_domain_rejects_xss_hostnames(self):
        from kiddogate.catalog import classify_suspicious_domain

        # Malicious Host/SNI payloads MUST be rejected by strict DNS hostname validation
        for bad in (
            "x');alert(1);//-webproxy.com",
            "evil.com'><script>alert(1)</script>",
            "webproxy.com\r\nSet-Cookie: a=b",
            "bad host.webproxy.com",
            "-leadingdash-webproxy.com",
        ):
            self.assertEqual(classify_suspicious_domain(bad), ("", "", ""), f"Should reject {bad!r}")

        # Valid proxy domain MUST still classify
        cat, lbl, sev = classify_suspicious_domain("fast-webproxy.example.com")
        self.assertTrue(bool(cat), "Expected valid webproxy domain to classify")

    def test_replay_cache_fails_closed_at_capacity_without_evicting(self):
        dispatcher = relay.RelayDispatcher(
            identity_path=self.id_path,
            phones_path=self.phones_path,
            action_executor=lambda act, params: {"result": "ok"},
        )
        now = time.time()
        dispatcher._seen_req_ids = {f"p1:req_{i}": now for i in range(2000)}
        relay._atomic_write_json(dispatcher.replay_path, dispatcher._seen_req_ids, mode=0o600)
        # At capacity with unexpired entries, new request MUST fail closed and original entry MUST remain
        self.assertFalse(dispatcher._check_and_record_replay("p1", "req_overflow"))
        self.assertIn("p1:req_0", dispatcher._seen_req_ids)
        self.assertFalse(dispatcher._check_and_record_replay("p1", "req_0"))

    def test_transient_rejection_does_not_report_phone_revoked(self):
        # Pair a phone, then send a stale/invalid envelope -> MUST report request_rejected, NOT phone_revoked
        qr = relay.create_pairing_session(
            lan_url="https://192.168.1.1/kiddogate/api.php",
            identity_path=self.id_path,
            session_path=self.sess_path,
        )
        phone = self._make_phone_keys()
        paired = relay.complete_pairing(
            pairing_nonce=qr["pairing_nonce"],
            phone_id=phone["phone_id"],
            label="Parent iPhone",
            phone_sign_pub=phone["sign_pub"],
            phone_box_pub=phone["box_pub"],
            identity_path=self.id_path,
            session_path=self.sess_path,
            phones_path=self.phones_path,
            lock_path=self.lock_path,
        )
        self.assertEqual(paired["result"], "ok")

        dispatcher = relay.RelayDispatcher(
            identity_path=self.id_path,
            phones_path=self.phones_path,
            action_executor=lambda act, params: {"result": "ok"},
        )

        # Transient error (bad/stale envelope from a still-paired phone) -> request_rejected
        bad_env = {
            "v": 1, "kind": "req", "router_id": qr["router_id"],
            "phone_id": phone["phone_id"], "req_id": "stale-req-1", "ts": 1000,
            "nonce": "AAAA", "ct": "AAAA", "sig": "AAAA",
        }
        self.assertIsNone(dispatcher.handle_rpc_envelope(bad_env))
        self.assertEqual(dispatcher.last_error, "request_rejected")

        # Genuinely unknown/revoked phone -> phone_revoked
        revoked_env = dict(bad_env, phone_id="phone-deleted-99", req_id="revoked-req-1")
        self.assertIsNone(dispatcher.handle_rpc_envelope(revoked_env))
        self.assertEqual(dispatcher.last_error, "phone_revoked")

    def test_encrypted_pairing_v2_and_mitm_rejection(self):
        qr = relay.create_pairing_session(
            lan_url="http://192.168.1.1:8088",
            identity_path=self.id_path,
            session_path=self.sess_path,
        )
        self.assertEqual(qr["v"], 2)
        self.assertIn("&b=", qr["short_uri"])

        phone = self._make_phone_keys()
        attacker = self._make_phone_keys()

        # 1. Attacker without QR pairing_nonce fails AEAD and does NOT burn the session!
        bad_key = relay._derive_pairing_key(attacker["box_priv"], qr["router_box_pub"], "0" * 64, attacker["phone_id"])
        bad_nonce = os.urandom(12)
        bad_aad = f"pair2:{attacker['phone_id']}:{attacker['box_pub']}".encode("utf-8")
        bad_ct = relay.ChaCha20Poly1305(bad_key).encrypt(bad_nonce, b'{"pairing_nonce":"0"}', bad_aad)
        with self.assertRaises(ValueError):
            relay.complete_pairing_v2(
                phone_id=attacker["phone_id"],
                phone_box_pub=attacker["box_pub"],
                nonce_b64=relay._b64e(bad_nonce),
                ciphertext_b64=relay._b64e(bad_ct),
                identity_path=self.id_path,
                session_path=self.sess_path,
                phones_path=self.phones_path,
                lock_path=self.lock_path,
            )

        # 2. Legitimate phone encrypts with QR pairing_nonce + router_box_pub -> succeeds!
        pair_key = relay._derive_pairing_key(phone["box_priv"], qr["router_box_pub"], qr["pairing_nonce"], phone["phone_id"])
        aead_nonce = os.urandom(12)
        aad = f"pair2:{phone['phone_id']}:{phone['box_pub']}".encode("utf-8")
        inner = json.dumps({
            "pairing_nonce": qr["pairing_nonce"],
            "phone_id": phone["phone_id"],
            "phone_sign_pub": phone["sign_pub"],
            "phone_box_pub": phone["box_pub"],
            "label": "Parent Pixel",
            "platform": "android",
            "push_token": "",
        }).encode("utf-8")
        ct = relay.ChaCha20Poly1305(pair_key).encrypt(aead_nonce, inner, aad)

        res = relay.complete_pairing_v2(
            phone_id=phone["phone_id"],
            phone_box_pub=phone["box_pub"],
            nonce_b64=relay._b64e(aead_nonce),
            ciphertext_b64=relay._b64e(ct),
            identity_path=self.id_path,
            session_path=self.sess_path,
            phones_path=self.phones_path,
            lock_path=self.lock_path,
        )
        self.assertEqual(res["result"], "ok")
        self.assertEqual(res["v"], 2)
        ack_msg = f"pair2-ack:{res['router_id']}:{phone['phone_id']}:{phone['sign_pub']}:{phone['box_pub']}:{qr['pairing_nonce']}:{res['relay_url']}"
        self.assertTrue(relay.verify_ed25519(res["router_sign_pub"], res["pair_sig"], ack_msg))

        # 3. Replaying the exact same encrypted v2 request MUST fail (single-use nonce consumed)
        with self.assertRaises(ValueError):
            relay.complete_pairing_v2(
                phone_id=phone["phone_id"],
                phone_box_pub=phone["box_pub"],
                nonce_b64=relay._b64e(aead_nonce),
                ciphertext_b64=relay._b64e(ct),
                identity_path=self.id_path,
                session_path=self.sess_path,
                phones_path=self.phones_path,
                lock_path=self.lock_path,
            )

    def test_two_dispatchers_prevent_duplicate_rpc_execution(self):
        """Regression test: LAN portal dispatcher and Relay WS dispatcher sharing replay_path execute a req_id at most ONCE."""
        qr = relay.create_pairing_session(
            lan_url="http://192.168.1.1:8088",
            identity_path=self.id_path,
            session_path=self.sess_path,
        )
        phone = self._make_phone_keys()
        relay.complete_pairing(
            pairing_nonce=qr["pairing_nonce"],
            phone_id=phone["phone_id"],
            phone_sign_pub=phone["sign_pub"],
            phone_box_pub=phone["box_pub"],
            label="Pixel",
            identity_path=self.id_path,
            session_path=self.sess_path,
            phones_path=self.phones_path,
            lock_path=self.lock_path,
        )
        replay_path = os.path.join(self.tmp.name, "shared_replay.json")
        exec_count = [0]

        def count_exec(act, params):
            exec_count[0] += 1
            return {"result": "ok", "count": exec_count[0]}

        lan_disp = relay.RelayDispatcher(
            identity_path=self.id_path,
            phones_path=self.phones_path,
            replay_path=replay_path,
            action_executor=count_exec,
        )
        relay_disp = relay.RelayDispatcher(
            identity_path=self.id_path,
            phones_path=self.phones_path,
            replay_path=replay_path,
            action_executor=count_exec,
        )
        env = relay.encrypt_envelope(
            kind="req",
            router_id=qr["router_id"],
            phone_id=phone["phone_id"],
            req_id="req-dual-transport-1",
            payload={"action": "pause", "params": {"uuid": "p1", "paused": 1}},
            my_box_priv_b64=phone["box_priv"],
            peer_box_pub_b64=qr["router_box_pub"],
            my_sign_priv_b64=phone["sign_priv"],
        )
        r1 = lan_disp.handle_rpc_envelope(env)
        r2 = relay_disp.handle_rpc_envelope(env)
        self.assertIsNotNone(r1)
        self.assertEqual(r2, r1)
        self.assertEqual(exec_count[0], 1)

        # Different envelope reusing the same req_id MUST be rejected without executing
        env_diff = relay.encrypt_envelope(
            kind="req",
            router_id=qr["router_id"],
            phone_id=phone["phone_id"],
            req_id="req-dual-transport-1",
            payload={"action": "pause", "params": {"uuid": "p1", "paused": 0}},
            my_box_priv_b64=phone["box_priv"],
            peer_box_pub_b64=qr["router_box_pub"],
            my_sign_priv_b64=phone["sign_priv"],
        )
        self.assertIsNone(relay_disp.handle_rpc_envelope(env_diff))
        self.assertIsNone(lan_disp.handle_rpc_envelope(env_diff))
        self.assertEqual(exec_count[0], 1)

    def test_multiprocess_concurrent_replay_executes_once(self):
        """Regression test: 6 concurrent OS processes racing on one req_id execute action exactly ONCE."""
        qr = relay.create_pairing_session(
            lan_url="http://192.168.1.1:8088",
            identity_path=self.id_path,
            session_path=self.sess_path,
        )
        phone = self._make_phone_keys()
        relay.complete_pairing(
            pairing_nonce=qr["pairing_nonce"],
            phone_id=phone["phone_id"],
            phone_sign_pub=phone["sign_pub"],
            phone_box_pub=phone["box_pub"],
            label="Pixel MP",
            identity_path=self.id_path,
            session_path=self.sess_path,
            phones_path=self.phones_path,
            lock_path=self.lock_path,
        )
        replay_path = os.path.join(self.tmp.name, "mp_replay.json")
        effect_path = os.path.join(self.tmp.name, "mp_effects.log")
        env = relay.encrypt_envelope(
            kind="req",
            router_id=qr["router_id"],
            phone_id=phone["phone_id"],
            req_id="req-mp-race-1",
            payload={"action": "pause", "params": {"uuid": "p1", "paused": 1}},
            my_box_priv_b64=phone["box_priv"],
            peer_box_pub_b64=qr["router_box_pub"],
            my_sign_priv_b64=phone["sign_priv"],
        )
        n_procs = 6
        barrier = multiprocessing.Barrier(n_procs)
        out_q = multiprocessing.Queue()
        procs = [
            multiprocessing.Process(
                target=_mp_replay_worker,
                args=(KG_DIR, self.id_path, self.phones_path, replay_path, effect_path, env, barrier, out_q, i),
            )
            for i in range(n_procs)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=20)
            self.assertEqual(p.exitcode, 0)

        results = [out_q.get(timeout=5) for _ in range(n_procs)]
        with open(effect_path, "r", encoding="utf-8") as f:
            effects = [ln.strip() for ln in f if ln.strip()]
        self.assertEqual(len(effects), 1, f"Expected exactly 1 execution, got {effects}")
        winner_idx = int(effects[0].split(":")[0])

        non_none = [(i, r) for i, r in results if r is not None]
        self.assertGreaterEqual(len(non_none), 1)
        for idx, resp_env in non_none:
            dec = relay.decrypt_envelope(
                kind="res",
                envelope=resp_env,
                my_box_priv_b64=phone["box_priv"],
                peer_box_pub_b64=qr["router_box_pub"],
                peer_sign_pub_b64=qr["router_sign_pub"],
            )
            self.assertEqual(dec["result"], "ok")
            self.assertEqual(dec["winner"], winner_idx)

    def test_access_request_rejects_duplicate_approval(self):
        """Regression test: resolve_access_request must reject already-approved requests."""
        from kiddogate import portal
        orig_req_path = portal.REQUESTS_FILE_PATH
        try:
            portal.REQUESTS_FILE_PATH = os.path.join(self.tmp.name, "requests.json")
            portal.configure_portal({
                "load_config": lambda: {},
                "load_state": lambda: {},
                "save_state": lambda s: None,
                "evaluate_profiles": lambda c, s, elapsed_sec=0: {},
                "run_sync_cycle": lambda elapsed_sec=0: {},
                "append_activity_event": lambda *a, **kw: None,
                "clear_expired_pause_in_xml": lambda *a, **kw: None,
                "log_info": lambda *a, **kw: None,
            })
            created = portal.create_access_request(
                "192.168.1.125", "prof-1", "Daniel", "Pixel", "bedtime", "extra_15", "", "please"
            )
            self.assertEqual(created["result"], "ok")
            # Second immediate request from same profile/IP is rate-limited
            dup_req = portal.create_access_request(
                "192.168.1.125", "prof-1", "Daniel", "Pixel", "bedtime", "extra_15", "", "again"
            )
            self.assertEqual(dup_req["result"], "rate_limited")
            # First approval succeeds
            first_res = portal.resolve_access_request(created["id"], "approve_15")
            self.assertEqual(first_res["result"], "ok")
            # Second approval of the same request MUST fail
            second_res = portal.resolve_access_request(created["id"], "approve_15")
            self.assertEqual(second_res["result"], "failed")
        finally:
            portal.REQUESTS_FILE_PATH = orig_req_path


if __name__ == "__main__":
    unittest.main(verbosity=2)
