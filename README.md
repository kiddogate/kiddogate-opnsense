<p align="center">
  <img src="src/www/kiddogate/logo.png" alt="KiddoGate Shield Logo" width="128" />
</p>

<h1 align="center">KiddoGate™ for OPNsense</h1>

<p align="center">
  <strong>Parent-Friendly, Router-Level Parental Control for OPNsense (<code>os-kiddogate</code>)</strong><br />
  Per-Child Profiles • Simple &amp; Advanced Modes • Built-In App Filters • Per-Device Screen Time • Suricata L7 IDS &amp; Fail-Open Divert IPS • Randomized-MAC Quarantine • Kids Request Portal • Native Companion App
</p>

<p align="center">
  <a href="https://github.com/kiddogate/kiddogate-opnsense/actions/workflows/ci.yml"><img src="https://github.com/kiddogate/kiddogate-opnsense/actions/workflows/ci.yml/badge.svg" alt="KiddoGate CI" /></a>
  <a href="https://www.bestpractices.dev/projects/18358"><img src="https://www.bestpractices.dev/projects/18358/badge" alt="OpenSSF Best Practices" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/kiddogate/kiddogate-opnsense"><img src="https://api.scorecard.dev/projects/github.com/kiddogate/kiddogate-opnsense/badge" alt="OpenSSF Scorecard" /></a>
  <a href="https://pkg.kiddogate.com"><img src="https://img.shields.io/badge/OPNsense-24.7%20--%2026.7%2B-0d9488?style=flat" alt="OPNsense 24.7-26.7+" /></a>
  <a href="https://pkg.kiddogate.com"><img src="https://img.shields.io/badge/pkg%20repo-RSA--4096%20Signed-2563eb?style=flat" alt="RSA-4096 Signed Repo" /></a>
  <a href="https://polyformproject.org/licenses/noncommercial/1.0.0"><img src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-64748b?style=flat" alt="License" /></a>
</p>

---

## Overview

**KiddoGate™** (`os-kiddogate`) is a lightweight (~40–60 MB RAM), 100% local OPNsense plugin that brings modern, family-friendly parental controls directly to your home router — with **no cloud telemetry**, **no VLANs required**, and **no software to install on kids' devices** (works on iPhones, Androids, Windows/Mac laptops, Nintendo Switch, Fire TV, Xbox, and PlayStation).

## Screenshots

### OPNsense Plugin WebGUI
<p align="center">
  <img src="docs/screenshots/opnsense-dashboard.png" alt="OPNsense Plugin Dashboard and Quick Controls" width="100%" />
</p>
<p align="center">
  <img src="docs/screenshots/opnsense-activity.png" alt="7-Day Screen Time, BGP ASNs, Community Feeds and Suricata L7" width="49%" />
  <img src="docs/screenshots/opnsense-settings.png" alt="OPNsense Filtering and Anti-Bypass Settings" width="49%" />
</p>

### Local Parent Web App (`/kiddogate/`)
<p align="center">
  <img src="docs/screenshots/webapp-family.png" alt="Local Parent Web App" width="100%" />
</p>

### Android Companion App *(iOS Coming Soon)*
<p align="center">
  <img src="docs/screenshots/mobile-family.png" alt="Mobile Family Dashboard" width="24%" />
  <img src="docs/screenshots/mobile-schedules.png" alt="Mobile Schedules and Bedtimes" width="24%" />
  <img src="docs/screenshots/mobile-activity.png" alt="Mobile 7-Day Activity" width="24%" />
  <img src="docs/screenshots/mobile-settings.png" alt="Mobile Settings and Push Alerts" width="24%" />
</p>

### Key Features
- **Simple Mode for Everyday Parenting** — Jargon-free mobile web app (`/kiddogate/`) and native companion app with 1-tap **🍽️ Dinner 30m**, **Pause** (30m / 1h / Until Resumed), **📚 Homework Focus Mode**, **⏱️ +Time** (+15m / +30m / +1h / Reset with live timezone-proof countdown badges), **multi-parent live sync**, **1-tap Age Presets** (*Under 10 / 10–13 / 14+*), and a dedicated **⚙️ Settings** tab.
- **Per-Child & Per-Device Screen Time** — Active `pf` traffic-delta tracking (ignores idle background chatter), separate weekday & weekend limits, **Per-App Daily Time Limits** (e.g., `YouTube 45m`, `Roblox 60m`), and interactive **Today / 7-Day Per-Device Breakdown** charts.
- **Built-In App Filters & Granular Content Filtering** — Dedicated app rules (YouTube, TikTok, Roblox, Fortnite, Minecraft, Instagram, Snapchat, Discord, Character.AI, ChatGPT, Netflix, Disney+, Twitch, Nintendo, PlayStation, Xbox, and more — continuously expanded with updates) engineered to avoid shared-CDN collateral damage, plus **AI Chatbots**, **Adult**, **Gambling**, **Dating**, **VPN**, and **Piracy** categories.
- **Multi-Layer Enforcement (DNS + `pf` + Suricata L7 IDS/IPS)**
  - Isolated per-profile **Unbound DNS Views** (`kg_view_1..12`), SafeSearch, YouTube Restricted Mode, and community blocklist feeds.
  - Isolated per-profile `pf` tables (`kg_src_1..12` → `kg_dst_1..12`) with BGP ASN prefix caching, QUIC/DoH/DoT/IPv6/iCloud Private Relay bypass blocking, and instant state termination.
  - **Suricata Layer-7 Engine**: Inspects TLS/QUIC SNI, **JA3/JA4** fingerprints, native WireGuard/OpenVPN/BitTorrent `flow.app_proto`, per-app `MB`/`GB` bandwidth, and **Behavioral Flow Logging** (Gaming/Video started, High Upload, LAN Scan). DNS + dedicated BGP ASNs + `pf` handle standard websites/apps standalone, while **Divert (IPS)** (`kiddogate/rules` on port `8000`, excluding `<kg_private_nets>`) is recommended to block DNS-bypassing shared-CDN apps like TikTok by exact TLS SNI with zero collateral damage. Supports both **IDS (Passive + `pf`)** and fail-open **Divert (IPS)**.
- **Smart Zero-MITM Domain Classifier** — Automatically detects and blocks/flags brand-new unlisted web proxies, unblocked-game mirrors, explicit sites, gambling, and AI companions with 1-tap **Block / Allow** review in Activity — zero CA certs, zero broken apps.
- **Randomized-MAC Tracking & 4-Mode Quarantine** — Multi-signal MAC rotation matching (DHCP, mDNS, SSDP, DHCP Option 55, TLS JA3/JA4) plus opt-in **New & Rotated Device Quarantine** (*Block Internet with Router Anti-Lockout*, *Safe Guest Filter*, *Alert Only*, or *Apply Child Profile*) with automatic baseline trust of existing home devices.
- **Kids Request Portal & Child Access Requests** — Local LAN status & request page (`http://ask.kiddogate.lan:8088` or optional HTTPS `:8448`) where kids can tap **+15m**, **+30m**, **Ask to Resume**, or request an app unlock — sending instant push alerts to parent phones.
- **1-Tap Policy Backup & Restore (JSON)** — Export/import profiles, schedules, app rules, and quotas as portable JSON (automatically excludes Parent PIN & tokens).

---

## Architecture

```text
OPNsense WebGUI (/ui/kiddogate/)   ──┐
Local Parent WebApp (/kiddogate/)  ──┼──► OPNsense Config (/conf/config.xml <KiddoGate>)
Block Page Portal (:8088 LAN)      ──┘              │
                                                    ▼
                                     kiddogated.py + kiddogate/{catalog,portal}.py
                                       ├──► pf anchor (kiddogate/rules, incl. fail-open Divert IPS) & tables (kg_*)
                                       ├──► Unbound DNS Views (/var/unbound/etc/kiddogate_dns.conf)
                                       └──► Optional Suricata L7 (/var/log/suricata/kiddogate-eve.json & kiddogate.rules)
```

---

## Quick Installation on OPNsense (Signed GUI Plugin Repository)

Register the cryptographically signed KiddoGate package repository once as `root` via SSH or router console (if logged in as a non-root admin user, use `sudo sh`). You can download and inspect `opnsense.sh` first:

```sh
fetch -o /tmp/opnsense.sh https://pkg.kiddogate.com/opnsense.sh
less /tmp/opnsense.sh
sh /tmp/opnsense.sh        # or: sudo sh /tmp/opnsense.sh
```

Or run the one-liner directly:

```sh
fetch -o - https://pkg.kiddogate.com/opnsense.sh | sh
# If logged in as a non-root user:
fetch -o - https://pkg.kiddogate.com/opnsense.sh | sudo sh
```

- **Signed Repository Public Key (`kiddogate.pub`) SHA-256 Fingerprint:**
  `923f091f772909309aec89684fff645cde3a0dd0d83d82f8dbfe569939173bd1`
- Repository build & signing source: [`scripts/build-signed-repo.sh`](scripts/build-signed-repo.sh) (RSA-4096 `pkg repo` signatures for `FreeBSD:14:amd64`/`aarch64` on OPNsense 24.7–26.1 and `FreeBSD:15:amd64`/`aarch64` on OPNsense 26.7+).

Then install directly from the OPNsense WebGUI:
1. Open **System → Firmware → Plugins**, click **Check for updates**, search for **`os-kiddogate`**, and click **`+`** to install.
2. Open **Services → KiddoGate** to enable parental control, create child profiles, and pair your phone.
3. Follow the complete [Post-Install Setup Guide & Configuration Reference](https://kiddogate.com/docs.html) (Unbound DNS Reporting, Community Blocklists, optional Suricata L7, and optional kid's device tweaks).

---

## Verification & Testing

```sh
cd /root/os-kiddogate
python3 ./scripts/check-code.py
python3 ./scripts/test-mac-rotation.py
python3 ./scripts/test-relay-e2ee.py
sh ./scripts/run-diagnostics.sh
```

---

## Security Model & Scope
- **No Default Weak PIN:** The Local Parent Web App (`/kiddogate/`) automatically generates a cryptographically random 10-character passcode on first setup and explicitly rejects weak passcodes (such as `1234` or anything under 6 characters).
- **Strict LAN-Only Access:** Both `/kiddogate/` and the port `8088` Kids Request Portal reject non-RFC1918 / non-loopback client IPs with `403 Forbidden`, and restricted child devices are blocked from `/kiddogate/` with `403`. *(For multi-VLAN or untrusted guest Wi-Fi setups, restrict access to your trusted parent LAN interface via OPNsense firewall rules.)*
- **CSRF & Brute-Force Protection:** State-changing API calls require `POST` + `X-KiddoGate-Token` header; passcode sign-in is accepted only via rate-limited `POST action=auth` with atomic `flock` progressive lockouts.
- **Zero Shell Interpolation:** All backend `configd` actions use parameterized `configdpRun` arrays, `ipaddress` validation, `pfctl -f -` stdin loading, TLS 1.2+ minimum versions, and strict `Content-Security-Policy` headers.
- **Kids Request Portal (`:8088` HTTP / Optional `:8448` HTTPS):** Defaults to LAN HTTP `:8088` so native OS captive-portal sheets load without untrusted self-signed certificate errors; exposes **zero** router credentials, tokens, or admin actions (child requests always require parent approval). Optional HTTPS `:8448` can be enabled in settings.
- **Optional End-to-End Encrypted Remote Relay (OFF by Default):** Uses per-phone Ed25519 signing + X25519 ECDH key exchange, HKDF-SHA256 + ChaCha20-Poly1305 AEAD encryption, 90-second single-use pairing nonces, a strict allowlist of parental-control actions (`ALLOWED_REMOTE_ACTIONS` — never exposes router SSH, WAN rules, or OPNsense admin endpoints), and instant per-phone revocation. The relay operator sees only encrypted ciphertext.
- **OPNsense Plugin Compatibility:** Suricata Divert (IPS) uses kernel `pf divert-to` (never `netmap`), so it coexists safely with Zenarmor on the same interface, Traffic Shaper, existing Suricata rulesets/syslog EVE, and inter-VLAN isolation (`<kg_private_nets>` is excluded from diversion). See [docs.html#suricata](https://kiddogate.com/docs.html#suricata) for full setup steps and Multi-WAN/PBR & CrowdSec notes.
- **Network-Level Limitations (Transparent Scope):** Because KiddoGate operates strictly at the router without installing device agents or MITM root CAs, it cannot control traffic that bypasses your home router (such as cellular 5G/LTE data) or newly invented/unlisted VPN endpoints, and randomized-MAC correlation is heuristic (disabling Private Wi-Fi Address on your home SSID is recommended for best accuracy — see [docs.html#kids-devices](https://kiddogate.com/docs.html#kids-devices)).

---

## KiddoGate Ecosystem
- **Website & Setup Guide:** [kiddogate.com](https://kiddogate.com) • [Configuration Docs](https://kiddogate.com/docs.html) • **Support:** `support@kiddogate.com`
- **Native Companion App & Encrypted Remote Relay:** Android companion app launching first (iOS native app coming soon — iPhone parents can use the built-in Local Web App `/kiddogate/` in Safari). Free on your home network; optional **KiddoGate Pro ($2.99/mo per router — not per phone or app, 14-day free trial)** unlocks remote access from anywhere and instant encrypted push notifications for unlimited paired parent phones on your router. Both Free and Pro are 100% ad-free with no tracking or analytics.
- **Support the Project:** [ko-fi.com/kiddogate](https://ko-fi.com/kiddogate)
- **Other Platforms:** Native pfSense CE port is planned for a future release.

---

## License & Brand Policy
- **Source Code License:** **PolyForm Noncommercial 1.0.0** ([full license text](https://polyformproject.org/licenses/noncommercial/1.0.0)). Free for personal, family, home-lab, and non-commercial use. Commercial resale, bundling into paid appliances/MSP plans, or monetized hosting is prohibited without a separate commercial license.
- **Trademark & Logo:** The **KiddoGate™** name, wordmark, and Parent & Child Shield logo are reserved — see [TRADEMARK.md](TRADEMARK.md).
- **Community Blocklist Attribution:** Optional category feeds are fetched at runtime from public community lists (StevenBlack Hosts & The Block List Project).
- **Disclaimer:** KiddoGate™ is an independent project and is not affiliated with or endorsed by Deciso B.V. (OPNsense®), Electric Sheep Fencing LLC (pfSense®), or OISF (Suricata®).
