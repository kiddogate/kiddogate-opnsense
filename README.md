<p align="center">
  <img src="src/www/kiddogate/logo.png" alt="KiddoGate Shield Logo" width="128" />
</p>

<h1 align="center">KiddoGate™ for OPNsense</h1>

<p align="center">
  <strong>Parent-Friendly, Router-Level Parental Control for OPNsense (<code>os-kiddogate</code>)</strong><br />
  Per-Child Profiles • Simple &amp; Advanced Modes • 28 Built-In Apps • Per-Device Screen Time • Suricata L7 IDS &amp; Fail-Open Divert IPS • Randomized-MAC Quarantine • Captive-Portal Block Page
</p>

---

## Overview

**KiddoGate™** (`os-kiddogate`) is a lightweight (~60 MB RAM), 100% local OPNsense plugin that brings modern, family-friendly parental controls directly to your home router — with **no cloud telemetry**, **no VLANs required**, and **no software to install on kids' devices** (works on iPhones, Androids, Windows/Mac laptops, Nintendo Switch, Fire TV, Xbox, and PlayStation).

### Key Features
- **Simple Mode for Everyday Parenting** — Jargon-free mobile web app (`/kiddogate/`) with 1-tap **🍽️ Dinner 30m**, **Pause** (30m / 1h / Until Resumed), **📚 Homework Focus Mode**, **+30m Bonus**, **1-tap Age Presets** (*Under 10 / 10–13 / 14+*), and a dedicated **⚙️ Settings** tab.
- **Per-Child & Per-Device Screen Time** — Active `pf` traffic-delta tracking (ignores idle background chatter), separate weekday & weekend limits, **Per-App Daily Time Limits** (e.g., `YouTube 45m`, `Roblox 60m`), and interactive **Today / 7-Day Per-Device Breakdown** charts.
- **28 Built-In Apps & Granular Content Filtering** — Dedicated app rules (YouTube, TikTok, Roblox, Fortnite, Minecraft, Instagram, Snapchat, Discord, Character.AI, ChatGPT, Netflix, Disney+, Twitch, Nintendo, PlayStation, Xbox, and more) engineered to avoid shared-CDN collateral damage, plus **AI Chatbots**, **Adult**, **Gambling**, **Dating**, **VPN**, and **Piracy** categories.
- **Multi-Layer Enforcement (DNS + `pf` + Suricata L7 IDS/IPS)**
  - Isolated per-profile **Unbound DNS Views** (`kg_view_1..12`), SafeSearch, YouTube Restricted Mode, and community blocklist feeds.
  - Isolated per-profile `pf` tables (`kg_src_1..12` → `kg_dst_1..12`) with BGP ASN prefix caching, QUIC/DoH/DoT/IPv6/iCloud Private Relay bypass blocking, and instant state termination.
  - **Suricata Layer-7 Engine**: Inspects TLS/QUIC SNI, **JA3/JA4** fingerprints, native WireGuard/OpenVPN/BitTorrent `flow.app_proto`, per-app `MB`/`GB` bandwidth, and **Behavioral Flow Logging** (Gaming/Video started, High Upload, LAN Scan). Supports both **IDS (Passive + `pf`)** and **zero-config, fail-open Divert (IPS)** (`kiddogate_divert/rules` on port `8000`) while always keeping DNS + `pf` active as fallback.
- **Smart Zero-MITM Domain Classifier** — Automatically detects and blocks/flags brand-new unlisted web proxies, unblocked-game mirrors, explicit sites, gambling, and AI companions with 1-tap **Block / Allow** review in Activity — zero CA certs, zero broken apps.
- **Randomized-MAC Tracking & 4-Mode Quarantine** — Multi-signal MAC rotation matching (DHCP, mDNS, SSDP, DHCP Option 55, TLS JA3/JA4) plus opt-in **New & Rotated Device Quarantine** (*Block Internet with Router Anti-Lockout*, *Safe Guest Filter*, *Alert Only*, or *Apply Child Profile*) with automatic baseline trust of existing home devices.
- **Captive-Portal Block Page & Child Access Requests** — Local LAN block page (`http://kiddogate.lan:8088`) triggering native iOS/Android/Windows pop-ups during Pause/Bedtime/Quota Limit, with a rate-limited **"+15m / +30m / Ask to Resume"** request flow straight to the Parent App.
- **1-Tap Policy Backup & Restore (JSON)** — Export/import profiles, schedules, app rules, and quotas as portable JSON (automatically excludes Parent PIN & tokens).

---

## Architecture

```text
OPNsense WebGUI (/ui/kiddogate/)   ──┐
Local Parent WebApp (/kiddogate/)  ──┼──► OPNsense Config (/conf/config.xml <KiddoGate>)
Block Page Portal (:8088 LAN)      ──┘              │
                                                    ▼
                                     kiddogated.py + kiddogate/{catalog,portal}.py
                                       ├──► pf anchors (kiddogate/rules, kiddogate_divert/rules) & tables (kg_*)
                                       ├──► Unbound DNS Views (/var/unbound/etc/kiddogate_dns.conf)
                                       └──► Optional Suricata L7 (/var/log/suricata/kiddogate-eve.json & kiddogate.rules)
```

---

## Quick Installation on OPNsense

```sh
git clone https://github.com/kiddogate/kiddogate-opnsense.git /root/os-kiddogate
cd /root/os-kiddogate
sh ./install-on-opnsense.sh
sh ./build-gui-plugin-repo.sh
```

After installation:
1. Open OPNsense WebGUI → **Services → KiddoGate → Dashboard & Quick Controls**.
2. Click **Companion Mobile App (QR / Link)** to open `https://<router-ip>/kiddogate/` on your phone.
3. On iPhone, tap **⚙️ Settings → 📲 Install iPhone Home Screen App (With Logo)** for a full-screen Home Screen icon.

---

## Verification & Testing

```sh
cd /root/os-kiddogate
python3 ./scripts/check-code.py
python3 ./scripts/test-mac-rotation.py
sh ./scripts/run-diagnostics.sh
```

---

## Security Model
- **Strict LAN-Only Access:** Both `/kiddogate/` and the port `8088` Block Page reject any non-RFC1918 / non-loopback client IP with `403 Forbidden`.
- **CSRF & Brute-Force Protection:** State-changing API calls require `POST` + `X-KiddoGate-Token` header; PIN is accepted only via rate-limited `POST action=auth` with atomic `flock` progressive lockouts; restricted child devices are blocked from `/kiddogate/` with `403`.
- **Zero Shell Interpolation:** All backend `configd` actions use parameterized `configdpRun` arrays, `ipaddress` validation, `pfctl -f -` stdin loading, and strict `Content-Security-Policy` headers.
- **Zero-Exposure Block Page:** Port `8088` only displays the requesting device's own profile status and exposes zero router credentials, tokens, or admin actions.

---

## KiddoGate Ecosystem
- **Website:** [kiddogate.com](https://kiddogate.com) • **Support:** `support@kiddogate.com`
- **Also Available For:** [`kiddogate-pfsense`](https://github.com/kiddogate/kiddogate-pfsense) (pfSense CE 2.7.2+/2.8+ with full API & WebApp parity)
- **Native Companion App (Coming Soon):** Zero-config remote management & native push notifications via End-to-End Encrypted (E2EE) relay.

---

## License & Brand Policy
- **Source Code License:** **PolyForm Noncommercial 1.0.0** ([full license text](https://polyformproject.org/licenses/noncommercial/1.0.0/)). Free for personal, family, home-lab, and non-commercial use. Commercial resale, bundling into paid appliances/MSP plans, or monetized hosting is prohibited without a separate commercial license.
- **Trademark & Logo:** The **KiddoGate™** name, wordmark, and Parent & Child Shield logo are reserved — see [TRADEMARK.md](TRADEMARK.md).
- **Community Blocklist Attribution:** Optional category feeds are fetched at runtime from public community lists (StevenBlack Hosts & The Block List Project).
- **Disclaimer:** KiddoGate™ is an independent project and is not affiliated with or endorsed by Deciso B.V. (OPNsense®), Electric Sheep Fencing LLC (pfSense®), or OISF (Suricata®).
