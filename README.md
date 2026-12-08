<p align="center">
  <img src="assets/kiddogate-wordmark.jpg" alt="KiddoGate" width="420" />
</p>

<h3 align="center">Advanced Router-Level Parental Control for OPNsense</h3>

<p align="center">
  Per-Child Profiles • Schedules &amp; Bedtime • Daily &amp; Per-App Screen-Time Limits • Suricata L7 NGFW • Unbound DNS Views • Captive-Portal Block Page • Mobile Companion App
</p>

---

## Overview

**KiddoGate** (`os-kiddogate`) is a native OPNsense plugin that brings modern, family-friendly parental controls directly to your home router — with **no cloud subscriptions**, **no VLANs required**, and **no software to install on kids' devices**.

### Key Features
- **Per-Child Profiles & Instant Controls** — Group phones, tablets, laptops, consoles, and smart TVs per child. 1-tap **Pause** (30m / 1h / Until Resumed), **Homework Focus Mode**, **+30m Bonus**, and **Pause All**.
- **Schedules & Bedtime Automation** — Overnight bedtime windows, school-night vs. weekend rules, and allowed-only windows synced automatically to your router's local timezone.
- **Real Screen-Time Tracking & Per-App Quotas** — Active traffic-delta tracking via `pf` (ignoring background keep-alives), separate weekday & weekend quotas, plus **Per-App Daily Time Limits** (e.g., `YouTube 45m`, `Roblox 60m`) that block only the exceeded app while leaving schoolwork open.
- **Multi-Layer Enforcement (DNS + `pf` + Optional Suricata L7 NGFW)**
  - Isolated per-profile **Unbound DNS Views** (`kg_view_1..12`), SafeSearch, YouTube Restricted Mode, and community category feeds.
  - Isolated per-profile `pf` tables (`kg_src_1..12` → `kg_dst_1..12`) with BGP ASN prefix caching, QUIC/DoH/DoT/IPv6/iCloud Private Relay bypass protection, and instant state termination.
  - Optional passive **Suricata Layer-7 SNI** inspection (`tls.sni`, `quic.sni`, `http.hostname`) with automatic 100% DNS + `pf` fallback when Suricata is disabled.
- **Captive-Portal Block Page & Child Access Requests** — Zero-CA-cert HTTP block page (`http://kiddogate.lan:8088`) that triggers native iOS/Android/Windows pop-up sheets during Pause/Bedtime/Quota Limit, with a rate-limited **"Ask Parent for +15m / +30m"** button that sends approval cards straight to the Parent App.
- **Randomized (Private Wi-Fi) MAC Detection & Relinking** — Passive mDNS/SSDP/WS-Discovery + DHCP Option 55 + Suricata L7 fingerprinting with strict ambiguity guards and 1-tap Relink/Trust banners.
- **Companion Mobile WebApp (`/kiddogate/`)** — Lightweight, LAN-only mobile interface with QR/Passcode login, progressive brute-force lockout, dark/light themes, optimistic UI, 7-day screen-time charts, and 1-tap iOS Home Screen WebClip (`.mobileconfig`) installer.

---

## Architecture

```text
OPNsense WebGUI (/ui/kiddogate/)   ──┐
Mobile Companion App (/kiddogate/) ──┼──► OPNsense Config (/conf/config.xml <KiddoGate>)
Block Page Portal (:8088 LAN)     ──┘              │
                                                   ▼
                                    kiddogated.py + kiddogate/{catalog,portal}.py
                                      ├──► pf anchor (kiddogate/rules) & tables (fs_*)
                                      ├──► Unbound DNS Views (/var/unbound/etc/kiddogate_dns.conf)
                                      └──► Optional Suricata L7 (/var/log/suricata/kiddogate-eve.json)
```

---

## Quick Installation on OPNsense

```sh
git clone https://github.com/<your-username>/os-kiddogate.git /root/os-kiddogate
cd /root/os-kiddogate
sh ./install-on-opnsense.sh
sh ./build-gui-plugin-repo.sh
```

After installation:
1. Open OPNsense WebGUI → **Services → KiddoGate → Dashboard & Quick Controls**.
2. Click **Companion Mobile App (QR / Link)** to pair your phone (`https://<router-ip>/kiddogate/`).
3. On iPhone, tap **📲 Install iPhone Home Screen App (With Logo)** inside the **Activity** tab for a full-screen Home Screen icon.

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
- **CSRF & Brute-Force Protection:** State-changing API calls require `POST` + `X-KiddoGate-Token` header; `?token=` query strings are rejected on API calls; failed passcode attempts trigger progressive lockouts (5 fails → 60s, 10+ → 300s).
- **Zero Shell Interpolation:** All backend `configd` actions use parameterized `configdpRun` arrays with strict UUID/IP/MAC/domain validation and `Content-Security-Policy` headers.
- **Zero-Exposure Block Page:** Port `8088` only displays the requesting device's own profile status and exposes zero OPNsense credentials, tokens, or admin actions.

---

## Companion Projects
- **pfSense Port:** `pfSense-pkg-kiddogate` (full API & Mobile App parity for pfSense CE 2.7.2+/2.8+)

---

## License & Brand Policy
- **Source Code License:** **PolyForm Noncommercial 1.0.0** ([full license text](https://polyformproject.org/licenses/noncommercial/1.0.0/)). Free for personal, family, home-lab, and non-commercial use. Commercial resale, bundling into paid appliances/MSP plans, or monetized hosting is prohibited without a separate commercial license.
- **Trademark & Logo:** The **KiddoGate™** name, wordmark, and Parent & Child Shield logo are reserved — see [TRADEMARK.md](TRADEMARK.md).
- **Community Blocklist Attribution:** Optional category feeds are fetched at runtime from public community lists (StevenBlack Hosts & The Block List Project).
- **Disclaimer:** KiddoGate™ is an independent project and is not affiliated with or endorsed by Deciso B.V. (OPNsense®) or Electric Sheep Fencing LLC (pfSense®).
