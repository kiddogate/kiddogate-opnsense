<?php
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');
header('X-Frame-Options: SAMEORIGIN');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'");

$remoteIpRaw = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
if (strpos($remoteIpRaw, '%') !== false) {
    $remoteIpRaw = explode('%', $remoteIpRaw)[0];
}
if (!filter_var($remoteIpRaw, FILTER_VALIDATE_IP) ||
    filter_var($remoteIpRaw, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) {
    http_response_code(403);
    echo '<!DOCTYPE html><html><body style="font-family:sans-serif;padding:40px;text-align:center;"><h2>403 Forbidden</h2><p>KiddoGate Companion App is restricted to local LAN addresses only.</p></body></html>';
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, viewport-fit=cover" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="default" />
  <meta name="apple-mobile-web-app-title" content="KiddoGate" />
  <meta name="theme-color" content="#f4f6fb" id="meta-theme-color" />
  <link rel="manifest" href="/kiddogate/manifest.json?v=4" />
  <link rel="apple-touch-icon" sizes="180x180" href="/kiddogate/apple-touch-icon.png?v=4" />
  <link rel="icon" type="image/png" sizes="180x180" href="/kiddogate/logo.png?v=1" />
  <link rel="icon" type="image/svg+xml" href="/kiddogate/icon.svg?v=5" />
  <title>KiddoGate</title>
  <style>
    :root {
      --bg: #dfe6ef;
      --surface: #edf2f7;
      --surface-alt: #e2e8f0;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --brand: #0d9488;
      --brand-soft: rgba(13, 148, 136, 0.12);
      --accent: #0284c7;
      --green: #10b981;
      --green-soft: rgba(16, 185, 129, 0.14);
      --red: #f43f5e;
      --red-soft: rgba(244, 63, 94, 0.13);
      --amber: #f59e0b;
      --amber-soft: rgba(245, 158, 11, 0.15);
      --purple: #8b5cf6;
      --purple-soft: rgba(139, 92, 246, 0.13);
      --shadow: 0 8px 24px -4px rgba(15, 23, 42, 0.06), 0 2px 6px -1px rgba(15, 23, 42, 0.04);
    }
    [data-theme="dark"] {
      --bg: #0b1120;
      --surface: #151f32;
      --surface-alt: #1e293b;
      --border: #26354d;
      --text: #f8fafc;
      --muted: #94a3b8;
      --brand: #14b8a6;
      --brand-soft: rgba(20, 184, 166, 0.16);
      --accent: #38bdf8;
      --shadow: 0 10px 28px -4px rgba(0, 0, 0, 0.35);
    }
    * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding-bottom: calc(96px + env(safe-area-inset-bottom));
      min-height: 100vh;
      transition: background 0.2s ease, color 0.2s ease;
    }

    /* Modern Top App Bar */
    .app-header {
      position: sticky;
      top: 0;
      z-index: 50;
      background: rgba(255, 255, 255, 0.85);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border-bottom: 1px solid var(--border);
      padding: 12px 16px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    [data-theme="dark"] .app-header {
      background: rgba(21, 31, 50, 0.85);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .brand img { width: 34px; height: 34px; border-radius: 10px; box-shadow: 0 2px 8px rgba(13,148,136,0.25); }
    .brand-title { font-weight: 800; font-size: 1.12rem; letter-spacing: -0.02em; }
    .brand-sub { font-size: 0.72rem; color: var(--muted); font-weight: 600; }

    .header-controls {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .theme-btn {
      border: 1px solid var(--border);
      background: var(--surface-alt);
      color: var(--text);
      width: 34px;
      height: 34px;
      border-radius: 10px;
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      font-size: 1rem;
    }
    .mode-pill {
      display: flex;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 11px;
      padding: 2px;
    }
    .mode-pill button {
      border: none;
      background: transparent;
      color: var(--muted);
      padding: 5px 10px;
      border-radius: 9px;
      cursor: pointer;
      font-size: 0.75rem;
      font-weight: 700;
      transition: all 0.15s ease;
    }
    .mode-pill button.active {
      background: var(--surface);
      color: var(--brand);
      box-shadow: 0 1px 4px rgba(0,0,0,0.08);
    }

    .container { padding: 16px; max-width: 600px; margin: 0 auto; }

    .section-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
    }
    .section-title {
      margin: 0;
      font-size: 1.15rem;
      font-weight: 800;
      letter-spacing: -0.02em;
    }

    /* Clean Summary Cards */
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 20px;
      padding: 16px;
      margin-bottom: 14px;
      box-shadow: var(--shadow);
    }
    .child-card {
      cursor: pointer;
      transition: transform 0.15s ease, box-shadow 0.15s ease;
      position: relative;
    }
    .child-card:active {
      transform: scale(0.985);
    }
    .child-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .child-info {
      display: flex;
      align-items: center;
      gap: 13px;
      min-width: 0;
      flex: 1;
    }
    .avatar {
      width: 48px;
      height: 48px;
      border-radius: 16px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 800;
      font-size: 1.25rem;
      color: #fff;
      flex-shrink: 0;
      box-shadow: 0 4px 12px rgba(0,0,0,0.12);
    }
    .av-0 { background: linear-gradient(135deg, #0d9488, #0284c7); }
    .av-1 { background: linear-gradient(135deg, #8b5cf6, #ec4899); }
    .av-2 { background: linear-gradient(135deg, #f59e0b, #ef4444); }
    .av-3 { background: linear-gradient(135deg, #10b981, #059669); }

    .child-name {
      font-weight: 800;
      font-size: 1.08rem;
      letter-spacing: -0.01em;
      margin-bottom: 3px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .child-meta {
      font-size: 0.79rem;
      color: var(--muted);
      font-weight: 500;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    /* Status Pill */
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
    }
    .st-allowed { background: var(--green-soft); color: var(--green); }
    .st-idle { background: var(--surface-alt); color: var(--muted); }
    .st-paused, .st-quota_exceeded { background: var(--red-soft); color: var(--red); }
    .st-homework { background: var(--purple-soft); color: var(--purple); }
    .st-bedtime { background: var(--amber-soft); color: var(--amber); }

    /* Minimal Quick Action Button on Card */
    .quick-action-btn {
      border: none;
      padding: 9px 15px;
      border-radius: 12px;
      font-size: 0.82rem;
      font-weight: 700;
      cursor: pointer;
      flex-shrink: 0;
      transition: transform 0.12s ease;
    }
    .quick-action-btn:active { transform: scale(0.95); }
    .qa-pause { background: var(--surface-alt); color: var(--text); border: 1px solid var(--border); }
    .qa-resume { background: var(--green); color: #fff; box-shadow: 0 4px 12px rgba(16, 185, 129, 0.3); }

    /* Clean Slim Progress Bar inside Child Card */
    .card-progress-wrap {
      margin-top: 14px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
    }
    .card-progress-labels {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 0.78rem;
      font-weight: 600;
      margin-bottom: 6px;
    }
    .progress-track {
      height: 7px;
      background: var(--surface-alt);
      border-radius: 999px;
      overflow: hidden;
    }
    .progress-fill {
      height: 100%;
      border-radius: 999px;
      transition: width 0.35s ease;
    }
    .tap-hint {
      font-size: 0.73rem;
      color: var(--brand);
      font-weight: 700;
    }

    /* Buttons */
    .btn {
      border: 1px solid var(--border);
      background: var(--surface-alt);
      color: var(--text);
      padding: 11px 14px;
      border-radius: 13px;
      font-size: 0.86rem;
      font-weight: 700;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      text-align: center;
      transition: all 0.15s ease;
    }
    .btn:active { transform: scale(0.97); }
    .btn-brand { background: var(--brand); border-color: var(--brand); color: #fff; box-shadow: 0 4px 12px rgba(13, 148, 136, 0.25); }
    .btn-danger { background: var(--red-soft); border-color: transparent; color: var(--red); }
    .btn-success { background: var(--green-soft); border-color: transparent; color: var(--green); }
    .btn-purple { background: var(--purple-soft); border-color: transparent; color: var(--purple); }
    .btn-amber { background: var(--amber-soft); border-color: transparent; color: var(--amber); }
    .btn-sm { padding: 7px 12px; font-size: 0.78rem; border-radius: 10px; }
    .btn-block { width: 100%; }

    .action-group-title {
      font-size: 0.76rem;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin: 16px 0 8px;
    }
    .pill-row {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 8px;
    }

    /* App / Category Chips inside Detail Sheet */
    .chip-grid {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 8px;
    }
    .chip-toggle {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 11px 13px;
      border-radius: 14px;
      background: var(--surface-alt);
      border: 1.5px solid transparent;
      cursor: pointer;
      font-size: 0.85rem;
      font-weight: 700;
      transition: all 0.15s ease;
    }
    .chip-toggle.blocked {
      background: var(--red-soft);
      border-color: var(--red);
      color: var(--red);
    }
    .chip-dot {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      background: var(--green);
    }
    .chip-toggle.blocked .chip-dot {
      background: var(--red);
    }

    /* Bottom Navigation */
    .bottom-nav {
      position: fixed;
      bottom: 0;
      left: 0;
      right: 0;
      z-index: 60;
      background: rgba(255, 255, 255, 0.9);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border-top: 1px solid var(--border);
      display: flex;
      justify-content: space-around;
      padding: 8px 6px calc(8px + env(safe-area-inset-bottom));
    }
    [data-theme="dark"] .bottom-nav {
      background: rgba(21, 31, 50, 0.92);
    }
    .nav-item {
      border: none;
      background: transparent;
      color: var(--muted);
      font-size: 0.72rem;
      font-weight: 700;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 4px;
      cursor: pointer;
      padding: 4px 10px;
      min-width: 56px;
      border-radius: 12px;
    }
    .nav-item.active {
      color: var(--brand);
      background: rgba(56, 189, 248, 0.14);
      border-radius: 12px;
      font-weight: 800;
    }
    .nav-icon { font-size: 1.25rem; line-height: 1; }

    /* Slide-Up Detail Sheet */
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.55);
      backdrop-filter: blur(4px);
      z-index: 100;
      display: none;
      align-items: flex-end;
      justify-content: center;
    }
    .modal-backdrop.open { display: flex; }
    .modal-sheet {
      background: var(--surface);
      width: 100%;
      max-width: 600px;
      max-height: 92vh;
      overflow-y: auto;
      border-radius: 26px 26px 0 0;
      padding: 18px 20px 36px;
      box-shadow: 0 -10px 40px rgba(0,0,0,0.2);
    }
    .sheet-handle {
      width: 40px;
      height: 5px;
      background: var(--border);
      border-radius: 99px;
      margin: 0 auto 14px;
    }
    .form-group { margin-bottom: 12px; }
    .form-group label { display: block; font-size: 0.79rem; color: var(--muted); margin-bottom: 5px; font-weight: 700; }
    .form-control {
      width: 100%;
      padding: 11px 13px;
      border-radius: 12px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
      color: var(--text);
      font-size: 0.92rem;
      font-weight: 600;
    }
    .switch-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 12px 0;
      border-bottom: 1px solid var(--border);
    }
    .tag {
      font-size: 0.72rem;
      padding: 3px 8px;
      border-radius: 8px;
      background: var(--surface-alt);
      color: var(--muted);
      font-weight: 700;
    }
    .hidden { display: none !important; }
    body.simple-mode .adv-only { display: none !important; }
    body:not(.simple-mode) .simple-only { display: none !important; }

    /* Global Action Progress Overlay & Completion Toast */
    .busy-overlay {
      position: fixed;
      inset: 0;
      z-index: 250;
      background: rgba(15, 23, 42, 0.45);
      backdrop-filter: blur(4px);
      -webkit-backdrop-filter: blur(4px);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .busy-overlay.active { display: flex; }
    .busy-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 22px;
      padding: 22px 26px;
      max-width: 310px;
      width: 100%;
      text-align: center;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.3);
      animation: popIn 0.16s ease-out;
    }
    @keyframes popIn {
      from { transform: scale(0.92); opacity: 0; }
      to { transform: scale(1); opacity: 1; }
    }
    .busy-spinner {
      width: 42px;
      height: 42px;
      margin: 0 auto 14px;
      border: 4px solid var(--surface-alt);
      border-top-color: var(--brand);
      border-radius: 50%;
      animation: spin 0.75s linear infinite;
    }
    @keyframes spin {
      to { transform: rotate(360deg); }
    }
    .busy-title {
      font-weight: 800;
      font-size: 1rem;
      margin-bottom: 5px;
      color: var(--text);
    }
    .busy-sub {
      font-size: 0.79rem;
      color: var(--muted);
      font-weight: 500;
    }
    .toast-pill {
      position: fixed;
      top: 72px;
      left: 50%;
      transform: translateX(-50%) translateY(-20px);
      z-index: 260;
      background: var(--text);
      color: var(--surface);
      padding: 9px 18px;
      border-radius: 999px;
      font-size: 0.82rem;
      font-weight: 700;
      box-shadow: 0 8px 24px rgba(0,0,0,0.22);
      opacity: 0;
      pointer-events: none;
      transition: all 0.22s ease;
    }
    .toast-pill.show {
      opacity: 1;
      transform: translateX(-50%) translateY(0);
    }
    .btn-spin {
      display: inline-block;
      width: 12px;
      height: 12px;
      border: 2px solid currentColor;
      border-top-color: transparent;
      border-radius: 50%;
      animation: spin 0.7s linear infinite;
      vertical-align: -2px;
      margin-right: 5px;
    }
    .live-task-pill {
      position: fixed;
      top: 72px;
      left: 50%;
      transform: translateX(-50%) translateY(-20px);
      z-index: 255;
      background: var(--surface);
      color: var(--brand);
      border: 1px solid var(--brand);
      padding: 7px 15px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
      box-shadow: 0 8px 22px rgba(0,0,0,0.22);
      opacity: 0;
      pointer-events: none;
      transition: all 0.2s ease;
      white-space: nowrap;
    }
    .live-task-pill.show {
      opacity: 1;
      transform: translateX(-50%) translateY(0);
    }
    .btn:active, .chip-toggle:active, .child-card:active, .quick-action-btn:active {
      transform: scale(0.97);
    }
    .sticky-save-bar {
      position: sticky;
      bottom: -26px;
      background: var(--surface);
      padding: 12px 0 calc(10px + env(safe-area-inset-bottom));
      margin: 16px -18px -26px;
      padding-left: 18px;
      padding-right: 18px;
      border-top: 1px solid var(--border);
      z-index: 20;
    }
    .btn-dirty {
      box-shadow: 0 0 0 2px var(--amber), 0 6px 18px rgba(245,158,11,0.32);
    }
  </style>
</head>
<body>

  <!-- Global Busy Progress Widget (Blocks duplicate taps while router applies firewall/DHCP changes) -->
  <div class="busy-overlay" id="busy-overlay">
    <div class="busy-card">
      <div class="busy-spinner"></div>
      <div class="busy-title" id="busy-title">Applying Changes...</div>
      <div class="busy-sub" id="busy-sub">Please wait while OPNsense updates firewall &amp; DNS rules.</div>
    </div>
  </div>

  <!-- Non-blocking Background Task Pill & Completion Toast -->
  <div class="live-task-pill" id="live-task-pill"><span class="btn-spin"></span><span id="live-task-text">Applying...</span></div>
  <div class="toast-pill" id="toast-pill">✓ Changes Applied</div>

  <!-- Top Header -->
  <header class="app-header">
    <div class="brand">
      <img src="/kiddogate/logo.png?v=1" alt="KiddoGate" style="object-fit:contain;" />
      <div>
        <div class="brand-title">Kiddo<span style="color:#38bdf8;">Gate</span></div>
        <div class="brand-sub" id="hdr-subtitle">Parental Control</div>
      </div>
    </div>
    <div class="header-controls">
      <div class="mode-pill">
        <button type="button" id="btn-mode-simple" class="active" onclick="setAppMode('simple')">Simple</button>
        <button type="button" id="btn-mode-advanced" onclick="setAppMode('advanced')">Advanced</button>
      </div>
      <button type="button" class="theme-btn" id="btn-refresh-app" onclick="manualRefreshApp()" onpointerdown="startHardReloadHold()" onpointerup="cancelHardReloadHold()" onpointerleave="cancelHardReloadHold()" title="Tap to refresh data • Hold to reload app">🔄</button>
      <button type="button" class="theme-btn" id="btn-theme-toggle" onclick="toggleTheme()" title="Switch Light / Dark Theme">🌙</button>
    </div>
  </header>

  <!-- Login / Passcode View -->
  <div id="view-login" class="container hidden" style="padding-top: 36px;">
    <div class="card" style="text-align: center; padding: 32px 22px;">
      <img src="/kiddogate/logo.png?v=1" alt="KiddoGate" style="width: 82px; height: 82px; object-fit:contain; margin-bottom: 14px;" />
      <h2 style="margin: 0 0 6px; font-weight: 800;">Kiddo<span style="color:#38bdf8;">Gate</span> Sign-In</h2>
      <p style="color: var(--muted); font-size: 0.88rem; margin-bottom: 22px;">
        Enter your Parent Passcode shown in the router dashboard, or scan the QR pairing code.
      </p>
      <div class="form-group">
        <input type="password" id="login-pin-input" class="form-control" style="text-align: center; font-size: 1.15rem;" placeholder="Enter Passcode" />
      </div>
      <div id="login-error" style="color: var(--red); font-size: 0.84rem; margin-bottom: 12px; font-weight: 600;" class="hidden">Incorrect Parent Passcode.</div>
      <button type="button" class="btn btn-brand btn-block" onclick="submitPinLogin()">Unlock KiddoGate</button>
    </div>
  </div>

  <!-- Main Content -->
  <div id="view-main" class="container hidden">

    <!-- TAB 1: FAMILY PROFILES (Clean Summary Cards; Tap Card for Full Controls) -->
    <div id="tab-family">
      <div class="section-bar">
        <h2 class="section-title">Family Profiles</h2>
        <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap; justify-content:flex-end;">
          <button type="button" class="btn btn-sm btn-ghost" onclick="dinnerPauseAll()" title="Pause all kids for 30 minutes">🍽️ Dinner 30m</button>
          <button type="button" id="btn-pause-all" class="btn btn-sm btn-amber" onclick="togglePauseAllProfiles()">⏸️ Pause All</button>
          <button type="button" class="btn btn-sm btn-brand" onclick="openNewProfileSheet()">+ Add Child</button>
        </div>
      </div>
      <div id="mob-requests-banner"></div>
      <div id="mob-unknown-banner"></div>
      <div id="family-cards-list"></div>
    </div>

    <!-- TAB 2: DEVICES -->
    <div id="tab-devices" class="hidden">
      <div class="section-bar">
        <h2 class="section-title">Family Devices</h2>
        <button type="button" class="btn btn-sm btn-brand" onclick="scanNetworkDevices()">Scan Wi-Fi / LAN</button>
      </div>

      <div id="discovered-box" class="card hidden">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
          <strong style="font-size:0.9rem; color:var(--brand);">Discovered on Wi-Fi / LAN</strong>
          <input type="text" id="dev-filter-input" class="form-control" style="width:155px; padding:6px 10px; font-size:0.8rem;" placeholder="Search device..." oninput="renderDiscoveredList()" />
        </div>
        <div id="discovered-list" style="max-height:280px; overflow-y:auto;"></div>
      </div>

      <div id="assigned-devices-list"></div>
    </div>

    <!-- TAB 3: BEDTIMES & ROUTINES -->
    <div id="tab-schedules" class="hidden">
      <div class="section-bar">
        <div>
          <h2 class="section-title" style="margin:0;">Bedtimes &amp; Routines</h2>
          <div id="mob-router-clock" style="font-size:0.72rem; color:var(--muted); margin-top:2px;"></div>
        </div>
        <button type="button" class="btn btn-sm btn-brand" onclick="openScheduleSheet()">+ Custom</button>
      </div>

      <div class="card">
        <div style="font-size:0.8rem; color:var(--muted); margin-bottom:8px; font-weight:700;">1-Tap Quick Routine Presets</div>
        <div class="form-group">
          <select id="preset-profile-select" class="form-control"></select>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px;">
          <button type="button" class="btn btn-sm btn-amber" onclick="addPresetSchedule('School Night Bedtime', 'block', ['sun','mon','tue','wed','thu'], '21:00', '07:00')">🌙 School Night (9PM)</button>
          <button type="button" class="btn btn-sm btn-amber" onclick="addPresetSchedule('Weekend Bedtime', 'block', ['fri','sat'], '22:30', '07:30')">🌙 Weekend (10:30PM)</button>
          <button type="button" class="btn btn-sm btn-purple" onclick="addPresetSchedule('Afternoon Homework', 'homework', ['mon','tue','wed','thu','fri'], '15:30', '17:30')">📚 Homework (3:30PM)</button>
          <button type="button" class="btn btn-sm btn-danger" onclick="addPresetSchedule('Dinner Offline Hour', 'block', ['mon','tue','wed','thu','fri','sat','sun'], '18:00', '19:00')">🍽️ Dinner (6-7PM)</button>
        </div>
      </div>

      <div id="schedules-list"></div>
    </div>

    <!-- TAB 4: ACTIVITY & INSIGHTS -->
    <div id="tab-insights" class="hidden">
      <div class="section-bar">
        <h2 class="section-title">Screen Time &amp; Activity</h2>
        <div style="display:flex; gap:6px;">
          <button type="button" class="btn btn-sm btn-amber" onclick="clearLogsAndCounters()">🗑️ Reset</button>
        </div>
      </div>
      <div id="activity-profile-filter" style="display:flex; flex-wrap:wrap; gap:6px; margin-bottom:12px;"></div>
      <div id="history-cards-list"></div>

      <div class="card">
        <h4 style="margin:0 0 10px; font-size:0.95rem; font-weight:800;">🌐 Top Sites &amp; Apps Today</h4>
        <div id="mob-top-sites-list" style="font-size:0.81rem;"></div>
      </div>

      <div id="mob-suspicious-card" class="card hidden" style="border-color:rgba(245,158,11,0.45);">
        <h4 style="margin:0 0 8px; font-size:0.95rem; font-weight:800; color:var(--amber);">🔍 Smart Content Alerts &amp; Review</h4>
        <div style="font-size:0.75rem; color:var(--muted); margin-bottom:10px;">
          Brand-new or unlisted proxy, adult, gambling, unblocked-game, or AI sites detected automatically.
        </div>
        <div id="mob-suspicious-list" style="font-size:0.81rem;"></div>
      </div>

      <div class="card adv-only">
        <h4 style="margin:0 0 10px; font-size:0.95rem; font-weight:800;">🛡️ Firewall &amp; DNS Blocks by Device (Tap to Expand)</h4>
        <div id="mob-pf-hits-list" style="font-size:0.81rem;"></div>
      </div>

      <div class="card">
        <h4 style="margin:0 0 10px; font-size:0.95rem; font-weight:800;">Recent Events &amp; Alerts</h4>
        <div id="events-list" style="max-height:260px; overflow-y:auto; font-size:0.82rem;"></div>
      </div>
    </div>

    <!-- TAB 5: DEDICATED SETTINGS -->
    <div id="tab-settings" class="hidden">
      <div class="section-bar">
        <h2 class="section-title">Settings</h2>
        <div style="display:flex; gap:6px;">
          <button type="button" class="btn btn-sm btn-ghost" onclick="signOutApp()" title="Lock app &amp; clear saved session">🔒 Lock App</button>
        </div>
      </div>

      <div class="card">
        <h4 style="margin:0 0 4px; color:var(--brand); font-weight:800;">🔒 New &amp; Rotated Device Quarantine</h4>
        <div style="font-size:0.75rem; color:var(--muted); margin-bottom:10px;">
          Stops randomized-MAC bypass: any brand-new unknown device joining Wi-Fi is locked down automatically. Existing connected devices are auto-trusted when enabled.
        </div>
        <div class="switch-row">
          <div>
            <div style="font-weight:700; font-size:0.88rem;">Quarantine Unknown New Devices</div>
            <div style="font-size:0.73rem; color:var(--muted);" id="quarantine-status-line">Off — new devices get normal Wi-Fi access</div>
          </div>
          <input type="checkbox" id="cfg-quarantine-macs" onchange="saveGeneralSettings()" />
        </div>
        <div class="switch-row" style="gap:10px;">
          <div style="flex:1;">
            <div style="font-weight:700; font-size:0.86rem;">Quarantine Action</div>
            <div style="font-size:0.72rem; color:var(--muted);">What happens until you Trust or Assign the device</div>
          </div>
          <select id="cfg-quarantine-profile" class="form-control" style="width:auto; min-width:190px; font-size:0.8rem;" onchange="saveGeneralSettings()">
            <option value="">🚫 Block Internet (Allow Router)</option>
            <option value="__safe_guest__">🛡️ Safe Guest (Adult/VPN Filter)</option>
            <option value="__alert_only__">🔔 Alert Only (Don't Block)</option>
          </select>
        </div>
      </div>

      <div class="card">
        <h4 style="margin:0 0 10px; color:var(--brand); font-weight:800;">📲 Parent App &amp; Security</h4>
        <div style="display:flex; gap:8px; align-items:center;">
          <input type="password" id="cfg-new-pin" class="form-control" placeholder="New Parent Passcode (6+ chars)" />
          <button type="button" class="btn btn-sm btn-brand" onclick="changeParentPin()">Update PIN</button>
        </div>
        <div style="margin-top:12px; padding-top:12px; border-top:1px solid var(--border);">
          <a href="http://kiddogate.lan:8088/KiddoGate.mobileconfig" id="btn-ios-webclip" class="btn btn-sm btn-ghost btn-block" style="text-decoration:none; display:flex; align-items:center; justify-content:center; gap:7px; padding:9px 12px;">
            <img src="/kiddogate/logo.png?v=1" alt="" style="width:18px; height:18px; object-fit:contain;" />
            <span>📲 Install iPhone Home Screen App (With Logo)</span>
          </a>
          <div style="font-size:0.71rem; color:var(--muted); margin-top:5px; text-align:center;">
            iPhone: Tap above &rarr; Allow &rarr; open <strong>Settings &rarr; Profile Downloaded &rarr; Install</strong>
          </div>
        </div>
      </div>

      <div class="card">
        <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:4px;">
          <h4 style="margin:0; color:var(--brand); font-weight:800;">📱 Mobile App &amp; Remote Access</h4>
          <span id="relay-conn-badge" style="font-size:0.7rem; font-weight:700; padding:3px 8px; border-radius:999px; background:var(--surface-alt); color:var(--muted);">Off</span>
        </div>
        <div style="font-size:0.75rem; color:var(--muted); margin-bottom:10px;">
          Zero-knowledge End-to-End Encrypted remote management via <code>relay.kiddogate.com</code> with zero open WAN ports. Off by default.
        </div>
        <div class="switch-row">
          <div>
            <div style="font-weight:700; font-size:0.88rem;">Enable Remote Access Relay</div>
            <div style="font-size:0.72rem; color:var(--muted);" id="relay-status-detail">Local LAN only</div>
          </div>
          <input type="checkbox" id="cfg-remote-relay" onchange="toggleRemoteRelay()" />
        </div>
        <div style="margin-top:10px; display:flex; gap:8px; flex-wrap:wrap;">
          <button type="button" class="btn btn-sm btn-brand" onclick="generatePairingQr()">📷 Pair Mobile App</button>
          <button type="button" class="btn btn-sm btn-ghost" onclick="loadRelayStatus()">🔄 Refresh</button>
        </div>
        <div id="relay-pairing-box" class="hidden" style="margin-top:10px; padding:12px; border-radius:12px; background:var(--surface-alt); border:1px solid var(--border); text-align:center;">
          <div style="font-weight:700; font-size:0.8rem; margin-bottom:8px;">⏱️ Scan with KiddoGate Mobile App (valid 90s on Home Wi-Fi)</div>
          <div id="relay-qr-svg" style="display:inline-block; background:#ffffff; padding:10px; border-radius:12px; margin-bottom:10px;"></div>
          <textarea id="relay-pairing-code" readonly rows="2" class="form-control" style="font-family:monospace; font-size:0.7rem; word-break:break-all; text-align:left;"></textarea>
          <div style="display:flex; gap:8px; margin-top:6px; justify-content:center;">
            <button type="button" class="btn btn-sm btn-ghost" onclick="copyPairingCode()">📋 Copy Code</button>
            <button type="button" class="btn btn-sm btn-ghost" onclick="document.getElementById('relay-pairing-box').classList.add('hidden')">Close</button>
          </div>
        </div>
        <div id="relay-paired-list" style="margin-top:10px;"></div>
      </div>

      <div class="card">
        <h4 style="margin:0 0 4px; color:var(--brand); font-weight:800;">💾 Policy Backup &amp; Restore</h4>
        <div style="font-size:0.76rem; color:var(--muted); margin-bottom:10px;">
          Export or restore all child profiles, app rules, quotas, and schedules as portable JSON (excludes PIN &amp; tokens).
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px;">
          <button type="button" class="btn btn-sm btn-ghost" onclick="exportPolicyBackup()">⬇️ Export JSON</button>
          <button type="button" class="btn btn-sm btn-ghost" onclick="document.getElementById('policy-import-file').click()">⬆️ Import JSON</button>
        </div>
        <input type="file" id="policy-import-file" accept=".json,application/json" style="display:none;" onchange="importPolicyBackup(this)" />
      </div>

      <div id="advanced-settings-panel" class="card hidden">
        <h4 style="margin:0 0 10px; color:var(--brand); font-weight:800;">🛡️ Router Protection Engine</h4>

        <div class="switch-row">
          <div>
            <div style="font-weight:700; font-size:0.9rem;">SafeSearch &amp; YouTube Filter</div>
            <div style="font-size:0.75rem; color:var(--muted);">Per-child Unbound DNS SafeSearch</div>
          </div>
          <input type="checkbox" id="cfg-safesearch" onchange="saveGeneralSettings()" />
        </div>

        <div class="switch-row">
          <div>
            <div style="font-weight:700; font-size:0.9rem;">Transparent DNS Redirect (Port 53)</div>
            <div style="font-size:0.75rem; color:var(--muted);">Intercept external DNS queries to Unbound</div>
          </div>
          <input type="checkbox" id="cfg-redirect-dns" onchange="saveGeneralSettings()" />
        </div>

        <div class="switch-row">
          <div>
            <div style="font-weight:700; font-size:0.9rem;">Block iCloud Private Relay &amp; DoH</div>
            <div style="font-size:0.75rem; color:var(--muted);">Prevent Safari proxy &amp; encrypted DNS bypass</div>
          </div>
          <input type="checkbox" id="cfg-private-relay" onchange="saveGeneralSettings()" />
        </div>

        <div class="switch-row">
          <div>
            <div style="font-weight:700; font-size:0.9rem;">Prevent IPv6 Bypass (Dual-Stack)</div>
            <div style="font-size:0.75rem; color:var(--muted);">Track IPv6 via NDP &amp; close IPv6 internet bypass</div>
          </div>
          <input type="checkbox" id="cfg-block-ipv6" onchange="saveGeneralSettings()" />
        </div>

        <div class="switch-row">
          <div>
            <div style="font-weight:700; font-size:0.9rem;">Suricata Layer-7 NGFW (SNI / JA3 / Flow)</div>
            <div style="font-size:0.75rem; color:var(--muted);" id="mob-suricata-status">TLS/QUIC SNI, JA3/JA4 &amp; VPN/Torrent engine</div>
          </div>
          <input type="checkbox" id="cfg-suricata-l7" onchange="saveGeneralSettings()" />
        </div>

        <div class="switch-row" style="gap:10px;">
          <div style="flex:1;">
            <div style="font-weight:700; font-size:0.88rem;">Suricata Enforcement Mode</div>
            <div style="font-size:0.73rem; color:var(--muted);">DNS + pf always stay active as fallback</div>
          </div>
          <select id="cfg-suricata-mode" class="form-control" style="width:auto; min-width:165px; font-size:0.8rem;" onchange="saveGeneralSettings()">
            <option value="ids">IDS (Passive + pf)</option>
            <option value="ips">IPS (Inline Drop + pf)</option>
          </select>
        </div>

        <div class="switch-row">
          <div>
            <div style="font-weight:700; font-size:0.9rem;">Community Category Blocklist Feeds</div>
            <div style="font-size:0.75rem; color:var(--muted);" id="feeds-status-line">StevenBlack &amp; BlocklistProject feeds</div>
          </div>
          <input type="checkbox" id="cfg-feeds" onchange="saveGeneralSettings()" />
        </div>

        <div style="margin-top:12px; padding-top:12px; border-top:1px solid var(--border);">
          <div style="font-weight:700; font-size:0.9rem; margin-bottom:2px;">Local Media Servers (Plex / Jellyfin)</div>
          <div style="font-size:0.73rem; color:var(--muted); margin-bottom:8px;">
            Optional <code>IP:Port</code>, CIDR, or internal hostname targets. Surgical <code>IP:Port</code> rules apply across VLANs/subnets; raw IP blocking requires kids and the media server to be on separate VLANs/subnets.
          </div>
          <div style="margin-bottom:8px;">
            <label style="font-size:0.75rem; font-weight:700; color:var(--muted); display:block; margin-bottom:3px;">Plex Server(s)</label>
            <input type="text" id="cfg-plex-servers" class="form-control" placeholder="e.g. 192.168.1.50:32400, plex.home.lan" style="font-size:0.8rem;" />
          </div>
          <div style="margin-bottom:8px;">
            <label style="font-size:0.75rem; font-weight:700; color:var(--muted); display:block; margin-bottom:3px;">Jellyfin Server(s)</label>
            <input type="text" id="cfg-jellyfin-servers" class="form-control" placeholder="e.g. 192.168.1.50:8096, jellyfin.home.lan" style="font-size:0.8rem;" />
          </div>
          <button type="button" class="btn btn-sm btn-brand btn-block" onclick="saveGeneralSettings()">Save Local Servers</button>
        </div>

        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-top:14px;">
          <button type="button" class="btn btn-sm" id="btn-mob-feeds" onclick="triggerFeedUpdate()">🔄 Refresh Feeds</button>
          <button type="button" class="btn btn-sm" id="btn-mob-asn" onclick="triggerAsnUpdate()">🌐 Refresh BGP ASNs</button>
        </div>
      </div>

      <div id="simple-engine-hint" class="card" style="text-align:center; padding:14px;">
        <div style="font-size:0.8rem; color:var(--muted); margin-bottom:8px;">
          Router DNS, IPv6, Suricata L7, and blocklist feed controls are hidden in Simple Mode.
        </div>
        <button type="button" class="btn btn-sm btn-ghost" onclick="setAppMode('advanced')">Switch to Advanced Mode</button>
      </div>
    </div>

  </div>

  <!-- Bottom Navigation Bar -->
  <nav class="bottom-nav" id="bottom-nav">
    <button type="button" class="nav-item active" data-tab="family" onclick="switchTab('family')">
      <span class="nav-icon">👨‍👩‍👧‍👦</span>
      <span>Family</span>
    </button>
    <button type="button" class="nav-item" data-tab="devices" onclick="switchTab('devices')">
      <span class="nav-icon">📱</span>
      <span>Devices</span>
    </button>
    <button type="button" class="nav-item" data-tab="schedules" onclick="switchTab('schedules')">
      <span class="nav-icon">⏰</span>
      <span>Routines</span>
    </button>
    <button type="button" class="nav-item" data-tab="insights" onclick="switchTab('insights')">
      <span class="nav-icon">📊</span>
      <span id="nav-insights-label">Activity</span>
    </button>
    <button type="button" class="nav-item" data-tab="settings" onclick="switchTab('settings')">
      <span class="nav-icon">⚙️</span>
      <span>Settings</span>
    </button>
  </nav>

  <!-- Unified Child Control Center Sheet (Opens when tapping any Child Card) -->
  <div class="modal-backdrop" id="sheet-profile" onclick="if(event.target===this)closeSheet('sheet-profile')">
    <div class="modal-sheet">
      <div class="sheet-handle"></div>
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:14px;">
        <h3 style="margin:0; font-weight:800; font-size:1.2rem;" id="sheet-profile-title">Child Controls</h3>
        <button type="button" class="btn btn-sm" onclick="closeSheet('sheet-profile')">Done</button>
      </div>
      <input type="hidden" id="edit-prof-uuid" />

      <!-- Quick Instant Actions Section (Only shown when editing an existing child) -->
      <div id="sheet-quick-actions">
        <div class="action-group-title" style="margin-top:0;">Instant Internet Pause</div>
        <div class="pill-row">
          <button type="button" class="btn btn-sm btn-danger" onclick="sheetPause(1, 30)">⏸️ 30 Min</button>
          <button type="button" class="btn btn-sm btn-danger" onclick="sheetPause(1, 60)">⏸️ 1 Hour</button>
          <button type="button" class="btn btn-sm btn-danger" onclick="sheetPause(1, 0)">⏸️ Until Resumed</button>
        </div>
        <button type="button" id="sheet-btn-resume" class="btn btn-sm btn-success btn-block hidden" style="margin-top:8px;" onclick="sheetPause(0, 0)">▶️ Resume Internet Now</button>

        <div class="action-group-title">Homework Focus Mode (Blocks Games, Video &amp; Social)</div>
        <div class="pill-row">
          <button type="button" class="btn btn-sm btn-purple" onclick="sheetHomework(1, 60)">📚 1 Hour</button>
          <button type="button" class="btn btn-sm btn-purple" onclick="sheetHomework(1, 120)">📚 2 Hours</button>
          <button type="button" class="btn btn-sm" onclick="sheetHomework(0, 0)">✅ Turn Off</button>
        </div>

        <div class="action-group-title">Screen-Time Rewards</div>
        <div class="pill-row" style="flex-wrap:wrap; gap:6px;">
          <button type="button" class="btn btn-sm btn-brand" onclick="sheetBonus(5)">+5m</button>
          <button type="button" class="btn btn-sm btn-brand" onclick="sheetBonus(15)">+15m</button>
          <button type="button" class="btn btn-sm btn-brand" onclick="sheetBonus(30)">+30m</button>
          <button type="button" class="btn btn-sm btn-brand" onclick="sheetBonus(60)">+1h</button>
          <button type="button" class="btn btn-sm btn-brand" onclick="sheetBonus(120)">+2h</button>
          <button type="button" class="btn btn-sm btn-ghost" onclick="openBonusSheet(document.getElementById('edit-prof-uuid').value)">⏱️ Custom...</button>
          <button type="button" class="btn btn-sm" onclick="sheetResetQuota()">🔄 Reset Today</button>
        </div>
        <hr style="border:none; border-top:1px solid var(--border); margin:18px 0 14px;" />
      </div>

      <!-- 1-Tap Age Presets for Non-Technical Parents -->
      <div style="margin-bottom:14px; padding:10px 12px; border-radius:12px; background:var(--surface-alt); border:1px solid var(--border);">
        <div style="font-size:0.74rem; font-weight:800; color:var(--muted); margin-bottom:7px; text-transform:uppercase; letter-spacing:0.04em;">✨ 1-Tap Age Presets</div>
        <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:6px;">
          <button type="button" class="btn btn-sm btn-ghost" style="padding:7px 4px; font-size:0.74rem;" onclick="applyAgePreset('kid')">🧸 Under 10</button>
          <button type="button" class="btn btn-sm btn-ghost" style="padding:7px 4px; font-size:0.74rem;" onclick="applyAgePreset('tween')">🎒 10–13</button>
          <button type="button" class="btn btn-sm btn-ghost" style="padding:7px 4px; font-size:0.74rem;" onclick="applyAgePreset('teen')">🎧 14+</button>
        </div>
      </div>

      <!-- Profile Name & Quotas -->
      <div class="form-group">
        <label>Child / Profile Name</label>
        <input type="text" id="edit-prof-name" class="form-control" placeholder="e.g. Alex" />
      </div>

      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
        <div class="form-group">
          <label>School Day Limit (min)</label>
          <input type="number" id="edit-prof-quota" class="form-control" min="0" max="1440" placeholder="0 = Unlimited" />
          <div style="display:flex; gap:4px; margin-top:5px; flex-wrap:wrap;">
            <button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px; font-size:0.68rem;" onclick="setQuotaPreset('edit-prof-quota', 0)">∞</button>
            <button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px; font-size:0.68rem;" onclick="setQuotaPreset('edit-prof-quota', 60)">1h</button>
            <button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px; font-size:0.68rem;" onclick="setQuotaPreset('edit-prof-quota', 120)">2h</button>
            <button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px; font-size:0.68rem;" onclick="setQuotaPreset('edit-prof-quota', 180)">3h</button>
          </div>
        </div>
        <div class="form-group">
          <label>Weekend Limit (min)</label>
          <input type="number" id="edit-prof-weekend-quota" class="form-control" min="0" max="1440" placeholder="0 = Same" />
          <div style="display:flex; gap:4px; margin-top:5px; flex-wrap:wrap;">
            <button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px; font-size:0.68rem;" onclick="setQuotaPreset('edit-prof-weekend-quota', 0)">∞</button>
            <button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px; font-size:0.68rem;" onclick="setQuotaPreset('edit-prof-weekend-quota', 120)">2h</button>
            <button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px; font-size:0.68rem;" onclick="setQuotaPreset('edit-prof-weekend-quota', 180)">3h</button>
            <button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px; font-size:0.68rem;" onclick="setQuotaPreset('edit-prof-weekend-quota', 240)">4h</button>
          </div>
        </div>
      </div>

      <!-- Per-App Daily Time Limits Builder -->
      <div style="margin-top:10px; padding:11px 12px; border-radius:12px; background:var(--surface-alt); border:1px solid var(--border);">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:7px;">
          <div style="font-size:0.78rem; font-weight:800; color:var(--text);">⏱️ Per-App Daily Time Limits</div>
          <span style="font-size:0.68rem; color:var(--muted);">Blocks only that app</span>
        </div>
        <div style="display:flex; gap:6px; align-items:center;">
          <select id="aq-app-select" class="form-control" style="flex:1; padding:7px 10px; font-size:0.8rem; cursor:pointer;"></select>
          <div style="display:flex; align-items:center; gap:4px;">
            <input type="number" id="aq-min-input" class="form-control" style="width:66px; padding:7px 8px; font-size:0.8rem; text-align:center;" min="5" max="720" value="60" placeholder="60" />
            <span style="font-size:0.72rem; color:var(--muted); font-weight:700;">min</span>
          </div>
          <button type="button" class="btn btn-sm btn-brand" onclick="addAppQuotaItem()">+ Add</button>
        </div>
        <div id="aq-quick-presets" style="margin-top:7px; display:flex; flex-wrap:wrap; gap:5px;"></div>
        <div id="aq-items-list" style="margin-top:8px; display:flex; flex-direction:column; gap:5px;"></div>
      </div>

      <!-- Associated Devices for this Child Profile (with 1-Tap Remove & Quick Link to Add Device) -->
      <div id="sheet-devices-section">
        <div style="display:flex; justify-content:space-between; align-items:center; margin:16px 0 8px;">
          <div class="action-group-title" style="margin:0;">Assigned Devices</div>
          <button type="button" class="btn btn-sm" style="padding:4px 9px; font-size:0.74rem; color:var(--brand);" onclick="closeSheet('sheet-profile'); switchTab('devices'); scanNetworkDevices();">+ Add Device</button>
        </div>
        <div id="sheet-profile-devices-list"></div>
      </div>

      <div class="action-group-title">Apps &amp; Games (Tap to Block / Allow)</div>
      <div class="chip-grid" id="apps-chip-grid"></div>

      <div class="action-group-title">Content Categories (Tap to Block)</div>
      <div class="chip-grid" id="cats-chip-grid"></div>

      <!-- Advanced Profile Fields -->
      <div id="prof-advanced-fields" class="hidden" style="margin-top:14px;">
        <div class="form-group">
          <label>Custom Blocked Domains (comma-separated)</label>
          <input type="text" id="edit-prof-custom-block" class="form-control" placeholder="example.com, badsite.org" />
        </div>
        <div class="form-group">
          <label>Always Allowed Domains (School Portal Allowlist)</label>
          <input type="text" id="edit-prof-custom-allow" class="form-control" placeholder="classroom.google.com, school.edu" />
        </div>
      </div>

      <!-- Sticky Bottom Save Bar inside Child Profile Sheet -->
      <div class="sticky-save-bar">
        <div id="profile-save-feedback" class="hidden" style="margin-bottom:8px; padding:9px 12px; border-radius:10px; font-weight:700; font-size:0.82rem; text-align:center;"></div>
        <button type="button" id="btn-save-profile" class="btn btn-brand btn-block" style="padding:13px; font-size:0.95rem;" onclick="saveProfilePolicy(this)">💾 Save Changes</button>
      </div>
    </div>
  </div>

  <!-- Modal Sheet: Flexible Bonus Time Picker (+5m/+15m/+30m/+1h/+2h & Custom h:m) -->
  <div class="modal-backdrop" id="sheet-bonus" onclick="if(event.target===this)closeSheet('sheet-bonus')">
    <div class="modal-sheet">
      <div class="sheet-handle"></div>
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
        <h3 style="margin:0; font-weight:800;" id="bonus-sheet-title">⏱️ Add Time</h3>
        <button type="button" class="btn btn-sm" onclick="closeSheet('sheet-bonus')">Close</button>
      </div>
      <input type="hidden" id="bonus-prof-uuid" />
      <div style="display:grid; grid-template-columns:repeat(5, 1fr); gap:6px; margin-bottom:16px;">
        <button type="button" class="btn btn-sm btn-ghost" onclick="grantBonusFromSheet(5)">+5m</button>
        <button type="button" class="btn btn-sm btn-ghost" onclick="grantBonusFromSheet(15)">+15m</button>
        <button type="button" class="btn btn-sm btn-ghost" onclick="grantBonusFromSheet(30)">+30m</button>
        <button type="button" class="btn btn-sm btn-ghost" onclick="grantBonusFromSheet(60)">+1h</button>
        <button type="button" class="btn btn-sm btn-ghost" onclick="grantBonusFromSheet(120)">+2h</button>
      </div>
      <div style="background:var(--surface-alt); border:1px solid var(--border); border-radius:14px; padding:14px; margin-bottom:14px;">
        <div style="text-align:center; margin-bottom:12px;">
          <div id="bonus-custom-preview" style="font-size:1.75rem; font-weight:900;">+30m</div>
          <div id="bonus-custom-sub" style="font-size:0.78rem; color:var(--muted); font-weight:600;">(30 min)</div>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:14px;">
          <div>
            <div style="font-size:0.7rem; font-weight:800; color:var(--muted); text-transform:uppercase; text-align:center; margin-bottom:5px;">Hours</div>
            <div style="display:flex; align-items:center; justify-content:space-between; background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:4px;">
              <button type="button" class="btn btn-sm" style="min-width:36px; padding:6px 0;" onclick="stepBonusDuration(-60)">−</button>
              <strong id="bonus-hours-val" style="min-width:34px; text-align:center;">0h</strong>
              <button type="button" class="btn btn-sm" style="min-width:36px; padding:6px 0;" onclick="stepBonusDuration(60)">+</button>
            </div>
          </div>
          <div>
            <div style="font-size:0.7rem; font-weight:800; color:var(--muted); text-transform:uppercase; text-align:center; margin-bottom:5px;">Minutes</div>
            <div style="display:flex; align-items:center; justify-content:space-between; background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:4px;">
              <button type="button" class="btn btn-sm" style="min-width:36px; padding:6px 0;" onclick="stepBonusDuration(-5)">−</button>
              <strong id="bonus-mins-val" style="min-width:34px; text-align:center;">30m</strong>
              <button type="button" class="btn btn-sm" style="min-width:36px; padding:6px 0;" onclick="stepBonusDuration(5)">+</button>
            </div>
          </div>
        </div>
        <button type="button" id="btn-bonus-grant" class="btn btn-brand btn-block" style="padding:12px; font-weight:800;" onclick="grantBonusFromSheet(bonusCustomMinutes)">Grant +30m</button>
      </div>
      <button type="button" class="btn btn-sm btn-danger btn-block" style="padding:11px;" onclick="resetBonusFromSheet()">🔄 Reset Today's Time &amp; Bonus</button>
    </div>
  </div>

  <!-- Modal Sheet: Add / Edit Routine (Used by Presets, + Custom, and Edit) -->
  <div class="modal-backdrop" id="sheet-schedule" onclick="if(event.target===this)closeSheet('sheet-schedule')">
    <div class="modal-sheet">
      <div class="sheet-handle"></div>
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
        <h3 style="margin:0; font-weight:800;" id="sheet-sched-title">Add Routine</h3>
        <button type="button" class="btn btn-sm" onclick="closeSheet('sheet-schedule')">Close</button>
      </div>
      <input type="hidden" id="sched-uuid" />
      <div class="form-group">
        <label>Routine Name</label>
        <input type="text" id="sched-name" class="form-control" placeholder="e.g. School Night Bedtime" />
      </div>
      <div class="form-group">
        <label>Child Profile</label>
        <select id="sched-profile" class="form-control"></select>
      </div>
      <div class="form-group">
        <label>Mode</label>
        <select id="sched-mode" class="form-control">
          <option value="block">🌙 Bedtime / Offline (Block All Internet)</option>
          <option value="homework">📚 Homework / Focus (Block Games, Video &amp; Social Only)</option>
          <option value="allow_only">✅ Allowed Window Only (Block Outside Hours)</option>
        </select>
      </div>
      <div class="form-group">
        <label>Active Days (Tap to Toggle)</label>
        <div id="sched-days-row" style="display:grid; grid-template-columns:repeat(7, 1fr); gap:5px;"></div>
      </div>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
        <div class="form-group">
          <label>Start Time</label>
          <input type="time" id="sched-start" class="form-control" value="21:00" />
        </div>
        <div class="form-group">
          <label>End Time</label>
          <input type="time" id="sched-end" class="form-control" value="07:00" />
        </div>
      </div>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
        <div class="form-group">
          <label>Start Date (Optional)</label>
          <input type="date" id="sched-start-date" class="form-control" value="" />
        </div>
        <div class="form-group">
          <label>End Date (Optional)</label>
          <input type="date" id="sched-end-date" class="form-control" value="" />
        </div>
      </div>
      <div style="font-size:0.72rem; color:var(--muted); margin:-6px 0 12px;">
        Leave blank for year-round. Set dates for School Breaks / Holidays (automatically overrides regular bedtime on those dates).
      </div>
      <button type="button" class="btn btn-brand btn-block" style="padding:13px;" onclick="saveCustomSchedule()">💾 Save Routine</button>
    </div>
  </div>

  <script>
    const ALL_APPS = [
      { id: 'tiktok', label: '🎵 TikTok' },
      { id: 'youtube', label: '▶️ YouTube' },
      { id: 'roblox', label: '🎮 Roblox' },
      { id: 'fortnite', label: '🎯 Fortnite' },
      { id: 'rockstar', label: '🚗 GTA / Rockstar' },
      { id: 'minecraft', label: '⛏️ Minecraft' },
      { id: 'instagram', label: '📸 Instagram' },
      { id: 'snapchat', label: '👻 Snapchat' },
      { id: 'facebook', label: '💬 FB & Messenger' },
      { id: 'whatsapp', label: '🟢 WhatsApp' },
      { id: 'telegram', label: '✈️ Telegram' },
      { id: 'discord', label: '🎧 Discord' },
      { id: 'characterai', label: '🤖 Character.AI' },
      { id: 'chatgpt', label: '🧠 ChatGPT' },
      { id: 'netflix', label: '🍿 Netflix' },
      { id: 'plex', label: '🟠 Plex' },
      { id: 'jellyfin', label: '🟣 Jellyfin' },
      { id: 'disneyplus', label: '🏰 Disney+' },
      { id: 'primevideo', label: '🎬 Prime Video' },
      { id: 'hulu', label: '📺 Hulu' },
      { id: 'max', label: '🟣 Max' },
      { id: 'twitch', label: '🟣 Twitch' },
      { id: 'spotify', label: '🎧 Spotify' },
      { id: 'steam', label: '🕹️ Steam' },
      { id: 'playstation', label: '🎮 PlayStation' },
      { id: 'xbox', label: '❎ Xbox Live' },
      { id: 'nintendo', label: '🍄 Nintendo' },
      { id: 'reddit', label: '👽 Reddit' },
      { id: 'pinterest', label: '📌 Pinterest' },
      { id: 'threads', label: '🧵 Threads' },
      { id: 'x', label: '✖️ X / Twitter' }
    ];

    const ALL_CATS = [
      { id: 'adult', label: '🔞 Adult & Mature' },
      { id: 'gambling', label: '🎰 Gambling' },
      { id: 'dating', label: '💘 Dating' },
      { id: 'piracy', label: '🏴‍☠️ Piracy' },
      { id: 'social', label: '📱 Social Media' },
      { id: 'gaming', label: '🎮 Online Gaming' },
      { id: 'video', label: '📺 Video & Streaming' },
      { id: 'chat', label: '💬 Messaging' },
      { id: 'ai', label: '🤖 AI Chatbots' },
      { id: 'vpn', label: '🛡️ VPN & Proxies' }
    ];

    // Theme management (defaults to clean modern Daylight theme!)
    let currentTheme = localStorage.getItem('pc_theme') || 'light';
    function applyTheme(t) {
      currentTheme = t;
      localStorage.setItem('pc_theme', t);
      document.documentElement.setAttribute('data-theme', t);
      document.getElementById('btn-theme-toggle').textContent = t === 'dark' ? '☀️' : '🌙';
      document.getElementById('meta-theme-color').setAttribute('content', t === 'dark' ? '#0b1120' : '#dfe6ef');
    }
    function toggleTheme() {
      applyTheme(currentTheme === 'dark' ? 'light' : 'dark');
    }
    applyTheme(currentTheme);

    function getCookieToken() {
      const m = document.cookie.match(/(?:^|;\s*)kg_auth_token=([^;]+)/);
      return m ? decodeURIComponent(m[1]).trim() : '';
    }

    function saveTokenEverywhere(tok) {
      if (!tok) return;
      authToken = tok.trim();
      try { localStorage.setItem('kg_auth_token', authToken); } catch (e) {}
      document.cookie = 'kg_auth_token=' + encodeURIComponent(authToken) + '; path=/kiddogate/; max-age=31536000; SameSite=Lax';
    }

    let appMode = localStorage.getItem('pc_app_mode') || 'simple';
    let authToken = localStorage.getItem('kg_auth_token') || getCookieToken() || '';
    let stateData = null;
    let discoveredDevices = [];
    let discoveredCallerIp = '';
    let selectedApps = new Set();
    let selectedCats = new Set();
    let isBootstrapping = false;

    const hashParams = new URLSearchParams((window.location.hash || '').replace(/^#/, ''));
    const urlParams = new URLSearchParams(window.location.search);
    const pairToken = hashParams.get('token') || urlParams.get('token');
    if (pairToken) {
      saveTokenEverywhere(pairToken);
      // Immediately strip token from address bar & browser history after QR pairing
      try { window.history.replaceState({}, '', '/kiddogate/index.php'); } catch (e) {}
    }

    function safeHttpUrl(rawUrl) {
      const u = String(rawUrl || '').trim();
      return /^https?:\/\//i.test(u) ? u : '';
    }

    document.addEventListener('click', (ev) => {
      const allowBtn = ev.target.closest('.js-mob-allow-domain');
      if (allowBtn) {
        ev.preventDefault();
        allowDomainFromMob(allowBtn.dataset.profile || '', allowBtn.dataset.domain || '');
        return;
      }
      const blockBtn = ev.target.closest('.js-mob-block-domain');
      if (blockBtn) {
        ev.preventDefault();
        blockDomainFromMob(blockBtn.dataset.profile || '', blockBtn.dataset.domain || '');
        return;
      }
      const relinkBtn = ev.target.closest('.js-mob-relink-dev');
      if (relinkBtn) {
        ev.preventDefault();
        relinkSuspectedDevice(
          relinkBtn.dataset.devUuid || '',
          relinkBtn.dataset.mac || '',
          relinkBtn.dataset.ip || '',
          relinkBtn.dataset.devName || ''
        );
      }
    });

    let toastTimer = null;
    let activeBgTasks = 0;

    function showToast(msg, isError = false) {
      const pill = document.getElementById('toast-pill');
      if (!pill || !msg) return;
      pill.textContent = msg;
      pill.style.background = isError ? 'var(--red)' : 'var(--text)';
      pill.style.color = isError ? '#fff' : 'var(--surface)';
      pill.classList.add('show');
      if (toastTimer) clearTimeout(toastTimer);
      toastTimer = setTimeout(() => pill.classList.remove('show'), 2400);
    }

    function updateTaskPill(label) {
      const tp = document.getElementById('live-task-pill');
      const tt = document.getElementById('live-task-text');
      if (!tp || !tt) return;
      if (activeBgTasks > 0) {
        tt.textContent = activeBgTasks > 1 ? `Applying ${activeBgTasks} changes...` : (label || 'Applying Changes...');
        tp.classList.add('show');
      } else {
        tp.classList.remove('show');
      }
    }

    function showBusy(title, subtitle) {
      activeBgTasks++;
      updateTaskPill(title);
    }

    function hideBusy(toastMessage) {
      activeBgTasks = Math.max(0, activeBgTasks - 1);
      updateTaskPill();
      if (toastMessage) showToast('✓ ' + toastMessage);
    }

    async function runWithProgress(title, subtitle, doneToast, asyncFn, btnOverride = null) {
      // Non-blocking: show inline spinner inside the clicked button + floating top pill so user can keep navigating!
      let targetBtn = btnOverride;
      if (!targetBtn) {
        const evT = (typeof window !== 'undefined' && window.event && window.event.target) ? window.event.target.closest('button') : null;
        const actEl = (document.activeElement && document.activeElement.tagName === 'BUTTON') ? document.activeElement : null;
        targetBtn = evT || actEl;
      }
      let prevHtml = null;
      let prevDisabled = false;
      if (targetBtn && targetBtn.isConnected) {
        prevHtml = targetBtn.innerHTML;
        prevDisabled = targetBtn.disabled;
        targetBtn.disabled = true;
        targetBtn.style.opacity = '0.82';
        const shortTxt = (title || 'Saving...').replace(/\.+$/, '');
        targetBtn.innerHTML = `<span class="btn-spin"></span>${esc(shortTxt.length > 18 ? 'Working...' : shortTxt)}`;
      }
      showBusy(title, subtitle);
      try {
        await asyncFn();
        hideBusy(doneToast);
      } catch (e) {
        hideBusy();
        showToast('✕ ' + (e && e.message ? e.message : 'Action failed'), true);
        throw e;
      } finally {
        if (targetBtn && targetBtn.isConnected && prevHtml !== null) {
          targetBtn.innerHTML = prevHtml;
          targetBtn.disabled = prevDisabled;
          targetBtn.style.opacity = '';
        }
      }
    }

    async function apiCall(action, payload = {}) {
      if (!authToken) authToken = localStorage.getItem('kg_auth_token') || getCookieToken() || '';
      const headers = { 'Content-Type': 'application/json' };
      if (authToken) headers['X-KiddoGate-Token'] = authToken;
      // Never send token in URL query string; authenticate cleanly via X-KiddoGate-Token header + POST body
      const url = '/kiddogate/api.php?action=' + encodeURIComponent(action);
      const res = await fetch(url, {
        method: 'POST',
        headers,
        credentials: 'same-origin',
        body: JSON.stringify(Object.assign({ action, token: authToken }, payload))
      });
      if (res.status === 401) {
        showLoginScreen();
        throw new Error('Unauthorized');
      }
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      if (data && data.result === 'failed') {
        throw new Error(data.message || data.reason || 'Action failed');
      }
      return data;
    }

    let hardReloadTimer = null;
    let didHardReload = false;
    function startHardReloadHold() {
      didHardReload = false;
      hardReloadTimer = setTimeout(() => {
        didHardReload = true;
        window.location.replace('/kiddogate/index.php?v=' + Date.now());
      }, 650);
    }
    function cancelHardReloadHold() {
      if (hardReloadTimer) { clearTimeout(hardReloadTimer); hardReloadTimer = null; }
    }
    async function manualRefreshApp() {
      if (didHardReload) return;
      const btn = document.getElementById('btn-refresh-app');
      if (btn) { btn.disabled = true; btn.style.opacity = '0.6'; btn.textContent = '⏳'; }
      try {
        await loadBootstrap(false);
        showToast('✓ Refreshed');
      } finally {
        if (btn) { btn.disabled = false; btn.style.opacity = '1'; btn.textContent = '🔄'; }
      }
    }

    async function signOutApp() {
      if (!confirm('Lock KiddoGate and sign out on this device?')) return;
      try {
        await fetch('/kiddogate/api.php?action=logout', { method: 'POST', credentials: 'same-origin' });
      } catch (e) {}
      authToken = '';
      stateData = null;
      try { localStorage.removeItem('kg_auth_token'); } catch (e) {}
      document.cookie = 'kg_auth_token=; path=/kiddogate/; max-age=0; SameSite=Strict';
      showLoginScreen();
      showToast('🔒 Signed Out');
    }

    function showLoginScreen() {
      document.getElementById('view-login').classList.remove('hidden');
      document.getElementById('view-main').classList.add('hidden');
      document.getElementById('bottom-nav').classList.add('hidden');
    }

    async function submitPinLogin() {
      const pin = document.getElementById('login-pin-input').value.trim();
      const errEl = document.getElementById('login-error');
      errEl.classList.add('hidden');
      try {
        const res = await fetch('/kiddogate/api.php?action=auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pin })
        });
        if (!res.ok) {
          errEl.classList.remove('hidden');
          return;
        }
        const data = await res.json();
        if (data.token) {
          saveTokenEverywhere(data.token);
          loadBootstrap(false);
        }
      } catch (e) {
        errEl.classList.remove('hidden');
      }
    }

    function setAppMode(mode) {
      appMode = mode;
      localStorage.setItem('pc_app_mode', mode);
      document.body.classList.toggle('simple-mode', mode === 'simple');
      document.getElementById('btn-mode-simple').classList.toggle('active', mode === 'simple');
      document.getElementById('btn-mode-advanced').classList.toggle('active', mode === 'advanced');
      document.getElementById('hdr-subtitle').textContent = mode === 'advanced' ? 'Advanced Parental Control' : 'Parental Control';
      document.getElementById('nav-insights-label').textContent = 'Activity';
      document.getElementById('advanced-settings-panel').classList.toggle('hidden', mode !== 'advanced');
      const simpleHint = document.getElementById('simple-engine-hint');
      if (simpleHint) simpleHint.classList.toggle('hidden', mode === 'advanced');
      document.getElementById('prof-advanced-fields').classList.toggle('hidden', mode !== 'advanced');
      if (mode === 'advanced') {
        document.getElementById('discovered-box').classList.remove('hidden');
        if (discoveredDevices.length === 0) scanNetworkDevices();
      }
      renderAll();
    }

    let activeTabName = 'family';
    let lastFullActivityTs = 0;

    function switchTab(tabName) {
      activeTabName = tabName;
      ['family', 'devices', 'schedules', 'insights', 'settings'].forEach(t => {
        document.getElementById('tab-' + t).classList.toggle('hidden', t !== tabName);
      });
      document.querySelectorAll('.nav-item').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.tab === tabName);
      });
      if ((tabName === 'insights' || tabName === 'settings') && (!stateData || !stateData.activity || (Date.now() - lastFullActivityTs > 20000))) {
        loadBootstrap(false, true);
      }
      if (tabName === 'settings') {
        loadRelayStatus();
      }
    }

    async function loadBootstrap(isBackgroundPoll = false, forceFull = false) {
      // Only skip if this is a background poll and a request is already in flight.
      // Explicit user actions (isBackgroundPoll === false) ALWAYS fetch fresh stateData!
      if (isBootstrapping && isBackgroundPoll) return;
      isBootstrapping = true;
      try {
        const wantFull = forceFull || activeTabName === 'insights';
        const nextData = await apiCall(wantFull ? 'bootstrap' : 'bootstrap_lite');
        if (nextData && nextData.result === 'ok') {
          if (!nextData.activity && stateData && stateData.activity) {
            nextData.activity = stateData.activity;
          } else if (nextData.activity) {
            lastFullActivityTs = Date.now();
          }
          stateData = nextData;
          document.getElementById('view-login').classList.add('hidden');
          document.getElementById('view-main').classList.remove('hidden');
          document.getElementById('bottom-nav').classList.remove('hidden');
          setAppMode(appMode);
        }
      } catch (e) {
        if (!isBackgroundPoll && !stateData) {
          showLoginScreen();
        }
      } finally {
        isBootstrapping = false;
      }
    }

    function esc(str) {
      const d = document.createElement('div');
      d.textContent = str == null ? '' : String(str);
      return d.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function renderAll() {
      if (!stateData) return;
      renderFamilyCards();
      renderAssignedDevices();
      renderSchedules();
      renderInsights();
      populateProfileDropdowns();
    }

    function renderAccessRequestsBanner() {
      const box = document.getElementById('mob-requests-banner');
      if (!box) return;
      const reqList = (stateData && stateData.live && stateData.live.access_requests) ? stateData.live.access_requests : [];
      if (reqList.length === 0) {
        box.innerHTML = '';
        return;
      }
      const rowsHtml = reqList.map(r => {
        const typeLbl = r.request_type === 'extra_30' ? '+30 min requested'
          : (r.request_type === 'unblock' ? 'Resume / Unblock requested' : '+15 min requested');
        return `
          <div style="padding:9px 0; border-top:1px solid var(--border); display:flex; flex-direction:column; gap:6px;">
            <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
              <div style="min-width:0;">
                <div style="font-weight:800; font-size:0.86rem;">
                  🙋 ${esc(r.profile_name)} <span style="font-weight:500; color:var(--muted); font-size:0.75rem;">(${esc(r.device_name)})</span>
                </div>
                <div style="font-size:0.74rem; color:var(--accent); font-weight:600; margin-top:2px;">
                  ${esc(typeLbl)}${r.requested_host ? ' • ' + esc(r.requested_host) : ''} • ${esc(r.created_at || '')}
                </div>
                ${r.note ? `<div style="font-size:0.76rem; color:var(--text); margin-top:3px; font-style:italic;">"${esc(r.note)}"</div>` : ''}
              </div>
            </div>
            <div style="display:flex; flex-wrap:wrap; gap:6px;">
              <button type="button" class="btn btn-sm btn-green" style="padding:5px 10px; font-size:0.74rem;" onclick="resolveAccessRequest('${esc(r.id)}','approve_15',this)">✅ +15m</button>
              <button type="button" class="btn btn-sm btn-green" style="padding:5px 10px; font-size:0.74rem;" onclick="resolveAccessRequest('${esc(r.id)}','approve_30',this)">✅ +30m</button>
              <button type="button" class="btn btn-sm btn-blue" style="padding:5px 10px; font-size:0.74rem;" onclick="resolveAccessRequest('${esc(r.id)}','approve_resume',this)">▶️ Resume</button>
              <button type="button" class="btn btn-sm btn-ghost" style="padding:5px 9px; font-size:0.74rem;" onclick="resolveAccessRequest('${esc(r.id)}','dismiss',this)">✖ Dismiss</button>
            </div>
          </div>
        `;
      }).join('');
      box.innerHTML = `
        <div class="card" style="border-left:4px solid var(--accent); padding:11px 13px; margin-bottom:12px;">
          <div style="font-size:0.86rem; font-weight:800; color:var(--accent); margin-bottom:4px;">
            🔔 ${reqList.length} Pending Access Request${reqList.length === 1 ? '' : 's'}
          </div>
          ${rowsHtml}
        </div>
      `;
    }

    async function resolveAccessRequest(reqId, decision, btnEl) {
      const lbl = decision === 'dismiss' ? 'Dismissing request...' : 'Approving extra time...';
      try {
        await withBtnBusy(btnEl, lbl, async () => {
          const res = await api('resolve_request', { id: reqId, decision: decision });
          if (res && res.result === 'ok') {
            toast(decision === 'dismiss' ? 'Request dismissed' : 'Access approved & synced!');
            await loadBootstrap(true);
          } else {
            toast((res && res.message) || 'Could not update request', true);
          }
        });
      } catch (e) {
        toast('Error: ' + e.message, true);
      }
    }

    /* Clean, Uncluttered Child Cards: Tap Card for Full Controls, 1 Button on Right for Instant Pause/Resume */
    let mobUnknownExpanded = false;
    function renderUnknownBanner() {
      const box = document.getElementById('mob-unknown-banner');
      if (!box) return;
      const unkList = (stateData && stateData.live && stateData.live.unknown_devices) ? stateData.live.unknown_devices : [];
      if (unkList.length === 0) {
        box.innerHTML = '';
        return;
      }
      const rowsHtml = unkList.map(u => `
        <div style="padding:8px 0; border-top:1px solid var(--border); display:flex; flex-direction:column; gap:5px;">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
            <div style="min-width:0;">
              <div style="font-weight:700; font-size:0.84rem; display:flex; align-items:center; flex-wrap:wrap; gap:5px;">
                <span>${esc(u.hostname)}</span>
                ${u.is_randomized ? `<span class="tag adv-only" style="background:var(--purple-soft); color:var(--purple);">🔀 Private MAC</span>` : ''}
                ${u.l7_detected ? `<span class="tag adv-only" style="background:#7c3aed; color:#fff;">L7</span>` : ''}
              </div>
              <div class="adv-only" style="font-size:0.72rem; color:var(--muted);">
                ${esc(u.ip_address)} • <code>${esc(u.mac_address)}</code>${u.os_fingerprint ? ' • ' + esc(u.os_fingerprint) : ''}
              </div>
            </div>
            <div style="display:flex; gap:5px; flex-shrink:0;">
              <button type="button" class="btn btn-sm btn-ghost" style="padding:5px 8px; font-size:0.72rem;" onclick="switchTab('devices'); scanNetworkDevices();">Assign</button>
              <button type="button" class="btn btn-sm btn-ghost" style="padding:5px 8px; font-size:0.72rem;" onclick="trustUnknownMac('${esc(u.mac_address)}')">Trust</button>
            </div>
          </div>
          ${u.suspected_relink ? `
            <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; padding:6px 8px; border-radius:8px; background:rgba(245,158,11,0.14);">
              <span style="font-size:0.72rem;">🔄 Likely <strong>${esc(u.suspected_relink.dev_name)}</strong> (${u.suspected_relink.confidence}%)</span>
              <button type="button" class="btn btn-sm btn-amber js-mob-relink-dev" style="padding:4px 9px; font-size:0.72rem;" data-dev-uuid="${esc(u.suspected_relink.dev_uuid)}" data-mac="${esc(u.mac_address)}" data-ip="${esc(u.ip_address)}" data-dev-name="${esc(u.suspected_relink.dev_name)}">Relink</button>
            </div>
          ` : ''}
        </div>
      `).join('');

      box.innerHTML = `
        <div class="card" style="border-left:4px solid var(--amber); padding:11px 13px; margin-bottom:12px;">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; cursor:pointer;" onclick="mobUnknownExpanded=!mobUnknownExpanded; renderUnknownBanner();">
            <div style="font-size:0.84rem; font-weight:800; color:var(--amber);">
              📡 ${unkList.length} Unassigned Device${unkList.length === 1 ? '' : 's'} on Wi-Fi
            </div>
            <div style="display:flex; align-items:center; gap:6px;">
              <button type="button" class="btn btn-sm btn-ghost" style="padding:4px 8px; font-size:0.7rem;" onclick="event.stopPropagation(); trustUnknownMac('__ALL__')">Trust All</button>
              <span style="font-size:0.8rem; color:var(--muted);">${mobUnknownExpanded ? '▲' : '▼'}</span>
            </div>
          </div>
          ${mobUnknownExpanded ? `<div style="margin-top:8px;">${rowsHtml}</div>` : ''}
        </div>
      `;
    }

    async function trustUnknownMac(mac_address) {
      const title = mac_address === '__ALL__' ? 'Trusting Current Devices...' : 'Trusting Device...';
      await runWithProgress(title, 'Updating trusted Wi-Fi device list...', 'Device(s) Trusted', async () => {
        await apiCall('trust_mac', { mac_address });
        await loadBootstrap(false);
      });
    }

    function renderFamilyCards() {
      renderAccessRequestsBanner();
      renderUnknownBanner();
      const clkEl = document.getElementById('mob-router-clock');
      if (clkEl && stateData && stateData.live && stateData.live.router_clock) {
        clkEl.textContent = '🕒 Router Clock: ' + stateData.live.router_clock;
      }
      const container = document.getElementById('family-cards-list');
      const liveProfiles = (stateData.live && stateData.live.profiles) ? stateData.live.profiles : [];
      const pAllBtn = document.getElementById('btn-pause-all');
      if (pAllBtn) {
        const withDevs = liveProfiles.filter(p => (p.devices || []).length > 0);
        const allPaused = withDevs.length > 0 && withDevs.every(p => p.paused === '1' || p.effective_state === 'paused');
        pAllBtn.classList.toggle('hidden', withDevs.length === 0);
        pAllBtn.textContent = allPaused ? '▶️ Resume All' : '⏸️ Pause All';
        pAllBtn.className = 'btn btn-sm ' + (allPaused ? 'btn-success' : 'btn-amber');
      }
      if (stateData && stateData.live && (stateData.live.status === 'error' || stateData.live.error)) {
        container.innerHTML = `
          <div class="card" style="padding:20px; border:1px solid rgba(239,68,68,0.45); background:rgba(239,68,68,0.08);">
            <h3 style="margin:0 0 6px; font-weight:800; color:#f87171;">⚠️ Unable to Load Live Status</h3>
            <p style="font-size:0.84rem; color:var(--muted); margin:0 0 12px;">The KiddoGate router daemon returned an error while loading live profile status. Your saved profiles are still intact — try refreshing or restarting the KiddoGate service in OPNsense.</p>
            <button type="button" class="btn btn-brand btn-sm" onclick="loadBootstrap(false)">↻ Retry</button>
          </div>
        `;
        return;
      }
      if (liveProfiles.length === 0) {
        container.innerHTML = `
          <div class="card" style="padding:24px 20px; text-align:center;">
            <div style="font-size:2.2rem; margin-bottom:8px;">🛡️</div>
            <h3 style="margin:0 0 6px; font-weight:800;">Welcome to KiddoGate!</h3>
            <p style="font-size:0.84rem; color:var(--muted); margin:0 0 16px;">Protect your family's Wi-Fi in 3 quick steps:</p>
            <div style="text-align:left; display:flex; flex-direction:column; gap:8px; margin-bottom:18px; font-size:0.83rem;">
              <div style="padding:9px 11px; border-radius:10px; background:var(--surface-alt);"><strong>1. Add a Child</strong> — pick a 1-tap age preset (Under 10, 10–13, or 14+)</div>
              <div style="padding:9px 11px; border-radius:10px; background:var(--surface-alt);"><strong>2. Assign Their Devices</strong> — tap their phone, tablet, or console from Wi-Fi</div>
              <div style="padding:9px 11px; border-radius:10px; background:var(--surface-alt);"><strong>3. Relax</strong> — bedtimes, app limits, and SafeSearch run automatically</div>
            </div>
            <button type="button" class="btn btn-brand btn-block" onclick="openNewProfileSheet()">+ Add Your First Child</button>
          </div>
        `;
        return;
      }

      container.innerHTML = liveProfiles.map((prof, idx) => {
        const initial = (prof.name || 'C').charAt(0).toUpperCase();
        const avClass = 'av-' + (idx % 4);
        const devCount = (prof.devices || []).length;
        const isOnline = devCount > 0 && (prof.is_online !== false);
        let statusLabel = devCount === 0 ? 'No Devices' : (isOnline ? 'Online' : 'Offline');
        let stClass = isOnline ? 'st-allowed' : 'st-idle';

        if (prof.effective_state === 'disabled') {
          statusLabel = 'Disabled';
          stClass = 'st-idle';
        } else if (prof.effective_state === 'paused') {
          const pt = (prof.paused_until || '').split(' ')[1] || '';
          statusLabel = 'Paused' + (pt ? ' • ' + pt.slice(0,5) : '');
          stClass = 'st-paused';
        } else if (prof.effective_state === 'homework') {
          const ht = (prof.homework_until || '').split(' ')[1] || '';
          statusLabel = '📚 Homework' + (ht ? ' • ' + ht.slice(0,5) : '');
          stClass = 'st-homework';
        } else if (prof.effective_state === 'bedtime') {
          statusLabel = '🌙 ' + (prof.active_schedule || 'Bedtime');
          stClass = 'st-bedtime';
        } else if (prof.effective_state === 'quota_exceeded') {
          statusLabel = '⌛ Time Up';
          stClass = 'st-quota_exceeded';
        }

        const fmtM = (m) => {
          const n = Math.round(Number(m || 0));
          if (n >= 60) {
            const h = Math.floor(n / 60), r = n % 60;
            return r > 0 ? `${h}h ${r}m` : `${h}h`;
          }
          return `${Math.round(Number(m || 0) * 10) / 10}m`;
        };
        const used = prof.used_minutes || 0;
        const quota = prof.daily_quota_minutes || 0;
        const pct = quota > 0 ? Math.min(100, Math.round((used / quota) * 100)) : Math.min(100, Math.round((used / 180) * 100));
        const fillCol = (quota > 0 && pct >= 100) ? 'var(--red)' : (pct >= 80 ? 'var(--amber)' : 'var(--brand)');
        const quotaSummary = quota > 0
          ? `${fmtM(used)} / ${fmtM(quota)} (${fmtM(Math.max(0, quota - used))} left)`
          : `${fmtM(used)} active today`;

        const isPaused = prof.paused === '1' || prof.effective_state === 'paused';
        const isHomework = prof.homework_mode === '1' || prof.effective_state === 'homework';
        const blockedCount = (prof.blocked_services || []).length + (prof.blocked_categories || []).length;
        const aqList = prof.app_quotas_status || [];
        const aqHtml = aqList.length > 0
          ? `<div style="display:flex; flex-wrap:wrap; gap:5px; margin-top:8px;">` + aqList.map(aq => {
              const bg = aq.exceeded ? 'var(--red-soft)' : 'var(--surface-alt)';
              const col = aq.exceeded ? 'var(--red)' : 'var(--text)';
              return `<span class="tag" style="background:${bg}; color:${col};">⏱️ ${esc(aq.app)}: ${aq.used_minutes}/${aq.limit_minutes}m${aq.exceeded ? ' (Time Up)' : ''}</span>`;
            }).join('') + `</div>`
          : '';

        // Compute next scheduled routine hint for today
        const dayNames = ['sun','mon','tue','wed','thu','fri','sat'];
        const todayCode = dayNames[new Date().getDay()];
        const profScheds = (stateData.schedules || []).filter(s => s.enabled !== '0' && s.profile_uuid === prof.uuid && (s.days || []).map(d => d.toLowerCase()).includes(todayCode));
        let nextSchedHint = '';
        if (profScheds.length > 0 && prof.effective_state !== 'bedtime') {
          const ns = profScheds[0];
          const iconS = ns.mode === 'homework' ? '📚' : (ns.mode === 'allow_only' ? '✅' : '🌙');
          nextSchedHint = `<div style="font-size:0.72rem; color:var(--muted); margin-top:3px;">${iconS} ${esc(ns.name)} at <strong>${esc(ns.start_time)}</strong></div>`;
        }

        return `
          <div class="card child-card" onclick="openEditProfileSheet('${prof.uuid}')">
            <div class="child-top">
              <div class="child-info">
                <div class="avatar ${avClass}">${esc(initial)}</div>
                <div style="min-width:0;">
                  <div class="child-name">
                    <span>${esc(prof.name)}</span>
                    <span class="status-pill ${stClass}">${esc(statusLabel)}</span>
                  </div>
                  <div class="child-meta">
                    ${devCount} device${devCount === 1 ? '' : 's'} • ${blockedCount} filter${blockedCount === 1 ? '' : 's'} active
                  </div>
                  ${nextSchedHint}
                </div>
              </div>
              ${isPaused
                ? `<button type="button" class="quick-action-btn qa-resume" onclick="event.stopPropagation(); quickPause('${prof.uuid}', 0, 0)">Resume</button>`
                : `<button type="button" class="quick-action-btn qa-pause" onclick="event.stopPropagation(); quickPause('${prof.uuid}', 1, 60)">Pause</button>`
              }
            </div>

            <div class="card-progress-wrap">
              <div class="card-progress-labels">
                <span style="color:var(--muted);">${ esc(quotaSummary) }</span>
                <span class="tap-hint">Manage &rsaquo;</span>
              </div>
              <div class="progress-track">
                <div class="progress-fill" style="width:${pct}%; background:${fillCol};"></div>
              </div>
              ${aqHtml}
            </div>
            ${devCount > 0 ? `
              <div style="display:flex; gap:6px; margin-top:10px; padding-top:9px; border-top:1px solid var(--border);" onclick="event.stopPropagation();">
                <button type="button" class="btn btn-sm ${isHomework ? 'btn-success' : 'btn-purple'}" style="flex:1; padding:6px 8px; font-size:0.74rem;" onclick="quickHomework('${prof.uuid}', ${isHomework ? 0 : 1}, 60)">
                  ${isHomework ? '✅ End Homework' : '📚 Homework 1h'}
                </button>
                <button type="button" class="btn btn-sm btn-ghost" style="flex:1; padding:6px 8px; font-size:0.74rem;" onclick="openBonusSheet('${prof.uuid}')">⏱️ +Time</button>
              </div>
            ` : ''}
          </div>
        `;
      }).join('');
    }

    async function dinnerPauseAll() {
      const profiles = (stateData && stateData.live && stateData.live.profiles) ? stateData.live.profiles : [];
      const targets = profiles.filter(p => (p.devices || []).length > 0 && ((p.blocked_services || []).length > 0 || (p.blocked_categories || []).length > 0 || (p.daily_quota_minutes || 0) > 0));
      const list = targets.length > 0 ? targets : profiles.filter(p => (p.devices || []).length > 0);
      if (list.length === 0) return showToast('No profiles with devices assigned', true);
      if (!confirm(`Pause internet for ${list.map(p => p.name).join(', ')} for 30 minutes (Dinner Time)?`)) return;
      await runWithProgress('Dinner Time (30m)...', 'Pausing kids internet for 30 minutes...', '🍽️ Paused for 30 min', async () => {
        await Promise.all(list.map(p => apiCall('pause', { uuid: p.uuid, paused: 1, duration_minutes: 30 })));
        await loadBootstrap(false);
      });
    }

    function setQuotaPreset(inputId, mins) {
      const el = document.getElementById(inputId);
      if (el) {
        el.value = mins;
        markProfileDirty(true);
      }
    }

    function applyAgePreset(tier) {
      const presets = {
        kid: {
          quota: 120, weekend: 180,
          cats: ['adult', 'gambling', 'dating', 'piracy', 'social', 'ai', 'vpn'],
          apps: ['tiktok', 'instagram', 'snapchat', 'discord', 'reddit', 'x', 'characterai', 'chatgpt', 'threads'],
          appQuotas: { youtube: 45, roblox: 45 }
        },
        tween: {
          quota: 180, weekend: 240,
          cats: ['adult', 'gambling', 'dating', 'piracy', 'ai', 'vpn'],
          apps: ['tiktok', 'snapchat', 'instagram', 'characterai', 'x'],
          appQuotas: { youtube: 60, roblox: 60 }
        },
        teen: {
          quota: 0, weekend: 0,
          cats: ['adult', 'gambling', 'dating', 'piracy', 'vpn'],
          apps: [],
          appQuotas: {}
        }
      };
      const p = presets[tier];
      if (!p) return;
      document.getElementById('edit-prof-quota').value = p.quota;
      document.getElementById('edit-prof-weekend-quota').value = p.weekend;
      selectedCats = new Set(p.cats);
      selectedApps = new Set(p.apps);
      editingAppQuotas = Object.assign({}, p.appQuotas);
      renderChips();
      renderAppQuotasEditor();
      markProfileDirty(true);
      const lbl = tier === 'kid' ? 'Under 10' : (tier === 'tween' ? 'Tween (10–13)' : 'Teen (14+)');
      showToast(`✨ Applied ${lbl} preset — tap Save Changes`);
    }

    async function togglePauseAllProfiles() {
      const liveProfiles = (stateData && stateData.live && stateData.live.profiles) ? stateData.live.profiles : [];
      const withDevs = liveProfiles.filter(p => (p.devices || []).length > 0);
      if (withDevs.length === 0) return;
      const allPaused = withDevs.every(p => p.paused === '1' || p.effective_state === 'paused');
      const nextPaused = allPaused ? 0 : 1;
      const label = nextPaused ? 'Pausing All...' : 'Resuming All...';
      const toast = nextPaused ? 'All Profiles Paused' : 'All Profiles Resumed';
      await runWithProgress(label, 'Updating firewall rules for all profiles...', toast, async () => {
        await Promise.all(withDevs.map(p => apiCall('pause', { uuid: p.uuid, paused: nextPaused, duration_minutes: 0 })));
        await loadBootstrap(false);
      });
    }

    function applyOptimisticProfilePatch(uuid, patch) {
      if (!stateData) return;
      const liveP = (stateData.live && stateData.live.profiles || []).find(p => p.uuid === uuid);
      const cfgP = (stateData.profiles_config || []).find(p => p.uuid === uuid);
      if (liveP) Object.assign(liveP, patch);
      if (cfgP) {
        if (patch.paused !== undefined) cfgP.paused = patch.paused;
        if (patch.homework_mode !== undefined) cfgP.homework_mode = patch.homework_mode;
      }
      renderFamilyCards();
    }

    async function quickPause(uuid, paused, duration_minutes) {
      const label = paused ? 'Pausing...' : 'Resuming...';
      const toast = paused ? 'Internet Paused' : 'Internet Resumed';
      applyOptimisticProfilePatch(uuid, {
        paused: paused ? '1' : '0',
        effective_state: paused ? 'paused' : 'allowed'
      });
      await runWithProgress(label, 'Updating firewall rules & terminating active sessions...', toast, async () => {
        await apiCall('pause', { uuid, paused, duration_minutes });
        await loadBootstrap(false);
      });
    }

    async function quickHomework(uuid, homework_mode, duration_minutes) {
      const label = homework_mode ? 'Homework 1h...' : 'Ending...';
      const toast = homework_mode ? 'Homework Mode Active (1h)' : 'Homework Mode Ended';
      applyOptimisticProfilePatch(uuid, {
        homework_mode: homework_mode ? '1' : '0',
        effective_state: homework_mode ? 'homework' : 'allowed'
      });
      await runWithProgress(label, 'Updating app & DNS filters...', toast, async () => {
        await apiCall('homework', { uuid, homework_mode, duration_minutes });
        await loadBootstrap(false);
      });
    }

    let bonusCustomMinutes = 30;

    function fmtBonusLabel(mins) {
      const m = Math.max(0, Math.round(Number(mins) || 0));
      if (m < 60) return `${m}m`;
      const h = Math.floor(m / 60);
      const r = m % 60;
      return r === 0 ? `${h}h` : `${h}h ${r}m`;
    }

    function updateBonusPreview() {
      const h = Math.floor(bonusCustomMinutes / 60);
      const m = bonusCustomMinutes % 60;
      const lbl = fmtBonusLabel(bonusCustomMinutes);
      document.getElementById('bonus-hours-val').textContent = `${h}h`;
      document.getElementById('bonus-mins-val').textContent = `${String(m).padStart(2, '0')}m`;
      document.getElementById('bonus-custom-preview').textContent = `+${lbl}`;
      document.getElementById('bonus-custom-sub').textContent = `(${bonusCustomMinutes} min)`;
      document.getElementById('btn-bonus-grant').textContent = `Grant +${lbl}`;
    }

    function stepBonusDuration(delta) {
      bonusCustomMinutes = Math.max(5, Math.min(720, bonusCustomMinutes + delta));
      updateBonusPreview();
    }

    function openBonusSheet(uuid) {
      if (!uuid) return;
      const prof = (stateData && stateData.live && stateData.live.profiles || []).find(p => p.uuid === uuid);
      document.getElementById('bonus-prof-uuid').value = uuid;
      document.getElementById('bonus-sheet-title').textContent = `⏱️ Add Time${prof ? ' — ' + prof.name : ''}`;
      bonusCustomMinutes = 30;
      updateBonusPreview();
      openSheet('sheet-bonus');
    }

    async function grantBonusFromSheet(bonus_minutes) {
      const uuid = document.getElementById('bonus-prof-uuid').value;
      if (!uuid) return;
      closeSheet('sheet-bonus');
      closeSheet('sheet-profile');
      await quickBonus(uuid, bonus_minutes);
    }

    async function resetBonusFromSheet() {
      const uuid = document.getElementById('bonus-prof-uuid').value;
      if (!uuid) return;
      closeSheet('sheet-bonus');
      closeSheet('sheet-profile');
      await runWithProgress('Resetting Screen Time...', 'Clearing today\'s usage counter...', 'Screen Time Reset', async () => {
        await apiCall('quota', { uuid, reset: 1, bonus_minutes: 0 });
        await loadBootstrap(false);
      });
    }

    async function quickBonus(uuid, bonus_minutes) {
      const lbl = fmtBonusLabel(bonus_minutes);
      await runWithProgress(`+${lbl} Bonus...`, `Granting +${lbl}...`, `+${lbl} Bonus Added`, async () => {
        await apiCall('quota', { uuid, reset: 0, bonus_minutes });
        await loadBootstrap(false);
      });
    }

    async function sheetPause(paused, duration_minutes) {
      const uuid = document.getElementById('edit-prof-uuid').value;
      if (!uuid) return;
      closeSheet('sheet-profile');
      await quickPause(uuid, paused, duration_minutes);
    }

    async function sheetHomework(homework_mode, duration_minutes) {
      const uuid = document.getElementById('edit-prof-uuid').value;
      if (!uuid) return;
      closeSheet('sheet-profile');
      const label = homework_mode ? 'Starting Homework Mode...' : 'Ending Homework Mode...';
      const toast = homework_mode ? 'Homework Mode Active' : 'Homework Mode Ended';
      await runWithProgress(label, 'Updating app & DNS filters for school focus...', toast, async () => {
        await apiCall('homework', { uuid, homework_mode, duration_minutes });
        await loadBootstrap(false);
      });
    }

    async function sheetBonus(bonus_minutes) {
      const uuid = document.getElementById('edit-prof-uuid').value;
      if (!uuid) return;
      closeSheet('sheet-profile');
      const lbl = fmtBonusLabel(bonus_minutes);
      await runWithProgress('Adding Bonus Screen Time...', `Granting +${lbl} for today...`, `+${lbl} Bonus Added`, async () => {
        await apiCall('quota', { uuid, reset: 0, bonus_minutes });
        await loadBootstrap(false);
      });
    }

    async function sheetResetQuota() {
      const uuid = document.getElementById('edit-prof-uuid').value;
      if (!uuid) return;
      closeSheet('sheet-profile');
      await runWithProgress('Resetting Screen Time...', 'Clearing today\'s usage counter...', 'Screen Time Reset', async () => {
        await apiCall('quota', { uuid, reset: 1, bonus_minutes: 0 });
        await loadBootstrap(false);
      });
    }

    function openNewProfileSheet() {
      document.getElementById('sheet-profile-title').textContent = 'New Child Profile';
      document.getElementById('sheet-quick-actions').classList.add('hidden');
      document.getElementById('sheet-devices-section').classList.add('hidden');
      document.getElementById('edit-prof-uuid').value = '';
      document.getElementById('edit-prof-name').value = '';
      document.getElementById('edit-prof-quota').value = '120';
      document.getElementById('edit-prof-weekend-quota').value = '240';
      document.getElementById('edit-prof-custom-block').value = '';
      document.getElementById('edit-prof-custom-allow').value = '';
      selectedApps = new Set(['tiktok']);
      selectedCats = new Set(['adult', 'gambling', 'dating', 'piracy']);
      editingAppQuotas = {};
      renderAppQuotasEditor();
      renderChips();
      markProfileDirty(false);
      document.getElementById('profile-save-feedback').classList.add('hidden');
      document.getElementById('sheet-profile').classList.add('open');
    }

    function renderProfileSheetDevices(profileUuid) {
      const container = document.getElementById('sheet-profile-devices-list');
      const allDevs = (stateData && stateData.devices) ? stateData.devices : [];
      const profDevs = allDevs.filter(d => d.profile_uuid === profileUuid);
      if (profDevs.length === 0) {
        container.innerHTML = `<div style="background:var(--surface-alt); border-radius:12px; padding:11px 13px; font-size:0.81rem; color:var(--muted);">No devices assigned to this child yet. Tap <strong>+ Add Device</strong> above to pick one from Wi-Fi/LAN.</div>`;
        return;
      }
      container.innerHTML = profDevs.map(d => {
        const histCount = (d.mac_history || []).length;
        const isDevPaused = d.paused === '1';
        const isDevEnabled = d.enabled !== '0';
        const statusBadge = !isDevEnabled
          ? `<span class="tag" style="background:var(--surface); color:var(--muted);">⚪ Disabled</span>`
          : (isDevPaused
              ? `<span class="tag" style="background:var(--red-soft); color:var(--red);">⏸️ Paused</span>`
              : `<span class="tag" style="background:var(--green-soft); color:var(--green);">● Active</span>`);

        return `
        <div style="background:var(--surface-alt); border:1px solid var(--border); border-radius:14px; padding:11px 12px; margin-bottom:8px; display:flex; flex-direction:column; gap:8px; opacity:${isDevEnabled ? '1' : '0.68'};">
          <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
            <div style="min-width:0; flex:1;">
              <div style="font-weight:700; font-size:0.89rem; display:flex; align-items:center; flex-wrap:wrap; gap:6px;">
                <span>📱 ${esc(d.name)}</span>
                ${statusBadge}
                ${d.is_randomized ? `<span class="tag adv-only" style="background:var(--purple-soft); color:var(--purple);">🔀 Private MAC</span>` : ''}
              </div>
              <div class="adv-only" style="font-size:0.74rem; color:var(--muted); margin-top:3px;">
                ${esc(d.ip_address)} ${d.mac_address ? `• ${esc(d.mac_address)}` : ''}
                ${d.tracked_hostname ? `• Host: <strong>${esc(d.tracked_hostname)}</strong>` : ''}
                ${histCount > 1 ? `• <span style="color:var(--brand); font-weight:700;">${histCount} MACs</span>` : ''}
              </div>
            </div>
          </div>
          <div style="display:flex; gap:6px;">
            <button type="button" class="btn btn-sm ${isDevPaused ? 'btn-success' : 'btn-amber'}" style="flex:1; padding:6px 8px; font-size:0.75rem;" onclick="toggleDevicePauseFromSheet(this, '${d.uuid}', ${isDevPaused ? 0 : 1}, '${profileUuid}')">
              ${isDevPaused ? '▶️ Resume Device' : '⏸️ Pause Device'}
            </button>
            <button type="button" class="btn btn-sm" style="flex:1; padding:6px 8px; font-size:0.75rem;" onclick="toggleDeviceEnabledFromSheet(this, '${d.uuid}', ${isDevEnabled ? 0 : 1}, '${profileUuid}')">
              ${isDevEnabled ? '🛡️ Rules: ON' : '⚪ Rules: OFF'}
            </button>
            <button type="button" class="btn btn-sm btn-danger" style="padding:6px 10px; font-size:0.75rem;" onclick="removeDeviceFromSheet('${d.uuid}', '${profileUuid}')" title="Remove Device">🗑️</button>
          </div>
        </div>
      `}).join('');
    }

    async function toggleDevicePauseFromSheet(btnEl, deviceUuid, newPaused, profileUuid) {
      if (btnEl) btnEl.disabled = true;
      const msg = newPaused ? 'Pausing Device...' : 'Resuming Device...';
      const toast = newPaused ? 'Device Paused' : 'Device Resumed';
      await runWithProgress(msg, 'Updating firewall rules for this device...', toast, async () => {
        await apiCall('toggle_device', { uuid: deviceUuid, paused: newPaused });
        await loadBootstrap(false);
        renderProfileSheetDevices(profileUuid);
      });
    }

    async function toggleDeviceEnabledFromSheet(btnEl, deviceUuid, newEnabled, profileUuid) {
      if (btnEl) btnEl.disabled = true;
      const msg = newEnabled ? 'Enabling Device Rules...' : 'Disabling Device Rules...';
      const toast = newEnabled ? 'Device Rules Enabled' : 'Device Rules Disabled';
      await runWithProgress(msg, 'Updating profile enforcement for this device...', toast, async () => {
        await apiCall('toggle_device', { uuid: deviceUuid, enabled: newEnabled });
        await loadBootstrap(false);
        renderProfileSheetDevices(profileUuid);
      });
    }

    async function removeDeviceFromSheet(deviceUuid, profileUuid) {
      if (!confirm('Remove this device from the child profile?')) return;
      await runWithProgress('Removing Device...', 'Unlinking device & updating firewall tables...', 'Device Removed', async () => {
        await apiCall('delete_device', { uuid: deviceUuid });
        await loadBootstrap(false);
        renderProfileSheetDevices(profileUuid);
      });
    }

    let editingAppQuotas = {};

    function parseAppQuotasStr(str) {
      const map = {};
      (str || '').split(',').forEach(part => {
        const kv = part.split('=');
        if (kv.length === 2) {
          const k = kv[0].trim().toLowerCase();
          const v = parseInt(kv[1].trim(), 10);
          if (k && v > 0) map[k] = v;
        }
      });
      return map;
    }

    function renderAppQuotasEditor() {
      const sel = document.getElementById('aq-app-select');
      if (sel) {
        const curVal = sel.value || '';
        const avail = ALL_APPS.filter(a => !editingAppQuotas[a.id]);
        sel.innerHTML = `<option value="">Choose an app (${avail.length} available)...</option>` +
          avail.map(a => `<option value="${a.id}">${a.label}</option>`).join('');
        if (curVal && !editingAppQuotas[curVal]) sel.value = curVal;
      }
      const presetEl = document.getElementById('aq-quick-presets');
      if (presetEl) {
        const presets = [
          { id: 'youtube', label: '+ YouTube 60m', mins: 60 },
          { id: 'roblox', label: '+ Roblox 60m', mins: 60 },
          { id: 'tiktok', label: '+ TikTok 45m', mins: 45 },
          { id: 'instagram', label: '+ Instagram 30m', mins: 30 }
        ].filter(p => !editingAppQuotas[p.id]);
        presetEl.innerHTML = presets.map(p =>
          `<button type="button" class="btn btn-sm btn-ghost" style="padding:3px 8px; font-size:0.7rem; border-radius:999px;" onclick="quickAddAppQuota('${p.id}', ${p.mins})">${p.label}</button>`
        ).join('');
      }
      const listEl = document.getElementById('aq-items-list');
      if (!listEl) return;
      const editUuid = document.getElementById('edit-prof-uuid').value;
      const liveProf = editUuid && stateData && stateData.live && stateData.live.profiles
        ? stateData.live.profiles.find(p => p.uuid === editUuid)
        : null;
      const statusByApp = {};
      ((liveProf && liveProf.app_quotas_status) || []).forEach(aq => { statusByApp[aq.app] = aq; });

      const keys = Object.keys(editingAppQuotas);
      if (keys.length === 0) {
        listEl.innerHTML = `<div style="font-size:0.74rem; color:var(--muted);">No per-app limits set. Pick an app above to set a daily limit (e.g. 60m).</div>`;
        return;
      }
      listEl.innerHTML = keys.map(appId => {
        const limitM = editingAppQuotas[appId];
        const st = statusByApp[appId];
        const usedTxt = st ? `${st.used_minutes} / ${limitM}m today` : `${limitM}m / day`;
        const metaObj = ALL_APPS.find(a => a.id === appId);
        const label = metaObj ? metaObj.label : appId;
        const safeAppId = String(appId || '').replace(/[^a-z0-9_-]/gi, '');
        return `
          <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; padding:6px 8px; border-radius:8px; background:var(--surface); border:1px solid var(--border);">
            <div style="font-size:0.8rem;">
              <strong>${esc(label)}</strong>
              <span style="font-size:0.73rem; color:${st && st.exceeded ? 'var(--red)' : 'var(--muted)'}; margin-left:6px;">${esc(usedTxt)}${st && st.exceeded ? ' • Time Up' : ''}</span>
            </div>
            <div style="display:flex; gap:5px;">
              ${(editUuid && st && st.exceeded && safeAppId) ? `<button type="button" class="btn btn-sm btn-brand" style="padding:3px 7px; font-size:0.7rem;" onclick="grantAppUnlock('${esc(editUuid)}', '${safeAppId}', 30)">🎁 +30m</button>` : ''}
              <button type="button" class="btn btn-sm btn-ghost" style="padding:3px 8px; font-size:0.72rem; color:var(--red);" onclick="removeAppQuotaItem('${safeAppId}')">×</button>
            </div>
          </div>
        `;
      }).join('');
    }

    function quickAddAppQuota(appId, mins) {
      editingAppQuotas[appId] = mins;
      renderAppQuotasEditor();
      markProfileDirty(true);
    }

    function addAppQuotaItem() {
      const sel = document.getElementById('aq-app-select');
      const appId = sel ? sel.value : '';
      const mins = parseInt(document.getElementById('aq-min-input').value || '60', 10);
      if (!appId) {
        toast('Pick an app from the dropdown first', true);
        if (sel) sel.focus();
        return;
      }
      if (mins > 0) {
        editingAppQuotas[appId] = Math.min(1440, mins);
        if (sel) sel.value = '';
        renderAppQuotasEditor();
        markProfileDirty(true);
      }
    }

    function removeAppQuotaItem(appId) {
      delete editingAppQuotas[appId];
      renderAppQuotasEditor();
      markProfileDirty(true);
    }

    function openEditProfileSheet(uuid) {
      const prof = (stateData.profiles_config || []).find(p => p.uuid === uuid);
      if (!prof) return;
      document.getElementById('sheet-profile-title').textContent = prof.name;
      document.getElementById('sheet-quick-actions').classList.remove('hidden');
      document.getElementById('sheet-devices-section').classList.remove('hidden');
      document.getElementById('sheet-btn-resume').classList.toggle('hidden', prof.paused !== '1');
      document.getElementById('edit-prof-uuid').value = prof.uuid;
      document.getElementById('edit-prof-name').value = prof.name;
      document.getElementById('edit-prof-quota').value = prof.daily_quota_minutes || 0;
      document.getElementById('edit-prof-weekend-quota').value = prof.weekend_quota_minutes || 0;
      document.getElementById('edit-prof-custom-block').value = (prof.custom_blocked_domains || []).join(', ');
      document.getElementById('edit-prof-custom-allow').value = (prof.custom_allowed_domains || []).join(', ');
      selectedApps = new Set(prof.blocked_services || []);
      selectedCats = new Set(prof.blocked_categories || []);
      editingAppQuotas = parseAppQuotasStr(prof.app_quotas || '');
      renderProfileSheetDevices(prof.uuid);
      renderAppQuotasEditor();
      renderChips();
      markProfileDirty(false);
      document.getElementById('profile-save-feedback').classList.add('hidden');
      document.getElementById('sheet-profile').classList.add('open');
    }

    function renderChips() {
      const editUuid = document.getElementById('edit-prof-uuid').value;
      const liveProf = editUuid && stateData && stateData.live && stateData.live.profiles
        ? stateData.live.profiles.find(p => p.uuid === editUuid)
        : null;
      const activeUnlocks = (liveProf && liveProf.temp_app_unlocks) ? liveProf.temp_app_unlocks : {};

      document.getElementById('apps-chip-grid').innerHTML = ALL_APPS.map(a => {
        const isBlocked = selectedApps.has(a.id);
        const unlockUntil = activeUnlocks[a.id];
        let rewardRow = '';
        if (editUuid && isBlocked) {
          if (unlockUntil) {
            rewardRow = `<div style="margin-top:6px; display:flex; gap:4px;" onclick="event.stopPropagation();">
              <button type="button" class="btn btn-sm btn-success" style="flex:1; padding:3px 6px; font-size:0.68rem;" onclick="grantAppUnlock('${editUuid}', '${a.id}', 0)">🎁 Free til ${esc(unlockUntil)} (Lock)</button>
            </div>`;
          } else {
            rewardRow = `<div style="margin-top:6px; display:flex; gap:4px;" onclick="event.stopPropagation();">
              <button type="button" class="btn btn-sm btn-brand" style="flex:1; padding:3px 5px; font-size:0.68rem;" onclick="grantAppUnlock('${editUuid}', '${a.id}', 30)">🎁 30m</button>
              <button type="button" class="btn btn-sm btn-brand" style="flex:1; padding:3px 5px; font-size:0.68rem;" onclick="grantAppUnlock('${editUuid}', '${a.id}', 60)">🎁 1h</button>
            </div>`;
          }
        }
        return `<div class="chip-toggle ${isBlocked ? 'blocked' : ''}" style="flex-direction:column; align-items:stretch;" onclick="toggleAppChip('${a.id}')">
          <div style="display:flex; align-items:center; justify-content:space-between;">
            <span>${a.label}</span>
            <span class="chip-dot"></span>
          </div>
          ${rewardRow}
        </div>`;
      }).join('');

      document.getElementById('cats-chip-grid').innerHTML = ALL_CATS.map(c => {
        const isBlocked = selectedCats.has(c.id);
        return `<div class="chip-toggle ${isBlocked ? 'blocked' : ''}" onclick="toggleCatChip('${c.id}')">
          <span>${c.label}</span>
          <span class="chip-dot"></span>
        </div>`;
      }).join('');
    }

    async function grantAppUnlock(profileUuid, appId, minutes) {
      const title = minutes > 0 ? `Unlocking ${appId} (${minutes}m)...` : `Relocking ${appId}...`;
      const toast = minutes > 0 ? `${appId} Unlocked for ${minutes}m` : `${appId} Relocked`;
      await runWithProgress(title, 'Updating firewall & Unbound DNS view...', toast, async () => {
        await apiCall('unlock_app', { uuid: profileUuid, app: appId, minutes });
        await loadBootstrap(false);
        renderAppQuotasEditor();
        renderChips();
      });
    }

    function markProfileDirty(isDirty = true) {
      const btn = document.getElementById('btn-save-profile');
      if (!btn) return;
      btn.classList.toggle('btn-dirty', isDirty);
      btn.textContent = isDirty ? '● 💾 Save Changes' : '💾 Save Changes';
    }

    function toggleAppChip(id) {
      if (selectedApps.has(id)) selectedApps.delete(id); else selectedApps.add(id);
      markProfileDirty(true);
      renderChips();
    }

    function toggleCatChip(id) {
      if (selectedCats.has(id)) selectedCats.delete(id); else selectedCats.add(id);
      markProfileDirty(true);
      renderChips();
    }

    async function saveProfilePolicy(btnEl) {
      const saveBtn = btnEl || document.getElementById('btn-save-profile');
      const feedbackEl = document.getElementById('profile-save-feedback');
      if (saveBtn && saveBtn.disabled) return;

      const uuid = document.getElementById('edit-prof-uuid').value;
      const name = document.getElementById('edit-prof-name').value.trim() || 'Child';
      const daily_quota_minutes = parseInt(document.getElementById('edit-prof-quota').value || '0', 10);
      const weekend_quota_minutes = parseInt(document.getElementById('edit-prof-weekend-quota').value || '0', 10);
      const custom_blocked_domains = document.getElementById('edit-prof-custom-block').value.split(',').map(s => s.trim()).filter(Boolean);
      const custom_allowed_domains = document.getElementById('edit-prof-custom-allow').value.split(',').map(s => s.trim()).filter(Boolean);

      if (saveBtn) {
        saveBtn.disabled = true;
        saveBtn.style.background = 'var(--amber)';
        saveBtn.style.borderColor = 'var(--amber)';
        saveBtn.textContent = '⏳ Saving & Applying Firewall Rules...';
      }
      if (feedbackEl) {
        feedbackEl.classList.remove('hidden');
        feedbackEl.style.background = 'var(--amber-soft)';
        feedbackEl.style.color = 'var(--amber)';
        feedbackEl.textContent = '⏳ Applying child profile rules to OPNsense firewall & DNS...';
      }

      const app_quotas = Object.keys(editingAppQuotas).map(k => `${k}=${editingAppQuotas[k]}`).join(',');
      try {
        await runWithProgress('Saving Child Rules...', 'Applying app filters, DNS view & firewall tables...', 'Child Rules Saved', async () => {
          await apiCall('save_profile_policy', {
            uuid,
            name,
            daily_quota_minutes,
            weekend_quota_minutes,
            app_quotas,
            blocked_services: Array.from(selectedApps),
            blocked_categories: Array.from(selectedCats),
            custom_blocked_domains,
            custom_allowed_domains
          });
          await loadBootstrap(false);
        });
        if (saveBtn) {
          saveBtn.style.background = 'var(--green)';
          saveBtn.style.borderColor = 'var(--green)';
          saveBtn.textContent = '✅ Changes Saved & Applied!';
        }
        if (feedbackEl) {
          feedbackEl.style.background = 'var(--green-soft)';
          feedbackEl.style.color = 'var(--green)';
          feedbackEl.textContent = '✅ Profile rules saved and enforced on router!';
        }
        setTimeout(() => {
          closeSheet('sheet-profile');
          if (saveBtn) {
            saveBtn.disabled = false;
            saveBtn.style.background = '';
            saveBtn.style.borderColor = '';
            saveBtn.textContent = '💾 Save Changes';
          }
          if (feedbackEl) {
            feedbackEl.classList.add('hidden');
          }
        }, 700);
      } catch (e) {
        if (saveBtn) {
          saveBtn.disabled = false;
          saveBtn.style.background = '';
          saveBtn.style.borderColor = '';
          saveBtn.textContent = '💾 Save Changes';
        }
        if (feedbackEl) {
          feedbackEl.style.background = 'var(--red-soft)';
          feedbackEl.style.color = 'var(--red)';
          feedbackEl.textContent = '❌ Failed to save changes. Please try again.';
        }
      }
    }

    function renderPrivateMacTip(hintStr) {
      const h = (hintStr || '').toLowerCase();
      let steps = '';
      if (h.includes('apple') || h.includes('iphone') || h.includes('ipad') || h.includes('ios') || h.includes('watch')) {
        steps = `<strong>iPhone / iPad:</strong> Open <em>Settings → Wi-Fi → tap (i)</em> next to your home Wi-Fi → set <strong>Private Wi-Fi Address</strong> to <strong>Fixed</strong>. <span style="color:var(--muted);">(Keeps privacy on public Wi-Fi, stops MAC changes at home.)</span>`;
      } else if (h.includes('android') || h.includes('samsung') || h.includes('pixel') || h.includes('galaxy')) {
        steps = `<strong>Android / Samsung:</strong> Open <em>Settings → Connections → Wi-Fi → ⚙️</em> next to your home Wi-Fi → <em>View more → MAC address type</em> → select <strong>Phone MAC</strong>.`;
      } else {
        steps = `<strong>iPhone/iPad:</strong> <em>Wi-Fi → (i) → Private Wi-Fi Address → Fixed</em><br/><strong>Android/Samsung:</strong> <em>Wi-Fi → ⚙️ → MAC address type → Phone MAC</em>`;
      }
      return `
        <details style="margin-top:5px; font-size:0.73rem; background:var(--surface-alt); border:1px solid var(--border); border-radius:9px; padding:6px 9px;">
          <summary style="cursor:pointer; font-weight:700; color:var(--purple);">💡 Tip: Keep this device locked on home Wi-Fi</summary>
          <div style="margin-top:5px; line-height:1.4; color:var(--text);">${steps}</div>
        </details>
      `;
    }

    function renderAssignedDevices() {
      const container = document.getElementById('assigned-devices-list');
      const devs = stateData.devices || [];
      if (devs.length === 0) {
        container.innerHTML = `<div class="card" style="text-align:center; color:var(--muted);">No devices assigned yet. Tap <strong>Scan Wi-Fi / LAN</strong> above to pick devices!</div>`;
        return;
      }
      container.innerHTML = devs.map(d => {
        const histCount = (d.mac_history || []).length;
        const isDevPaused = d.paused === '1';
        const isDevEnabled = d.enabled !== '0';
        return `
        <div class="card" style="display:flex; flex-direction:column; gap:10px; padding:14px 16px; opacity:${isDevEnabled ? '1' : '0.7'};">
          <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
            <div style="min-width:0; flex:1;">
              <div style="font-weight:800; display:flex; align-items:center; flex-wrap:wrap; gap:6px;">
                <span>${esc(d.name)}</span>
                <span class="tag">${esc(d.profile_name)}</span>
                ${!isDevEnabled ? `<span class="tag">⚪ Disabled</span>` : (isDevPaused ? `<span class="tag" style="background:var(--red-soft); color:var(--red);">⏸️ Paused</span>` : `<span class="tag" style="background:var(--green-soft); color:var(--green);">● Active</span>`)}
                ${d.is_randomized ? `<span class="tag adv-only" style="background:var(--purple-soft); color:var(--purple);">🔀 Private Wi-Fi MAC</span>` : ''}
              </div>
              <div class="adv-only" style="font-size:0.77rem; color:var(--muted); margin-top:4px;">
                ${esc(d.ip_address)} ${d.mac_address ? `• ${esc(d.mac_address)}` : ''}
                ${d.dhcp_reservation === '1' ? '• <span style="color:var(--brand); font-weight:700;">Reserved</span>' : ''}
              </div>
              <div class="adv-only" style="font-size:0.73rem; color:var(--muted); margin-top:2px;">
                🛡️ Auto-Track MAC Rotations ${d.tracked_hostname ? `by hostname <strong>${esc(d.tracked_hostname)}</strong>` : 'enabled'}
                ${histCount > 1 ? ` • <strong>${histCount} historical MACs</strong> linked` : ''}
              </div>
              ${d.is_randomized ? `<div class="adv-only">${renderPrivateMacTip(`${d.name || ''} ${d.tracked_hostname || ''}`)}</div>` : ''}
            </div>
          </div>
          <div style="display:flex; gap:6px;">
            <button type="button" class="btn btn-sm ${isDevPaused ? 'btn-success' : 'btn-amber'}" style="flex:1;" onclick="toggleDevicePauseFromTab(this, '${d.uuid}', ${isDevPaused ? 0 : 1})">
              ${isDevPaused ? '▶️ Resume Device' : '⏸️ Pause Device'}
            </button>
            <button type="button" class="btn btn-sm" style="flex:1;" onclick="toggleDeviceEnabledFromTab(this, '${d.uuid}', ${isDevEnabled ? 0 : 1})">
              ${isDevEnabled ? '🛡️ Rules: ON' : '⚪ Rules: OFF'}
            </button>
            <button type="button" class="btn btn-sm btn-danger" onclick="removeDevice('${d.uuid}')">🗑️</button>
          </div>
        </div>
      `}).join('');
    }

    async function toggleDevicePauseFromTab(btnEl, deviceUuid, newPaused) {
      if (btnEl) btnEl.disabled = true;
      await runWithProgress(newPaused ? 'Pausing Device...' : 'Resuming Device...', 'Updating firewall rules for this device...', newPaused ? 'Device Paused' : 'Device Resumed', async () => {
        await apiCall('toggle_device', { uuid: deviceUuid, paused: newPaused });
        await loadBootstrap(false);
      });
    }

    async function toggleDeviceEnabledFromTab(btnEl, deviceUuid, newEnabled) {
      if (btnEl) btnEl.disabled = true;
      await runWithProgress(newEnabled ? 'Enabling Device Rules...' : 'Disabling Device Rules...', 'Updating profile enforcement for this device...', newEnabled ? 'Device Rules Enabled' : 'Device Rules Disabled', async () => {
        await apiCall('toggle_device', { uuid: deviceUuid, enabled: newEnabled });
        await loadBootstrap(false);
      });
    }

    async function scanNetworkDevices(showModalSpinner = true) {
      document.getElementById('discovered-box').classList.remove('hidden');
      document.getElementById('discovered-list').innerHTML = `<div style="color:var(--muted); font-size:0.84rem; padding:10px 0;">Scanning Wi-Fi &amp; LAN...</div>`;
      if (showModalSpinner) {
        await runWithProgress('Scanning Wi-Fi & LAN...', 'Probing ARP, DHCP, Bonjour, LLDP & device fingerprints...', 'Scan Complete', async () => {
          const data = await apiCall('discover_devices');
          discoveredDevices = data.devices || [];
          discoveredCallerIp = data.caller_ip || '';
          renderDiscoveredList();
        });
      } else {
        const data = await apiCall('discover_devices');
        discoveredDevices = data.devices || [];
        discoveredCallerIp = data.caller_ip || '';
        renderDiscoveredList();
      }
    }

    function renderDiscoveredList() {
      const q = (document.getElementById('dev-filter-input').value || '').toLowerCase().trim();
      const listEl = document.getElementById('discovered-list');
      const profiles = stateData.profiles_config || [];
      const profOpts = profiles.map(p => `<option value="${p.uuid}">${esc(p.name)}</option>`).join('');

      const filtered = discoveredDevices.filter(d => {
        const hay = `${d.hostname || ''} ${d.dhcp_hostname || ''} ${d.vendor || ''} ${d.ip_address || ''} ${d.mac_address || ''} ${d.assigned_profile_name || ''}`.toLowerCase();
        return !q || hay.includes(q);
      });

      if (filtered.length === 0) {
        listEl.innerHTML = `<div style="color:var(--muted); font-size:0.84rem;">No matching devices found.</div>`;
        return;
      }

      const existingDevs = stateData.devices || [];
      const mergeOpts = `<option value="">🔀 Merge rotated MAC into existing child device...</option>` +
        existingDevs.map(ed => `<option value="${ed.uuid}">Merge -> ${esc(ed.name)} (${esc(ed.profile_name)})</option>`).join('');

      listEl.innerHTML = filtered.map((d) => {
        const realIdx = discoveredDevices.indexOf(d);
        const isCaller = discoveredCallerIp && d.ip_address === discoveredCallerIp;
        const hasUniqueHost = Boolean(d.raw_hostname);
        return `
        <div style="padding:11px 0; border-bottom:1px solid var(--border); display:flex; flex-direction:column; gap:7px;">
          <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
            <div style="min-width:0; flex:1;">
              <div style="font-weight:700; font-size:0.89rem; display:flex; align-items:center; flex-wrap:wrap; gap:6px;">
                <span>${esc(d.hostname || 'Device-' + d.ip_address.split('.').pop())}</span>
                ${isCaller ? `<span class="tag" style="background:var(--brand-soft); color:var(--brand);">📍 This Phone (You)</span>` : ''}
                ${d.is_randomized ? `<span class="tag adv-only" style="background:var(--purple-soft); color:var(--purple);">🔀 Private Wi-Fi MAC</span>` : `<span class="tag adv-only" style="background:var(--green-soft); color:var(--green);">🔒 Hardware MAC</span>`}
                ${d.l7_detected ? `<span class="tag adv-only" style="background:#7c3aed; color:#fff;">L7</span>` : ''}
              </div>
              <div class="simple-only" style="font-size:0.75rem; color:var(--muted); margin-top:2px;">
                ${esc(d.os_fingerprint || d.vendor || 'Connected on Wi-Fi')}
              </div>
              <div class="adv-only" style="font-size:0.74rem; color:var(--muted); margin-top:3px;">
                <strong>${esc(d.ip_address)}</strong> • <code>${esc(d.mac_address)}</code> • ${esc(d.os_fingerprint || d.vendor || 'LAN')}
              </div>
              <div class="adv-only" style="font-size:0.72rem; color:var(--muted); margin-top:2px;">
                Source: <strong>${esc(d.name_source || 'ARP')}</strong>
                ${hasUniqueHost
                  ? ` • Unique DHCP Host: <strong style="color:var(--brand);">${esc(d.raw_hostname)}</strong>`
                  : (d.is_randomized ? ` • <em>Tracked dynamically via ARP &amp; L7 (no static DHCP needed)</em>` : '')}
              </div>
              ${(!d.configured && d.suspected_relink) ? `
                <div style="margin-top:6px; padding:7px 9px; border-radius:9px; background:rgba(245,158,11,0.14); border:1px solid rgba(245,158,11,0.4); display:flex; justify-content:space-between; align-items:center; gap:8px;">
                  <div style="font-size:0.74rem;">
                    <strong style="color:var(--amber);">🔄 Suspected Rotated MAC (${d.suspected_relink.confidence}%)</strong><br/>
                    Likely <strong>${esc(d.suspected_relink.dev_name)}</strong> (${esc(d.suspected_relink.profile_name)}) • <span style="color:var(--muted);">${esc(d.suspected_relink.reason)}</span>
                  </div>
                  <button type="button" class="btn btn-sm btn-amber js-mob-relink-dev" data-dev-uuid="${esc(d.suspected_relink.dev_uuid)}" data-mac="${esc(d.mac_address)}" data-ip="${esc(d.ip_address)}" data-dev-name="${esc(d.suspected_relink.dev_name)}">Relink</button>
                </div>
              ` : ''}
            </div>
            ${d.configured
              ? `<span class="tag" style="background:var(--green-soft); color:var(--green);">✓ ${esc(d.assigned_profile_name || 'Tracked')}</span>`
              : `<div style="display:flex; flex-direction:column; gap:5px; align-items:flex-end;">
                   <div style="display:flex; gap:5px; align-items:center;">
                     <select id="assign-prof-${realIdx}" class="form-control" style="padding:6px 8px; font-size:0.76rem; width:96px;">${profOpts}</select>
                     <button type="button" class="btn btn-sm btn-brand" onclick="assignDiscoveredByIdx(this, ${realIdx})">+ Add</button>
                   </div>
                 </div>`
            }
          </div>
          ${(!d.configured && d.is_randomized) ? `
            <div style="display:flex; flex-direction:column; gap:5px;">
              ${renderPrivateMacTip(`${d.hostname || ''} ${d.os_fingerprint || ''}`)}
              <input type="text" id="custom-dev-name-${realIdx}" class="form-control" style="padding:5px 9px; font-size:0.76rem;" placeholder="Optional custom device label (e.g. Alex's iPhone)" value="${esc(d.raw_hostname || '')}" />
              ${existingDevs.length > 0 ? `
                <select id="merge-dev-${realIdx}" class="form-control" style="padding:5px 8px; font-size:0.75rem;" onchange="if(this.value) mergeRotatedMacByIdx(this, ${realIdx})">
                  ${mergeOpts}
                </select>
              ` : ''}
            </div>
          ` : ''}
        </div>
      `}).join('');
    }

    async function relinkSuspectedDevice(dev_uuid, mac_address, ip_address, devName) {
      await runWithProgress('Relinking Rotated MAC...', `Updating ${devName} to ${mac_address} (${ip_address}) & syncing rules...`, `Relinked ${devName}`, async () => {
        await apiCall('relink_device', { dev_uuid, mac_address, ip_address });
        await loadBootstrap(false);
        await scanNetworkDevices(true);
      });
    }

    async function assignDiscoveredByIdx(btnEl, realIdx) {
      if (btnEl && btnEl.disabled) return;
      const d = discoveredDevices[realIdx];
      if (!d) return;
      const sel = document.getElementById('assign-prof-' + realIdx);
      const profile_uuid = sel ? sel.value : '';
      if (!profile_uuid) {
        alert('Create a Child Profile on the Family tab first!');
        return;
      }
      const customNameInput = document.getElementById('custom-dev-name-' + realIdx);
      const customLabel = customNameInput ? customNameInput.value.trim() : '';
      const name = customLabel || d.hostname || d.vendor || ('Device-' + d.ip_address.split('.').pop());
      const ip_address = d.ip_address;
      const mac_address = d.mac_address || '';
      const raw_hostname = d.raw_hostname || '';

      if (btnEl) {
        btnEl.disabled = true;
        btnEl.textContent = '⏳ Adding...';
      }
      try {
        await runWithProgress('Assigning Device...', `Adding ${name}, reserving DHCP IP & syncing firewall...`, 'Device Assigned', async () => {
          await apiCall('assign_device', { name, ip_address, mac_address, raw_hostname, profile_uuid, dhcp_reservation: 1 });
          // Immediately mark as configured in local cache & re-render so button flips to "✓ Tracked" without waiting for a full network rescan!
          d.configured = true;
          renderDiscoveredList();
          await loadBootstrap(false);
          renderDiscoveredList();
        });
      } catch (e) {
        if (btnEl) {
          btnEl.disabled = false;
          btnEl.textContent = '+ Add';
        }
      }
    }

    async function mergeRotatedMacByIdx(selectEl, realIdx) {
      const target_device_uuid = selectEl.value;
      const d = discoveredDevices[realIdx];
      if (!target_device_uuid || !d) return;
      selectEl.disabled = true;
      await runWithProgress('Merging Rotated MAC...', 'Linking new Private Wi-Fi MAC & updating DHCP reservation...', 'Rotated MAC Merged', async () => {
        await apiCall('merge_device_mac', {
          target_device_uuid,
          ip_address: d.ip_address,
          mac_address: d.mac_address || '',
          raw_hostname: d.raw_hostname || ''
        });
        d.configured = true;
        renderDiscoveredList();
        await loadBootstrap(false);
        renderDiscoveredList();
      });
    }

    async function removeDevice(uuid) {
      if (!confirm('Remove this device from Parental Control?')) return;
      await runWithProgress('Removing Device...', 'Unlinking device & updating firewall tables...', 'Device Removed', async () => {
        await apiCall('delete_device', { uuid });
        await loadBootstrap(false);
      });
    }

    function populateProfileDropdowns() {
      const profiles = stateData.profiles_config || [];
      const opts = profiles.map(p => `<option value="${p.uuid}">${esc(p.name)}</option>`).join('');
      document.getElementById('preset-profile-select').innerHTML = opts;
      document.getElementById('sched-profile').innerHTML = opts;
    }

    const ALL_DAYS = [
      { id: 'sun', label: 'Sun' },
      { id: 'mon', label: 'Mon' },
      { id: 'tue', label: 'Tue' },
      { id: 'wed', label: 'Wed' },
      { id: 'thu', label: 'Thu' },
      { id: 'fri', label: 'Fri' },
      { id: 'sat', label: 'Sat' }
    ];
    let selectedSchedDays = new Set(['mon','tue','wed','thu','fri','sat','sun']);

    function renderSchedDays() {
      document.getElementById('sched-days-row').innerHTML = ALL_DAYS.map(d => {
        const active = selectedSchedDays.has(d.id);
        return `<button type="button" class="btn btn-sm ${active ? 'btn-brand' : ''}" style="padding:7px 2px; font-size:0.72rem;" onclick="toggleSchedDay('${d.id}')">${d.label}</button>`;
      }).join('');
    }

    function toggleSchedDay(dayId) {
      if (selectedSchedDays.has(dayId)) selectedSchedDays.delete(dayId); else selectedSchedDays.add(dayId);
      renderSchedDays();
    }

    function renderSchedules() {
      const container = document.getElementById('schedules-list');
      const scheds = stateData.schedules || [];
      if (scheds.length === 0) {
        container.innerHTML = `<div class="card" style="text-align:center; color:var(--muted);">No routines yet. Tap any <strong>Quick Routine Preset</strong> above (you can adjust times &amp; days before saving)!</div>`;
        return;
      }
      container.innerHTML = scheds.map(s => {
        const isEn = s.enabled !== '0';
        const modeIcon = s.mode === 'homework' ? '📚' : (s.mode === 'allow_only' ? '✅' : '🌙');
        return `
        <div class="card" style="display:flex; flex-direction:column; gap:10px; padding:14px 16px; opacity:${isEn ? '1' : '0.65'};">
          <div>
            <div style="font-weight:800; display:flex; align-items:center; flex-wrap:wrap; gap:6px;">
              <span>${modeIcon} ${esc(s.name)}</span>
              <span class="tag">${esc(s.profile_name)}</span>
              ${isEn ? `<span class="tag" style="background:var(--green-soft); color:var(--green);">● ON</span>` : `<span class="tag">⚪ OFF</span>`}
            </div>
            <div style="font-size:0.8rem; color:var(--muted); margin-top:4px; font-weight:600;">
              ${esc(s.start_time)} – ${esc(s.end_time)} • ${esc((s.days || []).join(', ').toUpperCase())}
              ${(s.start_date || s.end_date) ? `<span class="tag" style="margin-left:6px; background:rgba(245,158,11,0.16); color:#f59e0b;">📅 ${esc(s.start_date || '...')} – ${esc(s.end_date || '...')}</span>` : ''}
            </div>
          </div>
          <div style="display:flex; gap:6px;">
            <button type="button" class="btn btn-sm btn-brand" style="flex:1;" onclick="openEditScheduleSheet('${s.uuid}')">✏️ Edit</button>
            <button type="button" class="btn btn-sm" style="flex:1;" onclick="toggleScheduleEnabled('${s.uuid}', ${isEn ? 0 : 1})">${isEn ? '⏸️ Disable' : '▶️ Enable'}</button>
            <button type="button" class="btn btn-sm btn-danger" onclick="removeSchedule('${s.uuid}')">🗑️</button>
          </div>
        </div>
      `}).join('');
    }

    function addPresetSchedule(name, mode, days, start_time, end_time) {
      const profile_uuid = document.getElementById('preset-profile-select').value;
      if (!profile_uuid) {
        alert('Please add a Child Profile first!');
        return;
      }
      document.getElementById('sheet-sched-title').textContent = 'Customize Routine';
      document.getElementById('sched-uuid').value = '';
      document.getElementById('sched-name').value = name;
      document.getElementById('sched-profile').value = profile_uuid;
      document.getElementById('sched-mode').value = mode;
      document.getElementById('sched-start').value = start_time;
      document.getElementById('sched-end').value = end_time;
      document.getElementById('sched-start-date').value = '';
      document.getElementById('sched-end-date').value = '';
      selectedSchedDays = new Set(days || ['mon','tue','wed','thu','fri','sat','sun']);
      renderSchedDays();
      document.getElementById('sheet-schedule').classList.add('open');
    }

    function openScheduleSheet() {
      document.getElementById('sheet-sched-title').textContent = 'Add Custom Routine';
      document.getElementById('sched-uuid').value = '';
      document.getElementById('sched-name').value = '';
      document.getElementById('sched-mode').value = 'block';
      document.getElementById('sched-start').value = '21:00';
      document.getElementById('sched-end').value = '07:00';
      document.getElementById('sched-start-date').value = '';
      document.getElementById('sched-end-date').value = '';
      selectedSchedDays = new Set(['mon','tue','wed','thu','fri','sat','sun']);
      renderSchedDays();
      document.getElementById('sheet-schedule').classList.add('open');
    }

    function openEditScheduleSheet(uuid) {
      const s = (stateData.schedules || []).find(item => item.uuid === uuid);
      if (!s) return;
      document.getElementById('sheet-sched-title').textContent = 'Edit Routine';
      document.getElementById('sched-uuid').value = s.uuid;
      document.getElementById('sched-name').value = s.name || '';
      document.getElementById('sched-profile').value = s.profile_uuid || '';
      document.getElementById('sched-mode').value = s.mode || 'block';
      document.getElementById('sched-start').value = s.start_time || '21:00';
      document.getElementById('sched-end').value = s.end_time || '07:00';
      document.getElementById('sched-start-date').value = s.start_date || '';
      document.getElementById('sched-end-date').value = s.end_date || '';
      selectedSchedDays = new Set((s.days || []).map(d => d.toLowerCase()));
      renderSchedDays();
      document.getElementById('sheet-schedule').classList.add('open');
    }

    async function toggleScheduleEnabled(uuid, newEnabled) {
      await runWithProgress(newEnabled ? 'Enabling Routine...' : 'Disabling Routine...', 'Updating schedule enforcement...', newEnabled ? 'Routine Enabled' : 'Routine Disabled', async () => {
        await apiCall('save_schedule', { uuid, enabled: newEnabled });
        await loadBootstrap(false);
      });
    }

    async function saveCustomSchedule() {
      const uuid = document.getElementById('sched-uuid').value;
      const name = document.getElementById('sched-name').value.trim() || 'Bedtime';
      const profile_uuid = document.getElementById('sched-profile').value;
      const mode = document.getElementById('sched-mode').value;
      const start_time = document.getElementById('sched-start').value || '21:00';
      const end_time = document.getElementById('sched-end').value || '07:00';
      const start_date = (document.getElementById('sched-start-date').value || '').trim();
      const end_date = (document.getElementById('sched-end-date').value || '').trim();
      const days = Array.from(selectedSchedDays);
      if (days.length === 0) {
        alert('Please select at least one day of the week.');
        return;
      }
      closeSheet('sheet-schedule');
      await runWithProgress('Saving Routine...', `Saving ${name} schedule...`, 'Routine Saved', async () => {
        await apiCall('save_schedule', {
          uuid,
          name,
          profile_uuid,
          mode,
          days,
          start_time,
          end_time,
          start_date,
          end_date,
          enabled: 1
        });
        await loadBootstrap(false);
      });
    }

    async function removeSchedule(uuid) {
      if (!confirm('Delete this bedtime/routine schedule?')) return;
      await runWithProgress('Deleting Routine...', 'Removing schedule & syncing rules...', 'Routine Deleted', async () => {
        await apiCall('delete_schedule', { uuid });
        await loadBootstrap(false);
      });
    }

    let activityProfileFilter = 'all';
    const activityCardView = {};   // profileUuid -> 'overview' | 'devices'
    const activityDevRange = {};   // profileUuid -> 'today' | 'week'
    const activitySelectedDev = {}; // profileUuid -> devUuid | ''

    function setActivityProfileFilter(profName) {
      activityProfileFilter = profName || 'all';
      renderInsights();
    }
    function setActivityCardView(profUid, viewMode) {
      activityCardView[profUid] = viewMode;
      renderInsights();
    }
    function setActivityDevRange(profUid, rangeMode) {
      activityDevRange[profUid] = rangeMode;
      renderInsights();
    }
    function toggleActivityDeviceDetail(profUid, devUuid) {
      activitySelectedDev[profUid] = (activitySelectedDev[profUid] === devUuid) ? '' : devUuid;
      renderInsights();
    }

    function renderInsights() {
      const act = stateData.activity || {};
      const histContainer = document.getElementById('history-cards-list');
      const filterBar = document.getElementById('activity-profile-filter');
      const histories = act.history || [];

      if (filterBar) {
        if (histories.length > 1) {
          const allActive = activityProfileFilter === 'all';
          const pills = [
            `<button type="button" class="btn btn-sm ${allActive ? 'btn-brand' : 'btn-ghost'}" style="white-space:nowrap; border-radius:999px; padding:5px 12px;" onclick="setActivityProfileFilter('all')">👨‍👩‍👧‍👦 All Family</button>`
          ].concat(histories.map(ph => {
            const isAct = activityProfileFilter === ph.name;
            return `<button type="button" class="btn btn-sm ${isAct ? 'btn-brand' : 'btn-ghost'}" style="white-space:nowrap; border-radius:999px; padding:5px 12px;" onclick="setActivityProfileFilter('${esc(ph.name).replace(/'/g, "\\'")}')">👤 ${esc(ph.name)}</button>`;
          }));
          filterBar.innerHTML = pills.join('');
          filterBar.style.display = 'flex';
        } else {
          filterBar.style.display = 'none';
        }
      }

      const visibleHistories = (activityProfileFilter === 'all')
        ? histories
        : histories.filter(ph => ph.name === activityProfileFilter);

      const fmtHistM = (m) => {
        const n = Math.round(Number(m || 0));
        if (n >= 60) {
          const h = Math.floor(n / 60), r = n % 60;
          return r > 0 ? `${h}h ${r}m` : `${h}h`;
        }
        return `${Math.round(Number(m || 0) * 10) / 10}m`;
      };

      const renderBarChart = (daysArr, quotaM) => {
        const maxM = Math.max(60, quotaM, ...daysArr.map(d => Number(d.minutes || 0)));
        const bars = daysArr.map((d, di) => {
          const mVal = Number(d.minutes || 0);
          const barPct = mVal > 0 ? Math.max(8, Math.min(100, Math.round((mVal / maxM) * 100))) : 3;
          const isToday = (di === daysArr.length - 1);
          const overQ = quotaM > 0 && mVal >= quotaM;
          const barBg = overQ ? 'var(--red)' : (isToday ? 'var(--brand)' : 'rgba(20,184,166,0.52)');
          return `
          <div style="text-align:center; flex:1; display:flex; flex-direction:column; align-items:center; justify-content:flex-end;">
            <div style="font-weight:800; font-size:0.72rem; margin-bottom:4px; color:${overQ ? 'var(--red)' : (isToday ? 'var(--brand)' : 'var(--text)')};">${fmtHistM(mVal)}</div>
            <div style="width:100%; max-width:26px; height:58px; display:flex; align-items:flex-end; justify-content:center; background:rgba(255,255,255,0.03); border-radius:6px; overflow:hidden;">
              <div style="width:100%; height:${barPct}%; background:${barBg}; border-radius:6px 6px 2px 2px; transition:height 0.25s ease;"></div>
            </div>
            <div style="font-size:0.68rem; color:${isToday ? 'var(--text)' : 'var(--muted)'}; font-weight:${isToday ? '800' : '600'}; margin-top:5px;">${isToday ? 'Today' : esc(d.date.slice(5))}</div>
          </div>
        `}).join('');
        return `<div style="display:flex; justify-content:space-between; gap:6px; background:var(--surface-alt); padding:12px 8px 10px; border-radius:14px;">${bars}</div>`;
      };

      histContainer.innerHTML = visibleHistories.map(ph => {
        const pUid = ph.uuid || ph.name;
        const daysArr = ph.days || [];
        const quotaM = Number(ph.daily_quota_minutes || 0);
        const devList = ph.devices || [];
        const viewMode = activityCardView[pUid] || 'overview';
        const rangeMode = activityDevRange[pUid] || 'today';
        const selDevUid = activitySelectedDev[pUid] || '';

        let bodyHtml = '';
        if (viewMode === 'devices') {
          if (devList.length === 0) {
            bodyHtml = `<div style="color:var(--muted); font-size:0.82rem; padding:10px 4px;">No devices assigned to ${esc(ph.name)} yet.</div>`;
          } else {
            const devTotals = devList.map(d => Number(rangeMode === 'week' ? d.week_minutes : d.today_minutes) || 0);
            const sumTotal = devTotals.reduce((a, b) => a + b, 0);
            const maxDevM = Math.max(1, ...devTotals);
            const rowsHtml = devList.map((d, idx) => {
              const mVal = devTotals[idx];
              const pctOfMax = mVal > 0 ? Math.max(6, Math.round((mVal / maxDevM) * 100)) : 0;
              const sharePct = sumTotal > 0 ? Math.round((mVal / sumTotal) * 100) : 0;
              const isExpanded = selDevUid === d.uuid;
              const statusDot = d.paused
                ? `<span style="font-size:0.68rem; color:var(--amber); font-weight:700;">⏸ Paused</span>`
                : (d.active_now ? `<span style="font-size:0.68rem; color:var(--green); font-weight:700;">● Active</span>` : '');
              return `
                <div style="background:var(--surface-alt); border:1px solid ${isExpanded ? 'var(--brand)' : 'var(--border)'}; border-radius:12px; padding:10px 11px; margin-bottom:8px; cursor:pointer;" onclick="toggleActivityDeviceDetail('${esc(pUid)}', '${esc(d.uuid)}')">
                  <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:6px;">
                    <div style="min-width:0;">
                      <div style="font-weight:800; font-size:0.86rem; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">📱 ${esc(d.name)} ${statusDot}</div>
                      <div style="font-size:0.7rem; color:var(--muted);">${esc(d.ip || '')}${sharePct > 0 ? ` • ${sharePct}% of screen time` : ''} • Tap for 7-day chart</div>
                    </div>
                    <div style="font-weight:900; font-size:0.9rem; color:${mVal > 0 ? 'var(--brand)' : 'var(--muted)'}; white-space:nowrap;">${fmtHistM(mVal)}</div>
                  </div>
                  <div style="width:100%; height:7px; background:rgba(255,255,255,0.06); border-radius:999px; overflow:hidden;">
                    <div style="width:${pctOfMax}%; height:100%; background:${d.active_now ? 'var(--brand)' : 'rgba(20,184,166,0.65)'}; border-radius:999px; transition:width 0.25s ease;"></div>
                  </div>
                  ${isExpanded && Array.isArray(d.days) && d.days.length ? `
                    <div style="margin-top:10px;" onclick="event.stopPropagation()">
                      <div style="font-size:0.72rem; font-weight:700; color:var(--muted); margin-bottom:6px;">7-Day Breakdown — ${esc(d.name)}</div>
                      ${renderBarChart(d.days, 0)}
                    </div>
                  ` : ''}
                </div>
              `;
            }).join('');
            bodyHtml = `
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                <span style="font-size:0.74rem; color:var(--muted);">Total (${rangeMode === 'week' ? '7 days' : 'today'}): <strong style="color:var(--text);">${fmtHistM(sumTotal)}</strong></span>
                <div style="display:inline-flex; background:var(--surface-alt); border:1px solid var(--border); border-radius:999px; padding:2px; gap:2px;">
                  <button type="button" class="btn btn-sm ${rangeMode === 'today' ? 'btn-brand' : ''}" style="border-radius:999px; padding:3px 10px; font-size:0.72rem; ${rangeMode !== 'today' ? 'background:transparent; border:none; color:var(--muted);' : ''}" onclick="setActivityDevRange('${esc(pUid)}', 'today')">Today</button>
                  <button type="button" class="btn btn-sm ${rangeMode === 'week' ? 'btn-brand' : ''}" style="border-radius:999px; padding:3px 10px; font-size:0.72rem; ${rangeMode !== 'week' ? 'background:transparent; border:none; color:var(--muted);' : ''}" onclick="setActivityDevRange('${esc(pUid)}', 'week')">7 Days</button>
                </div>
              </div>
              ${rowsHtml}
            `;
          }
        } else {
          bodyHtml = renderBarChart(daysArr, quotaM);
        }

        return `
          <div class="card">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
              <div>
                <div style="font-weight:800;">${esc(ph.name)} — Screen Time</div>
                ${quotaM > 0 ? `<span class="tag" style="margin-top:3px;">Limit: ${fmtHistM(quotaM)}/d</span>` : ''}
              </div>
              <div style="display:inline-flex; background:var(--surface-alt); border:1px solid var(--border); border-radius:999px; padding:3px; gap:3px;">
                <button type="button" class="btn btn-sm ${viewMode === 'overview' ? 'btn-brand' : ''}" style="border-radius:999px; padding:4px 10px; font-size:0.74rem; ${viewMode !== 'overview' ? 'background:transparent; border:none; color:var(--muted);' : ''}" onclick="setActivityCardView('${esc(pUid)}', 'overview')">📊 7-Day</button>
                <button type="button" class="btn btn-sm ${viewMode === 'devices' ? 'btn-brand' : ''}" style="border-radius:999px; padding:4px 10px; font-size:0.74rem; ${viewMode !== 'devices' ? 'background:transparent; border:none; color:var(--muted);' : ''}" onclick="setActivityCardView('${esc(pUid)}', 'devices')">📱 By Device${devList.length ? ` (${devList.length})` : ''}</button>
              </div>
            </div>
            ${bodyHtml}
          </div>
        `;
      }).join('');

      const gen = stateData.general || {};
      document.getElementById('cfg-safesearch').checked = gen.global_safesearch === '1';
      document.getElementById('cfg-redirect-dns').checked = gen.redirect_dns === '1';
      document.getElementById('cfg-private-relay').checked = gen.block_private_relay === '1';
      document.getElementById('cfg-block-ipv6').checked = gen.block_ipv6 !== '0';
      document.getElementById('cfg-suricata-l7').checked = gen.suricata_l7_enabled !== '0';
      const smEl = document.getElementById('cfg-suricata-mode');
      if (smEl) smEl.value = (gen.suricata_mode === 'ips') ? 'ips' : 'ids';
      const qMacEl = document.getElementById('cfg-quarantine-macs');
      if (qMacEl) qMacEl.checked = gen.quarantine_randomized_macs === '1';
      const qProfEl = document.getElementById('cfg-quarantine-profile');
      if (qProfEl) {
        const curQProf = gen.quarantine_default_profile || '';
        const profOpts = [
          `<option value="">🚫 Block Internet (Allow Router)</option>`,
          `<option value="__safe_guest__">🛡️ Safe Guest (Adult/VPN Filter)</option>`,
          `<option value="__alert_only__">🔔 Alert Only (Don't Block)</option>`
        ].concat((stateData.profiles || []).map(p => `<option value="${esc(p.uuid)}">👤 Apply: ${esc(p.name)}</option>`));
        qProfEl.innerHTML = profOpts.join('');
        qProfEl.value = curQProf;
      }
      const qStatEl = document.getElementById('quarantine-status-line');
      if (qStatEl) {
        const qCount = (act.quarantined_ips || []).length;
        qStatEl.textContent = (gen.quarantine_randomized_macs === '1')
          ? (qCount > 0 ? `Active • ${qCount} device(s) currently quarantined` : 'Active • Watching for new/rotated MACs')
          : 'Off — new devices get normal Wi-Fi access';
      }
      document.getElementById('cfg-feeds').checked = gen.community_blocklists === '1';
      if (document.getElementById('cfg-plex-servers')) {
        document.getElementById('cfg-plex-servers').value = gen.plex_servers || '';
      }
      if (document.getElementById('cfg-jellyfin-servers')) {
        document.getElementById('cfg-jellyfin-servers').value = gen.jellyfin_servers || '';
      }

      if (act.suricata_status) {
        const ss = act.suricata_status;
        const modeLbl = (ss.mode === 'ips') ? 'IPS Inline' : 'IDS Passive';
        const rulesPart = ss.rules_count ? ` • ${ss.rules_count} rules` : '';
        document.getElementById('mob-suricata-status').textContent = ss.detected
          ? `${modeLbl}${rulesPart} • ${ss.dynamic_ip_count || 0} dynamic L7 IPs`
          : 'Fallback: DNS + pf (Suricata not detected)';
      }

      if (act.feeds_status && act.feeds_status.updated_at) {
        document.getElementById('feeds-status-line').textContent = 'Updated: ' + act.feeds_status.updated_at;
      }

      const fmtBytes = (b) => {
        const n = Number(b || 0);
        if (n >= 1073741824) return (n / 1073741824).toFixed(1) + ' GB';
        if (n >= 1048576) return Math.round(n / 1048576) + ' MB';
        if (n >= 1024) return Math.round(n / 1024) + ' KB';
        return '';
      };
      const fmtMinsMob = (m) => {
        const n = Math.round(Number(m || 0));
        if (n <= 0) return '';
        if (n < 60) return n + 'm';
        const h = Math.floor(n / 60), r = n % 60;
        return r > 0 ? `${h}h ${r}m` : `${h}h`;
      };
      const catCols = { Video: '#e11d48', Gaming: '#7c3aed', Social: '#d97706', Education: '#059669', Web: '#0284c7' };
      const catBreak = act.category_breakdown || {};
      const histByName = {};
      (act.history || []).forEach(h => { if (h && h.name) histByName[h.name] = h; });
      const topSitesEl = document.getElementById('mob-top-sites-list');
      const rawTopSites = act.top_sites || [];
      const topSites = (activityProfileFilter === 'all') ? rawTopSites : rawTopSites.filter(ts => ts.profile === activityProfileFilter);
      const liveConns = (act.live_connections || []).filter(lc => activityProfileFilter === 'all' || lc.profile === activityProfileFilter);
      if (topSites.length === 0) {
        topSitesEl.innerHTML = `<div style="color:var(--muted);">No site telemetry yet today.</div>`;
      } else {
        const cardsHtml = topSites.map(ts => {
          const cats = catBreak[ts.profile] || [];
          const catHtml = cats.length > 0 ? `
            <div style="display:flex; height:7px; border-radius:999px; overflow:hidden; background:var(--border); margin:4px 0 5px;">
              ${cats.filter(c => c.pct > 0).map(c => `<div style="flex:${c.pct}; background:${catCols[c.category] || '#0284c7'};"></div>`).join('')}
            </div>
            <div style="display:flex; flex-wrap:wrap; gap:8px; font-size:0.7rem; color:var(--muted); margin-bottom:6px;">
              ${cats.filter(c => c.pct > 0).map(c => `<span><span style="display:inline-block;width:7px;height:7px;border-radius:50%;background:${catCols[c.category] || '#0284c7'};margin-right:3px;"></span>${esc(c.category)} <strong>${c.pct}%</strong></span>`).join('')}
            </div>
          ` : '';
          const hObj = histByName[ts.profile];
          const hrs = (hObj && Array.isArray(hObj.hourly_today) && hObj.hourly_today.length === 24) ? hObj.hourly_today : null;
          let hrHtml = '';
          if (hrs) {
            const maxH = Math.max(10, ...hrs);
            hrHtml = `
              <div style="margin-top:8px; padding-top:6px; border-top:1px dashed var(--border);">
                <div style="font-size:0.68rem; color:var(--muted); margin-bottom:3px;">24h Activity (00:00 – 23:00)</div>
                <div style="display:flex; align-items:flex-end; height:26px; gap:2px;">
                  ${hrs.map((v, hi) => `<div title="${String(hi).padStart(2,'0')}:00 — ${Math.round(v)}m" style="flex:1; height:${v > 0 ? Math.max(14, Math.round((v / maxH) * 100)) : 6}%; background:${v > 0 ? '#14b8a6' : 'var(--border)'}; border-radius:2px;"></div>`).join('')}
                </div>
                <div style="display:flex; justify-content:space-between; font-size:0.62rem; color:var(--muted); margin-top:2px;"><span>12a</span><span>6a</span><span>12p</span><span>6p</span><span>11p</span></div>
              </div>
            `;
          }
          return `
            <div style="margin-bottom:12px; padding-bottom:10px; border-bottom:1px solid var(--border);">
              <div style="font-weight:800; margin-bottom:4px;">👤 ${esc(ts.profile)}</div>
              ${catHtml}
              <div style="display:flex; flex-wrap:wrap; gap:5px;">
                ${(ts.sites || []).slice(0, 10).map(s => {
                  const mStr = fmtMinsMob(s.minutes);
                  const bwStr = fmtBytes(s.bytes);
                  const metric = [mStr, bwStr].filter(Boolean).join(' · ') || s.queries;
                  const col = catCols[s.category] || '#0284c7';
                  const isDom = (s.site || '').includes('.');
                  return `<span class="tag${isDom ? ' js-mob-block-domain' : ''}" ${isDom ? `style="background:${col}; color:#fff; cursor:pointer;" title="Click to block ${esc(s.site)}" data-profile="${esc(ts.profile)}" data-domain="${esc(s.site)}"` : `style="background:${col}; color:#fff;"`}>${esc(s.site)} (${esc(String(metric))})</span>`;
                }).join('')}
              </div>
              ${hrHtml}
            </div>
          `;
        }).join('');
        const liveHtml = liveConns.length > 0 ? `
          <div style="margin-top:8px;">
            <div style="font-weight:800; font-size:0.8rem; margin-bottom:6px;">⚡ Live Active Connections</div>
            ${liveConns.slice(0, 10).map(lc => {
              const col = catCols[lc.category] || '#0284c7';
              return `
                <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; padding:5px 0; border-bottom:1px dashed var(--border); font-size:0.75rem;">
                  <div style="min-width:0; flex:1;">
                    <strong>${esc(lc.app)}</strong> <span class="tag" style="background:${col}; color:#fff; font-size:0.64rem; padding:1px 5px;">${esc(lc.category || 'Web')}</span>
                    <div style="font-size:0.69rem; color:var(--muted);">${esc(lc.profile)} • ${esc(lc.device)}</div>
                  </div>
                  <div style="text-align:right; flex-shrink:0; font-weight:700; color:var(--brand);">${esc(fmtBytes(lc.bytes))}</div>
                </div>
              `;
            }).join('')}
          </div>
        ` : '';
        topSitesEl.innerHTML = cardsHtml + liveHtml;
      }

      let mobLogFilterType = window._mobLogFilterType || 'all';
      let mobLogFilterText = (window._mobLogFilterText || '').toLowerCase().trim();
      const pfList = document.getElementById('mob-pf-hits-list');
      const pfHits = act.pf_hits || [];
      const dnsBlocks = act.dns_blocks || [];
      const suriBlocks = act.suricata_blocks || [];
      const hostMap = {};
      const hostKeys = [];
      function getMobHostGroup(hName, pName) {
        const k = hName || 'All Managed Devices';
        if (!hostMap[k]) {
          hostMap[k] = { hostname: k, profile: pName || 'Global', pkts: 0, bytes: 0, pf: [], dns: [], suri: [] };
          hostKeys.push(k);
        }
        return hostMap[k];
      }
      pfHits.forEach(h => {
        if (mobLogFilterType !== 'all' && mobLogFilterType !== 'pf') return;
        const hay = `${h.hostname || ''} ${h.profile || ''} ${h.rule || ''}`.toLowerCase();
        if (mobLogFilterText && !hay.includes(mobLogFilterText)) return;
        const g = getMobHostGroup(h.hostname, h.profile);
        g.pkts += (h.packets || 0);
        g.bytes += (h.bytes || 0);
        g.pf.push(h);
      });
      dnsBlocks.forEach(d => {
        if (mobLogFilterType !== 'all' && mobLogFilterType !== 'dns') return;
        const hay = `${d.hostname || ''} ${d.profile || ''} ${d.domain || ''} ${d.reason || ''}`.toLowerCase();
        if (mobLogFilterText && !hay.includes(mobLogFilterText)) return;
        const g = getMobHostGroup(d.hostname, d.profile);
        g.dns.push(d);
      });
      suriBlocks.forEach(sb => {
        if (mobLogFilterType !== 'all' && mobLogFilterType !== 'suri') return;
        const hay = `${sb.hostname || ''} ${sb.profile || ''} ${sb.sni || ''} ${sb.reason || ''} ${sb.dst_ip || ''}`.toLowerCase();
        if (mobLogFilterText && !hay.includes(mobLogFilterText)) return;
        const g = getMobHostGroup(sb.hostname, sb.profile);
        g.suri.push(sb);
      });

      // Clean Recent Blocked Sites summary (matching Mobile App: deduplicated, newest-first, no SafeSearch, 1-click + Allow)
      const hideNoiseMob = !!window._mobHideNoise;
      const shortReasonMob = (it) => {
        const comb = `${it.action || ''} ${it.reason || ''} ${it.layer || ''}`.toLowerCase();
        const dom = (it.domain || '').toLowerCase();
        if (comb.includes('private relay') || dom.includes('mask.icloud.com')) return 'Private Relay';
        if (comb.includes('doh') || dom === 'dns.google' || dom === 'cloudflare-dns.com' || dom === 'dns.quad9.net') return 'DoH Bypass';
        const am = `${it.action || ''} ${it.reason || ''}`.match(/App:\s*([A-Za-z0-9 .+/&-]+)/i);
        if (am) {
          const ra = am[1].trim().replace(/\s+filter.*$/i, '');
          const pm = { tiktok: 'TikTok', youtube: 'YouTube', chatgpt: 'ChatGPT', whatsapp: 'WhatsApp' };
          return 'App: ' + (pm[ra.toLowerCase()] || ra);
        }
        if (comb.includes('tracker') || comb.includes('ads') || dom.includes('weborama')) return 'Ads / Tracker';
        const cm = `${it.action || ''} ${it.reason || ''}`.match(/Category:\s*([A-Za-z0-9 .+/&-]+)/i);
        if (cm) return cm[1].trim().replace(/\s+filter.*$/i, '');
        if (comb.includes('custom')) return 'Custom Block';
        if (comb.includes('vpn') || comb.includes('tor') || comb.includes('proxy')) return 'VPN / Proxy';
        return it.layer || 'Blocked';
      };
      const isNoiseMob = (it) => ['Private Relay', 'DoH Bypass', 'Ads / Tracker'].includes(shortReasonMob(it));
      const dedupMob = {};
      dnsBlocks.forEach(d => {
        if (!d.domain || d.action === 'Active Unbound DNS Policy') return;
        if (`${d.action || ''} ${d.reason || ''}`.toLowerCase().includes('safesearch')) return;
        if (activityProfileFilter !== 'all' && d.profile !== activityProfileFilter) return;
        const dk = `${(d.profile || '').toLowerCase()}|${(d.domain || '').toLowerCase()}`;
        const tsV = Number(d.ts || 0), hV = Math.max(1, Number(d.hits || 1));
        if (!dedupMob[dk]) dedupMob[dk] = { profile: d.profile || 'LAN', domain: d.domain, action: d.action || '', reason: d.reason || '', layer: 'DNS Filter', ts: tsV, timestamp: d.last_seen || '', hits: hV };
        else { dedupMob[dk].hits += hV; if (tsV > dedupMob[dk].ts) { dedupMob[dk].ts = tsV; dedupMob[dk].timestamp = d.last_seen || dedupMob[dk].timestamp; } }
      });
      suriBlocks.forEach(sb => {
        if (!sb.sni) return;
        if (activityProfileFilter !== 'all' && sb.profile !== activityProfileFilter) return;
        const dk = `${(sb.profile || '').toLowerCase()}|${(sb.sni || '').toLowerCase()}`;
        const tsV = Number(sb.ts || 0), hV = Math.max(1, Number(sb.hits || 1));
        if (!dedupMob[dk]) dedupMob[dk] = { profile: sb.profile || 'LAN', domain: sb.sni, action: '', reason: sb.reason || '', layer: sb.layer || 'Suricata L7', ts: tsV, timestamp: sb.timestamp || '', hits: hV };
        else { dedupMob[dk].hits += hV; if (tsV > dedupMob[dk].ts) { dedupMob[dk].ts = tsV; dedupMob[dk].timestamp = sb.timestamp || dedupMob[dk].timestamp; } }
      });
      const cleanMobList = Object.values(dedupMob).sort((a, b) => (b.ts - a.ts) || (b.timestamp || '').localeCompare(a.timestamp || ''));
      const noiseMobCnt = cleanMobList.filter(isNoiseMob).length;
      const shownMobClean = hideNoiseMob ? cleanMobList.filter(x => !isNoiseMob(x)) : cleanMobList;
      const cleanBlockedHtml = `
        <div style="margin-bottom:12px; padding-bottom:10px; border-bottom:1px solid var(--border);">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:6px;">
            <strong style="font-size:0.82rem;">🚫 Recent Blocked Sites (${shownMobClean.length})</strong>
            ${noiseMobCnt > 0 ? `<button type="button" class="btn btn-sm ${hideNoiseMob ? 'btn-brand' : ''}" style="padding:3px 8px; font-size:0.69rem;" onclick="window._mobHideNoise=!window._mobHideNoise; renderInsights();">${hideNoiseMob ? `Hidden (${noiseMobCnt})` : `Hide noise (${noiseMobCnt})`}</button>` : ''}
          </div>
          ${shownMobClean.length === 0
            ? `<div style="color:var(--muted); font-size:0.76rem;">No blocked sites to display.</div>`
            : shownMobClean.slice(0, 20).map(it => `
              <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; padding:6px 0; border-bottom:1px dashed var(--border);">
                <div style="min-width:0; flex:1;">
                  <div style="font-size:0.78rem; font-weight:700; word-break:break-word;">🚫 ${esc(it.domain)} ${it.hits > 1 ? `<span class="tag" style="background:rgba(244,63,94,0.16); color:#f43f5e; font-size:0.64rem; padding:1px 5px;">×${it.hits}</span>` : ''}</div>
                  <div style="font-size:0.69rem; color:var(--muted); margin-top:2px;">👤 ${esc(it.profile)} • ${esc(shortReasonMob(it))}${it.timestamp ? ` • ${esc(it.timestamp)}` : ''}</div>
                </div>
                <button type="button" class="btn btn-sm btn-success js-mob-allow-domain" style="padding:4px 8px; font-size:0.69rem; flex-shrink:0;" data-profile="${esc(it.profile)}" data-domain="${esc(it.domain)}">+ Allow</button>
              </div>
            `).join('')
          }
        </div>
      `;

      const filterBarHtml = cleanBlockedHtml + `
        <div style="display:flex; flex-direction:column; gap:7px; margin-bottom:10px;">
          <input type="text" class="form-control" style="padding:6px 10px; font-size:0.78rem;" placeholder="🔍 Filter blocked domains, apps, or devices..." value="${esc(window._mobLogFilterText || '')}" oninput="window._mobLogFilterText=this.value; renderInsights();" />
          <div style="display:flex; gap:5px; flex-wrap:wrap;">
            ${[['all','All'],['suri','👁️ Suricata L7'],['dns','🌐 DNS'],['pf','🔥 Firewall']].map(([ft, fl]) =>
              `<button type="button" class="btn btn-sm ${mobLogFilterType === ft ? 'btn-brand' : ''}" style="padding:4px 9px; font-size:0.71rem;" onclick="window._mobLogFilterType='${ft}'; renderInsights();">${fl}</button>`
            ).join('')}
          </div>
        </div>
      `;

      if (hostKeys.length === 0) {
        pfList.innerHTML = filterBarHtml + `<div style="color:var(--muted); padding:6px 0;">No matching firewall, Suricata L7, or DNS blocks.</div>`;
      } else {
        pfList.innerHTML = filterBarHtml + hostKeys.map((k, idx) => {
          const g = hostMap[k];
          const kb = (g.bytes / 1024.0).toFixed(1) + ' KB';
          const suriHtml = g.suri.map(sb => `
            <div style="padding:6px 0; border-bottom:1px dashed var(--border); display:flex; justify-content:space-between; gap:8px;">
              <div style="min-width:0; flex:1;">
                <span class="tag" style="background:#7c3aed; color:#fff;">👁️ Suricata L7${(sb.hits && sb.hits > 1) ? ` ×${sb.hits}` : ''}</span>
                <div style="font-size:0.75rem; margin-top:3px; word-break:break-word;"><strong>${esc(sb.sni)}</strong></div>
                <div style="font-size:0.71rem; color:var(--muted); margin-top:2px;">${esc(sb.layer || 'L7')} • ${esc(sb.reason || '')} • ${esc(sb.dst_ip || '')}</div>
              </div>
              <div style="text-align:right; flex-shrink:0;">
                <div style="font-size:0.7rem; color:var(--muted);">${esc(sb.timestamp || '')}</div>
                <button type="button" class="btn btn-sm btn-success js-mob-allow-domain" style="margin-top:4px; padding:3px 7px; font-size:0.68rem;" data-profile="${esc(g.profile)}" data-domain="${esc(sb.sni)}">+ Allow</button>
              </div>
            </div>
          `).join('');
          const dnsHtml = g.dns.map(d => {
            const dets = d.details || [];
            const detList = dets.slice(0, 60).map(item => `
              <div style="padding:5px 6px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; gap:6px; font-size:0.73rem;">
                <div style="min-width:0; flex:1;">
                  <div style="font-weight:700;">${esc(item.target)}</div>
                  ${safeHttpUrl(item.url) ? `<a href="${esc(safeHttpUrl(item.url))}" target="_blank" rel="noopener noreferrer" style="color:var(--brand); text-decoration:none;">🔗 ${esc(item.url)}</a>` : ''}
                </div>
                <span class="tag">${esc(item.service)}</span>
              </div>
            `).join('');
            return `
            <div style="padding:6px 0; border-bottom:1px dashed var(--border);">
              <div style="display:flex; justify-content:space-between; gap:8px;">
                <div style="min-width:0; flex:1;">
                  <span class="tag" style="background:var(--brand-soft); color:var(--brand);">🌐 ${esc(d.action)}</span>
                  <div style="font-size:0.75rem; margin-top:3px; word-break:break-word;"><strong>${esc(d.domain)}</strong></div>
                  ${d.reason ? `<div style="font-size:0.71rem; color:var(--muted); margin-top:2px;">${esc(d.reason)}</div>` : ''}
                </div>
                <div style="text-align:right; flex-shrink:0; font-weight:700; color:var(--brand); font-size:0.76rem;">
                  <div>${d.hits} ${d.action === 'Active Unbound DNS Policy' ? 'zones' : 'hits'}</div>
                  ${d.action !== 'Active Unbound DNS Policy' ? `<button type="button" class="btn btn-sm btn-success js-mob-allow-domain" style="margin-top:4px; padding:3px 7px; font-size:0.68rem;" data-profile="${esc(g.profile)}" data-domain="${esc(d.domain)}">+ Allow</button>` : ''}
                </div>
              </div>
              ${dets.length > 0 ? `
                <details style="margin-top:5px;">
                  <summary style="cursor:pointer; font-size:0.72rem; color:var(--brand); font-weight:700;">🔍 View ${dets.length} Blocked Domains &amp; URLs ▾</summary>
                  <div style="margin-top:5px; max-height:170px; overflow-y:auto; background:var(--surface); border-radius:8px; border:1px solid var(--border);">${detList}</div>
                </details>
              ` : ''}
            </div>
          `}).join('');
          const pfHtml = g.pf.map(h => {
            const dets = h.details || [];
            const detList = dets.slice(0, 60).map(item => `
              <div style="padding:6px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:flex-start; gap:6px; font-size:0.73rem;">
                <div style="min-width:0; flex:1;">
                  <div style="font-weight:700; font-family:monospace;">${esc(item.target)}</div>
                  ${item.resolved_host ? `<div style="color:var(--muted);">Host: <strong>${esc(item.resolved_host)}</strong></div>` : ''}
                  ${safeHttpUrl(item.url) ? `<div><a href="${esc(safeHttpUrl(item.url))}" target="_blank" rel="noopener noreferrer" style="color:var(--brand); text-decoration:none;">🔗 ${esc(item.url)}</a></div>` : ''}
                </div>
                <div style="text-align:right; flex-shrink:0;">
                  <span class="tag" style="${item.packets > 0 ? 'background:var(--amber-soft); color:var(--amber);' : ''}">${esc(item.service)}</span>
                  ${item.packets > 0 ? `<div style="font-weight:800; color:var(--amber); margin-top:2px;">${item.packets} pkts</div>` : ''}
                </div>
              </div>
            `).join('');
            return `
            <div style="padding:6px 0; border-bottom:1px dashed var(--border);">
              <div style="display:flex; justify-content:space-between; gap:8px;">
                <div style="min-width:0; flex:1;">
                  <span class="tag" style="background:var(--red-soft); color:var(--red);">🔥 pf Firewall</span>
                  <div style="font-size:0.74rem; color:var(--muted); margin-top:3px; word-break:break-word;">${esc(h.rule)}</div>
                </div>
                <div style="text-align:right; flex-shrink:0;">
                  <div style="font-weight:800; color:${h.packets > 0 ? 'var(--amber)' : 'var(--muted)'};">${h.packets} pkts</div>
                  <div style="font-size:0.71rem; color:var(--muted);">${((h.bytes || 0) / 1024.0).toFixed(1)} KB</div>
                </div>
              </div>
              ${dets.length > 0 ? `
                <details style="margin-top:5px;">
                  <summary style="cursor:pointer; font-size:0.72rem; color:var(--brand); font-weight:700;">🔍 View ${dets.length} Blocked Destination IPs, Hostnames &amp; URLs ▾</summary>
                  <div style="margin-top:5px; max-height:180px; overflow-y:auto; background:var(--surface); border-radius:8px; border:1px solid var(--border);">${detList}</div>
                </details>
              ` : ''}
            </div>
          `}).join('');
          return `
            <details style="background:var(--surface-alt); border:1px solid var(--border); border-radius:12px; padding:10px 12px; margin-bottom:8px;">
              <summary style="cursor:pointer; font-weight:800; display:flex; justify-content:space-between; align-items:center; gap:8px; list-style:none;">
                <span style="min-width:0; overflow:hidden; text-overflow:ellipsis;">📱 ${esc(g.hostname)} <span class="tag">${esc(g.profile)}</span></span>
                <span style="flex-shrink:0; font-size:0.75rem; color:${g.pkts > 0 ? 'var(--amber)' : 'var(--brand)'};">${g.pkts} pkts (${kb}) ▾</span>
              </summary>
              <div style="margin-top:8px; padding-top:8px; border-top:1px solid var(--border);">
                ${suriHtml}
                ${dnsHtml}
                ${pfHtml}
              </div>
            </details>
          `;
        }).join('');
      }

      const suspCard = document.getElementById('mob-suspicious-card');
      const suspEl = document.getElementById('mob-suspicious-list');
      const rawSusp = act.suspicious_domains || [];
      const suspList = (activityProfileFilter === 'all') ? rawSusp : rawSusp.filter(s => s.profile === activityProfileFilter);
      if (suspCard && suspEl) {
        if (suspList.length === 0) {
          suspCard.classList.add('hidden');
        } else {
          suspCard.classList.remove('hidden');
          suspEl.innerHTML = suspList.slice(0, 15).map(s => {
            const isBlocked = s.action === 'auto_blocked';
            return `
              <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; padding:8px 0; border-bottom:1px solid var(--border);">
                <div style="min-width:0;">
                  <div style="font-weight:800; word-break:break-all;">${esc(s.domain)} <span class="tag" style="${isBlocked ? 'background:rgba(239,68,68,0.16); color:var(--red);' : 'background:rgba(245,158,11,0.16); color:var(--amber);'}">${isBlocked ? 'Auto-Blocked' : 'Flagged'}</span></div>
                  <div style="font-size:0.72rem; color:var(--muted); margin-top:2px;">👤 ${esc(s.profile)} • ${esc(s.device || '')} • ${esc(s.category)} • ${esc(s.timestamp || '')}</div>
                </div>
                <div style="display:flex; gap:5px; flex-shrink:0;">
                  ${!isBlocked ? `<button type="button" class="btn btn-sm btn-danger js-mob-block-domain" style="padding:4px 8px; font-size:0.72rem;" data-profile="${esc(s.profile)}" data-domain="${esc(s.domain)}">🚫 Block</button>` : ''}
                  <button type="button" class="btn btn-sm btn-ghost js-mob-allow-domain" style="padding:4px 8px; font-size:0.72rem;" data-profile="${esc(s.profile)}" data-domain="${esc(s.domain)}">✓ Allow</button>
                </div>
              </div>
            `;
          }).join('');
        }
      }

      const evList = document.getElementById('events-list');
      const rawEvents = act.events || [];
      const events = (activityProfileFilter === 'all') ? rawEvents : rawEvents.filter(ev => ev.profile === activityProfileFilter);
      if (events.length === 0) {
        evList.innerHTML = `<div style="color:var(--muted);">No activity events logged yet.</div>`;
      } else {
        evList.innerHTML = events.slice(0, 25).map(ev => `
          <div style="padding:8px 0; border-bottom:1px solid var(--border);">
            <div><strong>${esc(ev.profile)}</strong> • <span style="color:var(--brand); font-weight:700;">${esc(ev.type)}</span></div>
            <div style="color:var(--muted); font-size:0.76rem; margin-top:2px;">${esc(ev.timestamp)} — ${esc(ev.detail)}</div>
          </div>
        `).join('');
      }
    }

    async function allowDomainFromMob(profileName, domain) {
      await runWithProgress('Allowlisting Domain...', `Adding ${domain} to ${profileName}'s Always Allowed list...`, 'Domain Allowed', async () => {
        await apiCall('allow_domain', { profile: profileName, domain });
        await loadBootstrap(false);
      });
    }

    async function blockDomainFromMob(profileName, domain) {
      await runWithProgress('Blocking Domain...', `Adding ${domain} to ${profileName}'s Custom Blocked list...`, 'Domain Blocked', async () => {
        await apiCall('block_domain', { profile: profileName, domain });
        await loadBootstrap(false);
      });
    }

    async function clearLogsAndCounters() {
      await runWithProgress('Resetting Counters...', 'Zeroing firewall counters & clearing activity history...', 'Counters & Logs Cleared', async () => {
        await apiCall('clear_logs');
        await loadBootstrap(false);
      });
    }

    async function saveGeneralSettings() {
      await runWithProgress('Updating Engine Settings...', 'Applying router protection & DNS policies...', 'Settings Updated', async () => {
        await apiCall('save_general', {
          global_safesearch: document.getElementById('cfg-safesearch').checked ? 1 : 0,
          redirect_dns: document.getElementById('cfg-redirect-dns').checked ? 1 : 0,
          block_private_relay: document.getElementById('cfg-private-relay').checked ? 1 : 0,
          block_ipv6: document.getElementById('cfg-block-ipv6').checked ? 1 : 0,
          suricata_l7_enabled: document.getElementById('cfg-suricata-l7').checked ? 1 : 0,
          suricata_mode: document.getElementById('cfg-suricata-mode')?.value || 'ids',
          quarantine_randomized_macs: document.getElementById('cfg-quarantine-macs')?.checked ? 1 : 0,
          quarantine_default_profile: document.getElementById('cfg-quarantine-profile')?.value || '',
          community_blocklists: document.getElementById('cfg-feeds').checked ? 1 : 0,
          plex_servers: document.getElementById('cfg-plex-servers')?.value.trim() || '',
          jellyfin_servers: document.getElementById('cfg-jellyfin-servers')?.value.trim() || ''
        });
        await loadBootstrap(false);
      });
    }

    async function changeParentPin() {
      const pin = document.getElementById('cfg-new-pin').value.trim();
      if (pin.length < 6) {
        alert('Passcode must be at least 6 characters.');
        return;
      }
      await runWithProgress('Updating Passcode...', 'Saving new Parent Passcode...', 'Passcode Updated', async () => {
        await apiCall('save_general', { mobile_pin: pin });
        document.getElementById('cfg-new-pin').value = '';
      });
    }

    async function loadRelayStatus() {
      try {
        const res = await apiCall('relay_status');
        if (!res || res.result !== 'ok') return;
        const cb = document.getElementById('cfg-remote-relay');
        const badge = document.getElementById('relay-conn-badge');
        const detail = document.getElementById('relay-status-detail');
        const listEl = document.getElementById('relay-paired-list');
        if (cb) cb.checked = !!res.enabled;
        if (badge) {
          if (!res.enabled) {
            badge.textContent = 'Off';
            badge.style.background = 'var(--surface-alt)';
            badge.style.color = 'var(--muted)';
          } else if (res.connected) {
            badge.textContent = '● Connected';
            badge.style.background = 'var(--green-soft)';
            badge.style.color = 'var(--green)';
          } else {
            badge.textContent = '● Connecting…';
            badge.style.background = 'var(--amber-soft)';
            badge.style.color = 'var(--amber)';
          }
        }
        if (detail) {
          detail.textContent = res.enabled
            ? (res.connected ? ('Encrypted relay active • Router ' + String(res.router_id || '').slice(0, 8)) : (res.last_error || 'Connecting to relay…'))
            : 'Local LAN only';
        }
        if (listEl) {
          const phones = Array.isArray(res.paired_phones) ? res.paired_phones : [];
          if (!phones.length) {
            listEl.innerHTML = '<div style="font-size:0.74rem; color:var(--muted);">No mobile apps paired yet.</div>';
          } else {
            listEl.innerHTML = phones.map(p => `
              <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; padding:7px 0; border-top:1px solid var(--border); font-size:0.8rem;">
                <div>
                  <div style="font-weight:700;">📱 ${esc(p.label || 'Parent Phone')}</div>
                  <div style="font-size:0.7rem; color:var(--muted);">${esc(p.platform || 'mobile')} • ID ${esc(String(p.phone_id || '').slice(0, 8))}</div>
                </div>
                <button type="button" class="btn btn-sm btn-ghost" style="color:var(--red);" onclick="revokePairedPhone('${esc(p.phone_id)}')">Revoke</button>
              </div>
            `).join('');
          }
        }
      } catch (e) {}
    }

    async function toggleRemoteRelay() {
      const cb = document.getElementById('cfg-remote-relay');
      const en = cb ? !!cb.checked : false;
      const res = await apiCall('relay_toggle', { enabled: en });
      if (res && res.result === 'ok') {
        showToast(en ? 'Remote Access enabled' : 'Remote Access disabled');
        setTimeout(loadRelayStatus, 1200);
      } else {
        showToast('Could not update Remote Access setting');
      }
    }

    function generateLocalQrSvg(text) {
      const bytes = [];
      for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        if (c < 128) bytes.push(c);
        else if (c < 2048) bytes.push(192 | (c >> 6), 128 | (c & 63));
        else bytes.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63));
      }
      const VERS = [
        [1, 26, 19, 7, 1, []],
        [2, 44, 34, 10, 1, [6, 18]],
        [3, 70, 55, 15, 1, [6, 22]],
        [4, 100, 80, 20, 1, [6, 26]],
        [5, 134, 108, 26, 1, [6, 30]],
        [6, 172, 136, 18, 2, [6, 34]],
        [7, 196, 156, 20, 2, [6, 22, 38]],
        [8, 242, 194, 24, 2, [6, 24, 42]],
        [9, 292, 232, 30, 2, [6, 26, 46]]
      ];
      let vInfo = VERS[VERS.length - 1];
      for (let vIdx = 0; vIdx < VERS.length; vIdx++) {
        if (bytes.length + 2 <= VERS[vIdx][2]) { vInfo = VERS[vIdx]; break; }
      }
      const ver = vInfo[0], dataCap = vInfo[2], ecLen = vInfo[3], numBlocks = vInfo[4], align = vInfo[5];
      const size = ver * 4 + 17;
      const bits = [];
      const pushBits = (val, len) => { for (let b = len - 1; b >= 0; b--) bits.push((val >> b) & 1); };
      pushBits(4, 4);
      pushBits(bytes.length, 8);
      for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
      const maxBits = dataCap * 8;
      pushBits(0, Math.min(4, maxBits - bits.length));
      while (bits.length % 8 !== 0) bits.push(0);
      const dataWords = [];
      for (let i = 0; i < bits.length; i += 8) {
        let w = 0;
        for (let b = 0; b < 8; b++) w = (w << 1) | bits[i + b];
        dataWords.push(w);
      }
      let padByte = 0xEC;
      while (dataWords.length < dataCap) { dataWords.push(padByte); padByte ^= (0xEC ^ 0x11); }
      const gfExp = new Array(512), gfLog = new Array(256);
      let x = 1;
      for (let i = 0; i < 255; i++) { gfExp[i] = x; gfLog[x] = i; x <<= 1; if (x & 256) x ^= 0x11D; }
      for (let i = 255; i < 512; i++) gfExp[i] = gfExp[i - 255];
      const gfMul = (a, b) => (a === 0 || b === 0) ? 0 : gfExp[gfLog[a] + gfLog[b]];
      let gen = [1];
      for (let i = 0; i < ecLen; i++) {
        const nextG = new Array(gen.length + 1).fill(0);
        for (let j = 0; j < gen.length; j++) { nextG[j] ^= gen[j]; nextG[j + 1] ^= gfMul(gen[j], gfExp[i]); }
        gen = nextG;
      }
      const shortBlockLen = Math.floor(dataCap / numBlocks), numLongBlocks = dataCap % numBlocks, numShortBlocks = numBlocks - numLongBlocks;
      const dataBlocks = [], ecBlocks = [];
      let offset = 0;
      for (let b = 0; b < numBlocks; b++) {
        const bLen = shortBlockLen + (b >= numShortBlocks ? 1 : 0);
        const blk = dataWords.slice(offset, offset + bLen);
        offset += bLen;
        dataBlocks.push(blk);
        const rem = new Array(ecLen).fill(0);
        for (let i = 0; i < blk.length; i++) {
          const factor = blk[i] ^ rem[0]; rem.shift(); rem.push(0);
          for (let j = 0; j < ecLen; j++) rem[j] ^= gfMul(gen[j + 1], factor);
        }
        ecBlocks.push(rem);
      }
      const finalWords = [], maxBlkLen = shortBlockLen + (numLongBlocks > 0 ? 1 : 0);
      for (let i = 0; i < maxBlkLen; i++) for (let b = 0; b < numBlocks; b++) if (i < dataBlocks[b].length) finalWords.push(dataBlocks[b][i]);
      for (let i = 0; i < ecLen; i++) for (let b = 0; b < numBlocks; b++) finalWords.push(ecBlocks[b][i]);
      const mat = [], isFunc = [];
      for (let r = 0; r < size; r++) { mat.push(new Array(size).fill(0)); isFunc.push(new Array(size).fill(false)); }
      const setFunc = (r, c, val) => { if (r >= 0 && r < size && c >= 0 && c < size) { mat[r][c] = val ? 1 : 0; isFunc[r][c] = true; } };
      const drawFinder = (row, col) => {
        for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
          const v = (dr >= 0 && dr <= 6 && (dc === 0 || dc === 6)) || (dc >= 0 && dc <= 6 && (dr === 0 || dr === 6)) || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
          setFunc(row + dr, col + dc, v);
        }
      };
      drawFinder(0, 0); drawFinder(0, size - 7); drawFinder(size - 7, 0);
      for (let i = 0; i < align.length; i++) for (let j = 0; j < align.length; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) continue;
        for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) setFunc(align[i] + dr, align[j] + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
      }
      for (let i = 8; i < size - 8; i++) { if (!isFunc[6][i]) setFunc(6, i, i % 2 === 0); if (!isFunc[i][6]) setFunc(i, 6, i % 2 === 0); }
      setFunc(size - 8, 8, true);
      for (let i = 0; i <= 8; i++) { if (i !== 6) { isFunc[8][i] = true; isFunc[i][8] = true; } if (i < 8) isFunc[8][size - 1 - i] = true; if (i < 7) isFunc[size - 1 - i][8] = true; }
      const VER_BITS = { 7: 0x07C94, 8: 0x085BC, 9: 0x09A99 };
      if (ver >= 7 && VER_BITS[ver]) {
        const vBits = VER_BITS[ver];
        for (let i = 0; i < 18; i++) {
          const vb = ((vBits >> i) & 1) === 1;
          const vr = Math.floor(i / 3), vc = size - 11 + (i % 3);
          setFunc(vr, vc, vb); setFunc(vc, vr, vb);
        }
      }
      let bitIdx = 0, totalBits = finalWords.length * 8, upward = true;
      for (let right = size - 1; right >= 1; right -= 2) {
        if (right === 6) right = 5;
        for (let vert = 0; vert < size; vert++) {
          const r = upward ? (size - 1 - vert) : vert;
          for (let j = 0; j < 2; j++) {
            const c = right - j;
            if (!isFunc[r][c]) {
              let bit = 0;
              if (bitIdx < totalBits) { bit = (finalWords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1; bitIdx++; }
              if ((r + c) % 2 === 0) bit ^= 1;
              mat[r][c] = bit;
            }
          }
        }
        upward = !upward;
      }
      const fmt = 0x77C4;
      const fCoords1 = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
      for (let i = 0; i < 15; i++) {
        const b = (fmt >> (14 - i)) & 1;
        mat[fCoords1[i][0]][fCoords1[i][1]] = b;
        if (i < 7) mat[size - 1 - i][8] = b; else mat[8][size - 15 + i] = b;
      }
      const rects = [];
      for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (mat[r][c]) rects.push('<rect x="' + (c + 2) + '" y="' + (r + 2) + '" width="1" height="1" fill="#0f172a"/>');
      const dim = size + 4;
      return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + dim + ' ' + dim + '" width="210" height="210" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#ffffff"/>' + rects.join('') + '</svg>';
    }

    async function generatePairingQr() {
      const res = await apiCall('create_pairing_qr', {});
      if (res && res.result === 'ok' && res.pairing) {
        const box = document.getElementById('relay-pairing-box');
        const ta = document.getElementById('relay-pairing-code');
        const qrEl = document.getElementById('relay-qr-svg');
        const uri = res.pairing.short_uri || ('kiddogate://pair?data=' + encodeURIComponent(btoa(JSON.stringify(res.pairing))));
        if (ta) ta.value = uri;
        if (qrEl) qrEl.innerHTML = generateLocalQrSvg(uri);
        if (box) box.classList.remove('hidden');
        showToast('90-second pairing QR ready');
      } else {
        showToast((res && res.message) || 'Failed to create pairing QR');
      }
    }

    async function copyPairingCode() {
      const ta = document.getElementById('relay-pairing-code');
      if (!ta || !ta.value) return;
      try {
        await navigator.clipboard.writeText(ta.value);
        showToast('Pairing code copied!');
      } catch (e) {
        ta.select();
        document.execCommand('copy');
        showToast('Pairing code copied!');
      }
    }

    async function revokePairedPhone(phoneId) {
      if (!confirm('Revoke remote access for this phone immediately?')) return;
      const res = await apiCall('revoke_paired_phone', { phone_id: phoneId });
      if (res && res.result === 'ok') {
        showToast('Phone revoked');
        loadRelayStatus();
      } else {
        showToast('Could not revoke phone');
      }
    }

    async function exportPolicyBackup() {
      await runWithProgress('Exporting Policy...', 'Packaging profiles, schedules, and rules...', 'Policy Backup Downloaded', async () => {
        const data = await apiCall('export_policy');
        if (!data || data.result !== 'ok') {
          throw new Error((data && data.message) || 'Export failed');
        }
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const dlUrl = URL.createObjectURL(blob);
        const a = document.createElement('a');
        const stamp = new Date().toISOString().slice(0, 10);
        a.href = dlUrl;
        a.download = `kiddogate-policy-${stamp}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(dlUrl), 1500);
      });
    }

    async function importPolicyBackup(inputEl) {
      const file = inputEl && inputEl.files && inputEl.files[0];
      if (!file) return;
      try {
        const text = await file.text();
        const parsed = JSON.parse(text);
        if (!parsed || !parsed.kiddogate_policy_backup) {
          alert('Selected file is not a valid KiddoGate policy backup JSON.');
          return;
        }
        const pCount = Array.isArray(parsed.profiles) ? parsed.profiles.length : 0;
        const sCount = Array.isArray(parsed.schedules) ? parsed.schedules.length : 0;
        if (!confirm(`Restore ${pCount} profile(s) and ${sCount} schedule(s) from "${file.name}"?\n\nExisting profiles with the same name will be updated; device assignments and your Parent PIN are preserved.`)) {
          return;
        }
        await runWithProgress('Restoring Policy...', 'Importing profiles, schedules, and protection rules...', 'Policy Restored', async () => {
          const res = await apiCall('import_policy', { policy: parsed });
          if (!res || res.result !== 'ok') {
            throw new Error((res && res.message) || 'Import failed');
          }
          await loadBootstrap(false);
        });
      } catch (err) {
        alert('Policy import failed: ' + (err && err.message ? err.message : err));
      } finally {
        inputEl.value = '';
      }
    }

    async function triggerFeedUpdate() {
      await runWithProgress('Updating Blocklist Feeds...', 'Downloading & indexing community category domain feeds into Unbound DNS...', 'Blocklist Feeds Updated', async () => {
        await apiCall('update_feeds');
        await loadBootstrap(false);
      });
    }

    async function triggerAsnUpdate() {
      await runWithProgress('Updating BGP ASNs...', 'Fetching latest Meta, TikTok, Roblox, Steam & Netflix IPv4 prefixes from RIPE...', 'BGP ASNs Updated', async () => {
        await apiCall('update_asn');
        await loadBootstrap(false);
      });
    }

    function closeSheet(id) {
      document.getElementById(id).classList.remove('open');
    }

    loadBootstrap(false);
    setInterval(() => {
      const anyModalOpen = document.querySelector('.modal-backdrop.open');
      if (!document.getElementById('view-main').classList.contains('hidden') && !anyModalOpen) {
        loadBootstrap(true);
      }
    }, 15000);
  </script>
</body>
</html>
