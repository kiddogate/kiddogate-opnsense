<?php
/**
 * Standalone Companion Mobile PWA API Bridge (/kiddogate/api.php)
 * Authenticates via QR Pairing Token (`X-KiddoGate-Token` / `token`) or Parent PIN (`X-KiddoGate-Pin` / `pin`)
 * without requiring the heavy OPNsense desktop session login, while using OPNsense's native Config & Backend classes.
 */

$isRelayBridge = (PHP_SAPI === 'cli' && getenv('KIDDOGATE_RELAY_BRIDGE') === '1');

if (!$isRelayBridge) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('Expires: 0');
    header('X-Frame-Options: SAMEORIGIN');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
}

// Restrict Companion App API strictly to private LAN / VPN / loopback addresses (never public WAN)
$remoteIpRaw = $isRelayBridge ? '127.0.0.1' : trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
if (strpos($remoteIpRaw, '%') !== false) {
    $remoteIpRaw = explode('%', $remoteIpRaw)[0];
}
// Normalize IPv4-mapped IPv6 addresses (::ffff:192.168.1.x -> 192.168.1.x) so IPv4 child-block & rate-limit match consistently
if (stripos($remoteIpRaw, '::ffff:') === 0) {
    $mappedV4 = substr($remoteIpRaw, 7);
    if (filter_var($mappedV4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
        $remoteIpRaw = $mappedV4;
    }
}
if (!$isRelayBridge && (!filter_var($remoteIpRaw, FILTER_VALIDATE_IP) ||
    filter_var($remoteIpRaw, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false)) {
    http_response_code(403);
    echo json_encode(['result' => 'forbidden', 'message' => 'Companion App API is restricted to local LAN addresses only.']);
    exit;
}

require_once '/usr/local/etc/inc/config.inc';

use OPNsense\Core\Config;
use OPNsense\Core\Backend;
use OPNsense\KiddoGate\KiddoGate;

$mdl = new KiddoGate();
$backend = new Backend();

$configuredPin = trim((string)$mdl->general->mobile_pin);
$configuredToken = trim((string)$mdl->general->mobile_token);
$needsSave = false;
if (empty($configuredToken)) {
    $configuredToken = bin2hex(random_bytes(16));
    $mdl->general->mobile_token = $configuredToken;
    $needsSave = true;
}
if (empty($configuredPin) || $configuredPin === '1234') {
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    $p1 = '';
    $p2 = '';
    for ($i = 0; $i < 5; $i++) {
        $p1 .= $alphabet[random_int(0, strlen($alphabet) - 1)];
        $p2 .= $alphabet[random_int(0, strlen($alphabet) - 1)];
    }
    $configuredPin = $p1 . '-' . $p2;
    $mdl->general->mobile_pin = $configuredPin;
    $needsSave = true;
}
if ($needsSave) {
    $mdl->serializeToConfig();
    Config::getInstance()->save();
}

// Parse JSON body if POST (or stdin if invoked by E2EE relay CLI bridge) with 256 KB size cap
$maxBodyBytes = 262144;
$rawBody = $isRelayBridge
    ? stream_get_contents(STDIN, $maxBodyBytes + 1)
    : file_get_contents('php://input', false, null, 0, $maxBodyBytes + 1);
if (is_string($rawBody) && strlen($rawBody) > $maxBodyBytes) {
    http_response_code(413);
    echo json_encode(['result' => 'payload_too_large', 'message' => 'Request body exceeds 256 KB limit.']);
    exit;
}
$jsonBody = json_decode((string)$rawBody, true);
if (!is_array($jsonBody)) {
    $jsonBody = [];
}

if ($isRelayBridge) {
    $action = (string)($jsonBody['action'] ?? 'bootstrap_lite');
    if (isset($jsonBody['params']) && is_array($jsonBody['params'])) {
        $jsonBody = $jsonBody['params'];
    }
} else {
    $action = $_GET['action'] ?? ($jsonBody['action'] ?? 'bootstrap');
}
$headerOrBodyToken = trim($_SERVER['HTTP_X_KIDDOGATE_TOKEN'] ?? ($jsonBody['token'] ?? ''));
// Never accept ?token= in URL query strings (prevents leaking token into server access logs & browser history)
$clientToken = $headerOrBodyToken !== '' ? $headerOrBodyToken : trim($_COOKIE['kg_auth_token'] ?? '');
$clientPin = trim(
    $_SERVER['HTTP_X_KIDDOGATE_PIN']
    ?? ($jsonBody['pin'] ?? '')
);
$cookieOpts = [
    'expires' => time() + (365 * 86400),
    'path' => '/kiddogate/',
    'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
    'httponly' => true,
    'samesite' => 'Strict'
];

// Block restricted/managed child devices from accessing the Parent Companion API at all (even before auth).
// Also block IPv6 link-local/ULA clients if their NDP MAC matches a restricted child device.
$restrictedProfileUuids = [];
$scheduledProfileUuids = [];
foreach ($mdl->schedules->schedule->iterateItems() as $sNode) {
    if ((string)$sNode->enabled === '1' && trim((string)$sNode->profile) !== '') {
        $scheduledProfileUuids[trim((string)$sNode->profile)] = true;
    }
}
foreach ($mdl->profiles->profile->iterateItems() as $pUid => $pNode) {
    if ((string)$pNode->enabled !== '1') {
        continue;
    }
    $hasRestrictions = (
        (string)$pNode->paused === '1' ||
        (string)$pNode->homework_mode === '1' ||
        (int)((string)$pNode->daily_quota_minutes) > 0 ||
        (int)((string)$pNode->weekend_quota_minutes) > 0 ||
        trim((string)$pNode->app_quotas) !== '' ||
        trim((string)$pNode->blocked_services) !== '' ||
        trim((string)$pNode->blocked_categories) !== '' ||
        trim((string)$pNode->custom_blocked_domains) !== '' ||
        isset($scheduledProfileUuids[$pUid])
    );
    if ($hasRestrictions) {
        $restrictedProfileUuids[$pUid] = (string)$pNode->name;
    }
}
$clientV6Mac = '';
if (strpos($remoteIpRaw, ':') !== false && $remoteIpRaw !== '::1') {
    $ndpOut = @shell_exec('/usr/sbin/ndp -an 2>/dev/null');
    if (is_string($ndpOut)) {
        foreach (explode("\n", $ndpOut) as $ndpLine) {
            if (stripos($ndpLine, $remoteIpRaw) !== false && preg_match('/([0-9a-f]{2}(?::[0-9a-f]{2}){5})/i', $ndpLine, $mMac)) {
                $clientV6Mac = strtolower($mMac[1]);
                break;
            }
        }
    }
}
foreach ($mdl->devices->device->iterateItems() as $dNode) {
    if ((string)$dNode->enabled !== '1') {
        continue;
    }
    $dIp = trim((string)$dNode->ip_address);
    $dProf = trim((string)$dNode->profile);
    $dMac = strtolower(trim((string)$dNode->mac_address));
    $dHist = array_map('strtolower', parseCsvList($dNode->mac_history));
    $matchedChild = ($dIp !== '' && $dIp === $remoteIpRaw) ||
                    ($clientV6Mac !== '' && ($clientV6Mac === $dMac || in_array($clientV6Mac, $dHist, true)));
    if ($matchedChild && isset($restrictedProfileUuids[$dProf])) {
        http_response_code(403);
        echo json_encode([
            'result' => 'forbidden',
            'message' => 'Managed child devices are not permitted to access the KiddoGate Parent App.'
        ]);
        exit;
    }
}

function pcLogSecurityAlert($ip, $msg) {
    $stPath = '/var/db/kiddogate_state.json';
    $lockPath = $stPath . '.lock';
    if (!file_exists($stPath)) {
        return;
    }
    $lfp = @fopen($lockPath, 'c');
    if (!$lfp) {
        return;
    }
    if (@flock($lfp, LOCK_EX)) {
        $raw = @file_get_contents($stPath);
        // IMPORTANT: Decode as PHP objects (not associative arrays) so empty JSON objects `{}`
        // are preserved as `{}` instead of being corrupted into JSON arrays `[]`.
        $st = ($raw !== false) ? json_decode((string)$raw, false) : null;
        if (is_object($st)) {
            $ev = (isset($st->activity_events) && is_array($st->activity_events)) ? $st->activity_events : [];
            array_unshift($ev, (object)[
                'timestamp' => date('Y-m-d H:i:s'),
                'profile' => 'Security',
                'type' => '⚠️ Failed Parent Sign-In',
                'detail' => $msg . ' (Source IP: ' . $ip . ')'
            ]);
            $st->activity_events = array_slice($ev, 0, 150);
            $encoded = json_encode($st, JSON_PRETTY_PRINT);
            if ($encoded !== false) {
                $tmpPath = $stPath . '.php.tmp.' . getmypid();
                if (@file_put_contents($tmpPath, $encoded, LOCK_EX) !== false) {
                    @chmod($tmpPath, 0600);
                    @rename($tmpPath, $stPath);
                } else {
                    @unlink($tmpPath);
                }
            }
        }
        @flock($lfp, LOCK_UN);
    }
    @fclose($lfp);

    // Rate-limited encrypted push alert for Failed Parent Sign-In (once per 5 min)
    $rlFile = '/tmp/kg_signin_push.ts';
    $now = time();
    $lastPush = file_exists($rlFile) ? (int)trim((string)@file_get_contents($rlFile)) : 0;
    if ($now - $lastPush >= 300) {
        @file_put_contents($rlFile, (string)$now);
        try {
            $b = new Backend();
            $b->configdpRun('kiddogate notify', ['Failed Parent Sign-In', $msg . ' (IP: ' . $ip . ')'], true);
        } catch (\Throwable $e) {
            // ignore push failure
        }
    }
}

// Server-side sign-out endpoint (clears HttpOnly cookie cleanly)
if ($action === 'logout') {
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        http_response_code(405);
        echo json_encode(['result' => 'method_not_allowed']);
        exit;
    }
    $expiredOpts = $cookieOpts;
    $expiredOpts['expires'] = time() - 3600;
    setcookie('kg_auth_token', '', $expiredOpts);
    echo json_encode(['result' => 'ok']);
    exit;
}

// Per-IP + Global LAN progressive PIN brute-force rate limiter in private 0700 directory with flock()
$rlDir = '/var/db/kiddogate_rl';
if (!is_dir($rlDir)) {
    @mkdir($rlDir, 0700, true);
}
@chmod($rlDir, 0700);
$packedIp = @inet_pton($remoteIpRaw);
$ipHash = hash('sha256', $packedIp !== false ? $packedIp : $remoteIpRaw);
$rlFile = $rlDir . '/ip_' . substr($ipHash, 0, 32) . '.json';
$rlGlobalFile = $rlDir . '/global.json';

function pcWithLockedJson($path, array $defaults, callable $fn) {
    $fp = @fopen($path, 'c+');
    if (!$fp) {
        return $fn($defaults);
    }
    @chmod($path, 0600);
    $res = null;
    if (@flock($fp, LOCK_EX)) {
        $raw = stream_get_contents($fp);
        $data = json_decode((string)$raw, true);
        $state = is_array($data) ? array_merge($defaults, $data) : $defaults;
        $res = $fn($state);
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, json_encode($state));
        fflush($fp);
        @flock($fp, LOCK_UN);
    }
    @fclose($fp);
    return $res;
}

// Allow PIN login handshake (ONLY place where mobile_pin is accepted — enforces rate limiting!)
if ($action === 'auth') {
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        http_response_code(405);
        echo json_encode(['result' => 'method_not_allowed', 'message' => 'POST required']);
        exit;
    }
    $nowTs = time();
    $ipWait = pcWithLockedJson($rlFile, ['fails' => 0, 'total_fails' => 0, 'lock_until' => 0], function (&$r) use ($nowTs) {
        return ((int)$r['lock_until'] > $nowTs) ? ((int)$r['lock_until'] - $nowTs) : 0;
    });
    if ($ipWait > 0) {
        http_response_code(429);
        echo json_encode(['result' => 'rate_limited', 'message' => "Too many failed attempts from this device. Try again in {$ipWait}s."]);
        exit;
    }

    if ((!empty($clientToken) && hash_equals($configuredToken, $clientToken)) ||
        (!empty($clientPin) && hash_equals($configuredPin, $clientPin))) {
        @unlink($rlFile);
        setcookie('kg_auth_token', $configuredToken, $cookieOpts);
        echo json_encode([
            'result' => 'ok',
            'token' => $configuredToken,
            'platform' => 'opnsense',
            'api_version' => '3.0'
        ]);
        exit;
    }

    pcWithLockedJson($rlFile, ['fails' => 0, 'total_fails' => 0, 'lock_until' => 0], function (&$r) use ($nowTs) {
        $r['fails'] = (int)$r['fails'] + 1;
        $r['total_fails'] = (int)$r['total_fails'] + 1;
        if ($r['fails'] >= 5) {
            $lockDur = ((int)$r['total_fails'] >= 15) ? 900 : (((int)$r['total_fails'] >= 10) ? 300 : 60);
            $r['lock_until'] = $nowTs + $lockDur;
            $r['fails'] = 0;
        }
        return null;
    });

    // Track global failure velocity for security alerting WITHOUT locking out legitimate parent IPs (prevents LAN DoS)
    $triggeredGlobalAlert = pcWithLockedJson($rlGlobalFile, ['fails' => 0, 'window_start' => $nowTs], function (&$g) use ($nowTs) {
        if ($nowTs - (int)$g['window_start'] > 600) {
            $g = ['fails' => 0, 'window_start' => $nowTs];
        }
        $g['fails'] = (int)$g['fails'] + 1;
        if ($g['fails'] >= 15) {
            $g['fails'] = 0;
            $g['window_start'] = $nowTs;
            return true;
        }
        return false;
    });
    pcLogSecurityAlert(
        $remoteIpRaw,
        $triggeredGlobalAlert
            ? 'High-velocity failed passcode attempts detected across LAN (15+ in 10 min)'
            : 'Invalid Parent Passcode or Pairing Token attempt'
    );

    http_response_code(401);
    echo json_encode(['result' => 'unauthorized', 'message' => 'Invalid Parent Passcode or Pairing Token']);
    exit;
}

// Helper: invoke kiddogate/relay.py safely via proc_open (zero shell interpolation)
function pcRunRelayCli(array $args, ?string $stdinJson = null): array
{
    $cmd = array_merge(['/usr/local/bin/python3', '/usr/local/opnsense/scripts/OPNsense/KiddoGate/kiddogate/relay.py'], $args);
    $spec = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $proc = @proc_open($cmd, $spec, $pipes);
    if (!is_resource($proc)) {
        return ['result' => 'error', 'message' => 'Failed to start relay CLI'];
    }
    if ($stdinJson !== null) {
        fwrite($pipes[0], $stdinJson);
    }
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    proc_close($proc);
    $decoded = json_decode(trim((string)$out), true);
    if (!is_array($decoded)) {
        return ['result' => 'error', 'message' => trim((string)$err) ?: 'Invalid relay CLI output'];
    }
    return $decoded;
}

// LAN-only Native App QR Pairing Completion (authenticated by single-use 256-bit 90s pairing_nonce)
if (!$isRelayBridge && $action === 'complete_pairing') {
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        http_response_code(405);
        echo json_encode(['result' => 'method_not_allowed']);
        exit;
    }
    $relayUrl = trim((string)$mdl->general->remote_relay_url) ?: 'wss://relay.kiddogate.com/v1/router/ws';
    $res = pcRunRelayCli(['--complete-pairing', '--relay-url', $relayUrl], json_encode($jsonBody));
    if (($res['result'] ?? '') === 'ok') {
        $res['lan_token'] = $configuredToken;
        echo json_encode($res);
    } else {
        http_response_code(401);
        echo json_encode($res);
    }
    exit;
}

// Verify authentication for all other actions (TOKEN ONLY — PIN is never accepted outside rate-limited `auth`!)
$isAuthed = $isRelayBridge || (!empty($clientToken) && hash_equals($configuredToken, $clientToken));

if (!$isAuthed) {
    http_response_code(401);
    echo json_encode(['result' => 'unauthorized', 'message' => 'Authentication required']);
    exit;
}

// Enforce POST + explicit header/body token on all state-changing actions to prevent cross-site CSRF
$readOnlyActions = ['bootstrap', 'bootstrap_lite', 'status', 'discover_devices', 'export_policy', 'relay_status'];
if (!$isRelayBridge && !in_array($action, $readOnlyActions, true)) {
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST' || empty($headerOrBodyToken) || !hash_equals($configuredToken, $headerOrBodyToken)) {
        http_response_code(403);
        echo json_encode(['result' => 'forbidden', 'message' => 'POST with X-KiddoGate-Token header required']);
        exit;
    }
}

// Refresh 1-year cookie on every authenticated call so iOS Home Screen PWA & Safari share the token seamlessly
if (!$isRelayBridge) {
    setcookie('kg_auth_token', $configuredToken, $cookieOpts);
}

function parseCsvList($str)
{
    $str = trim((string)$str);
    if ($str === '') {
        return [];
    }
    return array_values(array_filter(array_map('trim', explode(',', $str))));
}

function pcValidUuid($v) { return (bool)preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', (string)$v); }
function pcValidMac($v) { return (bool)preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', (string)$v); }
function pcValidIpv4($v) { return filter_var((string)$v, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false; }
function pcValidApp($v) { return (bool)preg_match('/^[a-z0-9_-]{1,64}$/i', (string)$v); }
function pcValidDomain($v) { return (bool)preg_match('/^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$/i', (string)$v); }
function pcIsRandomizedMac($mac) {
    $m = strtolower(trim((string)$mac));
    if (strlen($m) < 2) return false;
    $clean = str_replace([':', '-'], '', $m);
    if (in_array(substr($clean, 0, 6), ['bc2411', '000c29', '005056', '080027', '525400', '00155d'], true)) return false;
    return in_array($clean[1] ?? '', ['2', '6', 'a', 'e'], true);
}

switch ($action) {
    case 'bootstrap_lite':
    case 'bootstrap':
        // Return live status, profiles config, devices, schedules, feeds, services, general settings (+ activity logs on full bootstrap)
        $liveRaw = $backend->configdRun('kiddogate live_status');
        $liveParsed = json_decode((string)$liveRaw, true);
        $liveData = is_array($liveParsed)
            ? $liveParsed
            : ['status' => 'error', 'error' => 'live_status_failed', 'profiles' => []];

        $isLite = ($action === 'bootstrap_lite') || (!empty($_GET['lite']) && $_GET['lite'] === '1');
        $actData = null;
        if (!$isLite) {
            $actRaw = $backend->configdRun('kiddogate activity_logs');
            $actData = json_decode($actRaw, true) ?: ['events' => [], 'history' => [], 'dates' => []];
        }

        $profilesConfig = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $p) {
            $profilesConfig[$uuid] = [
                'uuid' => $uuid,
                'enabled' => (string)$p->enabled,
                'name' => (string)$p->name,
                'paused' => (string)$p->paused,
                'paused_until' => (string)$p->paused_until,
                'homework_mode' => (string)$p->homework_mode,
                'homework_until' => (string)$p->homework_until,
                'daily_quota_minutes' => (int)((string)$p->daily_quota_minutes),
                'weekend_quota_minutes' => (int)((string)$p->weekend_quota_minutes),
                'app_quotas' => (string)$p->app_quotas,
                'safesearch' => (string)$p->safesearch,
                'block_private_relay' => (string)$p->block_private_relay,
                'blocked_categories' => parseCsvList($p->blocked_categories),
                'blocked_services' => parseCsvList($p->blocked_services),
                'custom_blocked_domains' => parseCsvList($p->custom_blocked_domains),
                'custom_allowed_domains' => parseCsvList($p->custom_allowed_domains),
                'description' => (string)$p->description
            ];
        }

        $devicesList = [];
        foreach ($mdl->devices->device->iterateItems() as $uuid => $d) {
            $pUuid = (string)$d->profile;
            $macStr = strtolower(trim((string)$d->mac_address));
            $secondChar = strlen($macStr) >= 2 ? $macStr[1] : '';
            $isRand = in_array($secondChar, ['2', '6', 'a', 'e'], true) && !in_array(substr(str_replace(':', '', $macStr), 0, 6), ['bc2411', '000c29', '005056', '080027', '525400', '00155d'], true);
            $devicesList[] = [
                'uuid' => $uuid,
                'enabled' => (string)$d->enabled,
                'paused' => (string)$d->paused ?: '0',
                'name' => (string)$d->name,
                'profile_uuid' => $pUuid,
                'profile_name' => $profilesConfig[$pUuid]['name'] ?? 'Unassigned',
                'ip_address' => (string)$d->ip_address,
                'mac_address' => $macStr,
                'tracked_hostname' => (string)$d->tracked_hostname,
                'mac_history' => parseCsvList($d->mac_history),
                'auto_track_mac' => (string)$d->auto_track_mac,
                'is_randomized' => $isRand,
                'dhcp_reservation' => (string)$d->dhcp_reservation,
                'count_screen_time' => ((string)$d->count_screen_time !== '') ? (string)$d->count_screen_time : '1',
                'description' => (string)$d->description
            ];
        }

        $schedulesList = [];
        foreach ($mdl->schedules->schedule->iterateItems() as $uuid => $s) {
            $pUuid = (string)$s->profile;
            $schedulesList[] = [
                'uuid' => $uuid,
                'enabled' => (string)$s->enabled,
                'name' => (string)$s->name,
                'profile_uuid' => $pUuid,
                'profile_name' => $profilesConfig[$pUuid]['name'] ?? 'Unassigned',
                'mode' => (string)$s->mode,
                'days' => parseCsvList($s->days),
                'start_time' => (string)$s->start_time,
                'end_time' => (string)$s->end_time,
                'start_date' => (string)$s->start_date,
                'end_date' => (string)$s->end_date,
                'description' => (string)$s->description
            ];
        }

        $feedsList = [];
        foreach ($mdl->feeds->feed->iterateItems() as $uuid => $f) {
            $feedsList[] = [
                'uuid' => $uuid,
                'enabled' => (string)$f->enabled,
                'name' => (string)$f->name,
                'category' => (string)$f->category,
                'url' => (string)$f->url,
                'description' => (string)$f->description
            ];
        }

        $generalCfg = [
            'enabled' => (string)$mdl->general->enabled,
            'check_interval' => (int)((string)$mdl->general->check_interval ?: 30),
            'global_safesearch' => (string)$mdl->general->global_safesearch,
            'youtube_restricted' => (string)$mdl->general->youtube_restricted,
            'block_doh' => (string)$mdl->general->block_doh,
            'redirect_dns' => (string)$mdl->general->redirect_dns,
            'block_private_relay' => (string)$mdl->general->block_private_relay,
            'block_ipv6' => (string)$mdl->general->block_ipv6 !== '' ? (string)$mdl->general->block_ipv6 : '1',
            'suricata_l7_enabled' => (string)$mdl->general->suricata_l7_enabled !== '' ? (string)$mdl->general->suricata_l7_enabled : '1',
            'suricata_mode' => in_array((string)$mdl->general->suricata_mode, ['ids', 'ips'], true) ? (string)$mdl->general->suricata_mode : 'ids',
            'suricata_alert_webhook' => (string)$mdl->general->suricata_alert_webhook !== '' ? (string)$mdl->general->suricata_alert_webhook : '1',
            'behavioral_alerts' => (string)$mdl->general->behavioral_alerts !== '' ? (string)$mdl->general->behavioral_alerts : '1',
            'auto_asn_update' => (string)$mdl->general->auto_asn_update,
            'community_blocklists' => (string)$mdl->general->community_blocklists,
            'webhook_url' => (string)$mdl->general->webhook_url,
            'quarantine_randomized_macs' => (string)$mdl->general->quarantine_randomized_macs,
            'quarantine_default_profile' => (string)$mdl->general->quarantine_default_profile,
            'kill_states_on_block' => (string)$mdl->general->kill_states_on_block,
            'log_blocks' => (string)$mdl->general->log_blocks,
            'kids_portal_enabled' => (string)$mdl->general->kids_portal_enabled !== '' ? (string)$mdl->general->kids_portal_enabled : '1',
            'kids_portal_tls_mode' => in_array((string)$mdl->general->kids_portal_tls_mode, ['http', 'self_signed', 'custom_cert'], true) ? (string)$mdl->general->kids_portal_tls_mode : 'http',
            'kids_portal_certref' => (string)$mdl->general->kids_portal_certref,
            'plex_servers' => (string)$mdl->general->plex_servers,
            'jellyfin_servers' => (string)$mdl->general->jellyfin_servers
        ];

        echo json_encode([
            'result' => 'ok',
            'platform' => 'opnsense',
            'api_version' => '2.9',
            'live' => $liveData,
            'profiles_config' => array_values($profilesConfig),
            'devices' => $devicesList,
            'schedules' => $schedulesList,
            'feeds' => $feedsList,
            'general' => $generalCfg,
            'activity' => $actData
        ]);
        break;

    case 'pause':
        $uuid = trim($jsonBody['uuid'] ?? '');
        $paused = (int)($jsonBody['paused'] ?? 0);
        $duration = (int)($jsonBody['duration_minutes'] ?? 0);
        $node = $mdl->getNodeByReference('profiles.profile.' . $uuid);
        if ($node !== null) {
            $node->paused = $paused ? '1' : '0';
            $node->paused_until = ($paused && $duration > 0) ? date('Y-m-d H:i:s', time() + ($duration * 60)) : '';
            $mdl->serializeToConfig();
            Config::getInstance()->save();
            $backend->configdRun('kiddogate sync', true);
            echo json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'homework':
        $uuid = trim($jsonBody['uuid'] ?? '');
        $hw = (int)($jsonBody['homework_mode'] ?? 0);
        $duration = (int)($jsonBody['duration_minutes'] ?? 0);
        $node = $mdl->getNodeByReference('profiles.profile.' . $uuid);
        if ($node !== null) {
            $node->homework_mode = $hw ? '1' : '0';
            $node->homework_until = ($hw && $duration > 0) ? date('Y-m-d H:i:s', time() + ($duration * 60)) : '';
            $mdl->serializeToConfig();
            Config::getInstance()->save();
            $backend->configdRun('kiddogate sync', true);
            echo json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'quota':
        $uuid = trim($jsonBody['uuid'] ?? '');
        $reset = !empty($jsonBody['reset']) ? '1' : '0';
        $bonus = (string)max(-1440, min(1440, (int)($jsonBody['bonus_minutes'] ?? 0)));
        if (pcValidUuid($uuid)) {
            $backend->configdpRun('kiddogate adjust_quota', [$uuid, $reset, $bonus]);
            echo json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'save_profile_policy':
        // Toggle apps, categories, quotas, SafeSearch, Private Relay, or create/update a child profile from mobile app
        $uuid = trim($jsonBody['uuid'] ?? '');
        if (empty($uuid)) {
            $node = $mdl->profiles->profile->Add();
            $uuid = $node->getAttributes()['uuid'] ?? '';
            $node->enabled = '1';
        } else {
            $node = $mdl->getNodeByReference('profiles.profile.' . $uuid);
        }
        if ($node !== null) {
            if (isset($jsonBody['name'])) {
                $node->name = trim($jsonBody['name']);
            }
            if (isset($jsonBody['daily_quota_minutes'])) {
                $node->daily_quota_minutes = (string)max(0, min(1440, (int)$jsonBody['daily_quota_minutes']));
            }
            if (isset($jsonBody['weekend_quota_minutes'])) {
                $node->weekend_quota_minutes = (string)max(0, min(1440, (int)$jsonBody['weekend_quota_minutes']));
            }
            if (isset($jsonBody['app_quotas'])) {
                $cleanAq = [];
                foreach (explode(',', (string)$jsonBody['app_quotas']) as $aqPart) {
                    $aqPart = trim($aqPart);
                    if (preg_match('/^([a-z0-9_-]{1,32})=(\d{1,4})$/i', $aqPart, $mAq)) {
                        $mVal = max(1, min(1440, (int)$mAq[2]));
                        $cleanAq[] = strtolower($mAq[1]) . '=' . $mVal;
                    }
                }
                $node->app_quotas = implode(',', $cleanAq);
            }
            if (isset($jsonBody['safesearch'])) {
                $node->safesearch = $jsonBody['safesearch'] ? '1' : '0';
            }
            if (isset($jsonBody['block_private_relay'])) {
                $node->block_private_relay = $jsonBody['block_private_relay'] ? '1' : '0';
            }
            if (isset($jsonBody['blocked_services']) && is_array($jsonBody['blocked_services'])) {
                $allowedSvcs = [
                    'tiktok','youtube','instagram','snapchat','discord','roblox','fortnite','rockstar',
                    'steam','twitch','netflix','reddit','facebook','x','characterai','chatgpt',
                    'whatsapp','telegram','minecraft','playstation','xbox','nintendo','disneyplus',
                    'primevideo','hulu','max','spotify','pinterest','threads','plex','jellyfin'
                ];
                $cleanSvcs = [];
                foreach ($jsonBody['blocked_services'] as $rawSvc) {
                    $sv = strtolower(trim((string)$rawSvc));
                    if ($sv === 'twitter') {
                        $sv = 'x';
                    }
                    if (in_array($sv, $allowedSvcs, true) && !in_array($sv, $cleanSvcs, true)) {
                        $cleanSvcs[] = $sv;
                    }
                }
                $node->blocked_services = implode(',', $cleanSvcs);
            }
            if (isset($jsonBody['blocked_categories']) && is_array($jsonBody['blocked_categories'])) {
                $allowedCats = ['adult','gambling','dating','piracy','social','gaming','video','chat','ai','vpn'];
                $cleanCats = [];
                foreach ($jsonBody['blocked_categories'] as $rawCat) {
                    $cv = strtolower(trim((string)$rawCat));
                    if ($cv === 'ai_chatbots') {
                        $cv = 'ai';
                    } elseif ($cv === 'streaming') {
                        $cv = 'video';
                    }
                    if (in_array($cv, $allowedCats, true) && !in_array($cv, $cleanCats, true)) {
                        $cleanCats[] = $cv;
                    }
                }
                $node->blocked_categories = implode(',', $cleanCats);
            }
            if (isset($jsonBody['custom_blocked_domains']) && is_array($jsonBody['custom_blocked_domains'])) {
                $node->custom_blocked_domains = implode(',', array_filter(array_map('trim', $jsonBody['custom_blocked_domains'])));
            }
            if (isset($jsonBody['custom_allowed_domains']) && is_array($jsonBody['custom_allowed_domains'])) {
                $node->custom_allowed_domains = implode(',', array_filter(array_map('trim', $jsonBody['custom_allowed_domains'])));
            }
            $mdl->serializeToConfig();
            Config::getInstance()->save();
            $backend->configdRun('kiddogate sync', true);
            echo json_encode(['result' => 'ok', 'uuid' => $uuid]);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'discover_devices':
        $raw = $backend->configdRun('kiddogate discover_devices');
        $parsed = json_decode($raw, true);
        if (is_array($parsed)) {
            $parsed['caller_ip'] = $_SERVER['REMOTE_ADDR'] ?? '';
            echo json_encode($parsed);
        } else {
            echo json_encode(['devices' => [], 'caller_ip' => $_SERVER['REMOTE_ADDR'] ?? '']);
        }
        break;

    case 'assign_device':
        $name = trim($jsonBody['name'] ?? 'Child Device');
        $profileUuid = trim($jsonBody['profile_uuid'] ?? '');
        $ip = trim($jsonBody['ip_address'] ?? '');
        $mac = strtolower(trim($jsonBody['mac_address'] ?? ''));
        $rawHost = trim($jsonBody['raw_hostname'] ?? '');
        // Do not store generic model names (like "iPhone", "iPad", "Android", or inferred labels) as tracked_hostname
        if (preg_match('/^(iphone|ipad|ipod|android|galaxy|pixel|mobile|phone|device|samsung|apple|\s*$)/i', $rawHost) || strpos($rawHost, ' ') !== false) {
            $rawHost = '';
        }
        $reserve = (!empty($jsonBody['dhcp_reservation']) && !pcIsRandomizedMac($mac)) ? '1' : '0';
        if (!empty($profileUuid) && !empty($ip)) {
            // Deduplicate ONLY by exact MAC or exact IP (or non-generic unique tracked_hostname on the SAME profile)
            $existingNode = null;
            $duplicateUuids = [];
            foreach ($mdl->devices->device->iterateItems() as $dUuid => $dItem) {
                $dIp = trim((string)$dItem->ip_address);
                $dMac = strtolower(trim((string)$dItem->mac_address));
                $ipMatch = ($dIp !== '' && $dIp === $ip && ($mac === '' || $dMac === '' || $dMac === $mac));
                $macMatch = ($mac !== '' && $dMac !== '' && $dMac === $mac);
                if ($ipMatch || $macMatch) {
                    if ($existingNode === null) {
                        $existingNode = $dItem;
                    } else {
                        $duplicateUuids[] = $dUuid;
                    }
                }
            }
            foreach ($duplicateUuids as $dupUuid) {
                $mdl->devices->device->del($dupUuid);
            }

            $node = ($existingNode !== null) ? $existingNode : $mdl->devices->device->Add();
            $oldMac = strtolower(trim((string)$node->mac_address));
            $histList = parseCsvList($node->mac_history);
            if (!empty($oldMac) && $oldMac !== $mac && !in_array($oldMac, $histList, true)) {
                $histList[] = $oldMac;
            }
            if (!empty($mac) && !in_array($mac, $histList, true)) {
                $histList[] = $mac;
            }

            $node->enabled = '1';
            $node->name = $name;
            $node->profile = $profileUuid;
            $node->ip_address = $ip;
            $node->mac_address = $mac;
            $node->auto_track_mac = !empty($rawHost) ? '1' : '0';
            $node->tracked_hostname = $rawHost;
            $node->mac_history = implode(',', array_slice($histList, -15));
            $node->dhcp_reservation = $reserve;
            if (isset($jsonBody['count_screen_time'])) {
                $node->count_screen_time = $jsonBody['count_screen_time'] ? '1' : '0';
            }
            $mdl->serializeToConfig();
            Config::getInstance()->save();
            if ($reserve === '1' && pcValidMac($mac) && pcValidIpv4($ip)) {
                $safeDhcpName = ltrim(preg_replace('/[^a-zA-Z0-9-]/', '-', $name), '-') ?: 'device';
                $backend->configdpRun('kiddogate reserve_dhcp', [$ip, $mac, substr($safeDhcpName, 0, 48)]);
            }
            $backend->configdRun('kiddogate sync', true);
            echo json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'merge_device_mac':
        // Merge a newly rotated randomized MAC & IP into an existing child device record
        $targetUuid = trim($jsonBody['target_device_uuid'] ?? '');
        $newIp = trim($jsonBody['ip_address'] ?? '');
        $newMac = strtolower(trim($jsonBody['mac_address'] ?? ''));
        $rawHost = trim($jsonBody['raw_hostname'] ?? '');
        $node = $mdl->getNodeByReference('devices.device.' . $targetUuid);
        if ($node !== null && !empty($newIp)) {
            $oldMac = strtolower(trim((string)$node->mac_address));
            $histList = parseCsvList($node->mac_history);
            if (!empty($oldMac) && !in_array($oldMac, $histList, true)) {
                $histList[] = $oldMac;
            }
            if (!empty($newMac) && !in_array($newMac, $histList, true)) {
                $histList[] = $newMac;
            }
            $node->ip_address = $newIp;
            if (!empty($newMac)) {
                $node->mac_address = $newMac;
            }
            if (!empty($rawHost) && empty((string)$node->tracked_hostname)) {
                $node->tracked_hostname = $rawHost;
            }
            $node->auto_track_mac = '1';
            $node->mac_history = implode(',', array_slice($histList, -15));
            if (pcIsRandomizedMac($newMac)) {
                $node->dhcp_reservation = '0';
            }
            $mdl->serializeToConfig();
            Config::getInstance()->save();
            if ((string)$node->dhcp_reservation === '1' && pcValidMac($newMac) && !pcIsRandomizedMac($newMac) && pcValidIpv4($newIp)) {
                $safeDhcpName = ltrim(preg_replace('/[^a-zA-Z0-9-]/', '-', (string)$node->name), '-') ?: 'device';
                $backend->configdpRun('kiddogate reserve_dhcp', [$newIp, $newMac, substr($safeDhcpName, 0, 48)]);
            }
            $backend->configdRun('kiddogate sync', true);
            echo json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'delete_device':
        $uuid = trim($jsonBody['uuid'] ?? '');
        $removedMacs = [];
        if (!empty($uuid)) {
            $delNode = $mdl->getNodeByReference('devices.device.' . $uuid);
            if ($delNode !== null) {
                $m0 = strtolower(trim((string)$delNode->mac_address));
                if (pcValidMac($m0)) {
                    $removedMacs[] = $m0;
                }
                foreach (parseCsvList($delNode->mac_history) as $mh) {
                    $mhL = strtolower(trim($mh));
                    if (pcValidMac($mhL) && !in_array($mhL, $removedMacs, true)) {
                        $removedMacs[] = $mhL;
                    }
                }
            }
        }
        if (!empty($uuid) && $mdl->devices->device->del($uuid)) {
            $mdl->serializeToConfig();
            Config::getInstance()->save();
            // Return removed device's MAC(s) to the trusted LAN pool so it doesn't trigger a New Device alert or quarantine
            foreach ($removedMacs as $rmMac) {
                $backend->configdpRun('kiddogate trust_mac', [$rmMac]);
            }
            $backend->configdRun('kiddogate sync', true);
            echo json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'toggle_device':
        // Pause/Resume or Enable/Disable an individual device inside a child profile
        $uuid = trim($jsonBody['uuid'] ?? '');
        $node = $mdl->getNodeByReference('devices.device.' . $uuid);
        if ($node !== null) {
            if (isset($jsonBody['paused'])) {
                $node->paused = $jsonBody['paused'] ? '1' : '0';
            }
            if (isset($jsonBody['enabled'])) {
                $node->enabled = $jsonBody['enabled'] ? '1' : '0';
            }
            if (isset($jsonBody['count_screen_time'])) {
                $node->count_screen_time = $jsonBody['count_screen_time'] ? '1' : '0';
            }
            $mdl->serializeToConfig();
            Config::getInstance()->save();
            $backend->configdRun('kiddogate sync', true);
            echo json_encode([
                'result' => 'ok',
                'uuid' => $uuid,
                'enabled' => (string)$node->enabled,
                'paused' => (string)$node->paused,
                'count_screen_time' => ((string)$node->count_screen_time !== '') ? (string)$node->count_screen_time : '1'
            ]);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'relink_device':
        $devUuid = trim($jsonBody['dev_uuid'] ?? '');
        $newMac = strtolower(trim($jsonBody['mac_address'] ?? ''));
        $newIp = trim($jsonBody['ip_address'] ?? '');
        if (pcValidUuid($devUuid) && pcValidMac($newMac) && pcValidIpv4($newIp)) {
            $raw = $backend->configdpRun('kiddogate relink_device', [$devUuid, $newMac, $newIp]);
            $decoded = json_decode($raw, true);
            echo json_encode(is_array($decoded) ? $decoded : ['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'trust_mac':
        $mac = strtolower(trim($jsonBody['mac_address'] ?? ''));
        if ($mac === '__all__' || pcValidMac($mac)) {
            $raw = $backend->configdpRun('kiddogate trust_mac', [$mac]);
            $decoded = json_decode($raw, true);
            echo json_encode(is_array($decoded) ? $decoded : ['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'save_schedule':
        $uuid = trim($jsonBody['uuid'] ?? '');
        if (empty($uuid)) {
            $node = $mdl->schedules->schedule->Add();
            $node->enabled = '1';
        } else {
            $node = $mdl->getNodeByReference('schedules.schedule.' . $uuid);
        }
        if ($node !== null) {
            if (isset($jsonBody['enabled'])) {
                $node->enabled = $jsonBody['enabled'] ? '1' : '0';
            }
            if (isset($jsonBody['name'])) {
                $node->name = trim($jsonBody['name']);
            }
            if (isset($jsonBody['profile_uuid']) || isset($jsonBody['profile'])) {
                $node->profile = trim($jsonBody['profile_uuid'] ?? $jsonBody['profile'] ?? '');
            }
            if (isset($jsonBody['mode'])) {
                $node->mode = trim($jsonBody['mode']);
            }
            if (isset($jsonBody['days']) && is_array($jsonBody['days'])) {
                $node->days = implode(',', $jsonBody['days']);
            }
            if (isset($jsonBody['start_time'])) {
                $node->start_time = trim($jsonBody['start_time']);
            }
            if (isset($jsonBody['end_time'])) {
                $node->end_time = trim($jsonBody['end_time']);
            }
            if (array_key_exists('start_date', $jsonBody)) {
                $sd = trim((string)($jsonBody['start_date'] ?? ''));
                $node->start_date = preg_match('/^\d{4}-\d{2}-\d{2}$/', $sd) ? $sd : '';
            }
            if (array_key_exists('end_date', $jsonBody)) {
                $ed = trim((string)($jsonBody['end_date'] ?? ''));
                $node->end_date = preg_match('/^\d{4}-\d{2}-\d{2}$/', $ed) ? $ed : '';
            }
            $mdl->serializeToConfig();
            Config::getInstance()->save();
            $backend->configdRun('kiddogate sync', true);
            echo json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'delete_schedule':
        $uuid = trim($jsonBody['uuid'] ?? '');
        if (!empty($uuid) && $mdl->schedules->schedule->del($uuid)) {
            $mdl->serializeToConfig();
            Config::getInstance()->save();
            $backend->configdRun('kiddogate sync', true);
            echo json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'save_general':
        $wasQuarantineOn = ((string)$mdl->general->quarantine_randomized_macs === '1');
        foreach (['global_safesearch', 'block_doh', 'redirect_dns', 'block_private_relay', 'block_ipv6', 'suricata_l7_enabled', 'suricata_alert_webhook', 'behavioral_alerts', 'auto_asn_update', 'community_blocklists', 'quarantine_randomized_macs', 'kill_states_on_block', 'kids_portal_enabled'] as $boolKey) {
            if (isset($jsonBody[$boolKey])) {
                $v = $jsonBody[$boolKey];
                $mdl->general->$boolKey = ($v === true || $v === 1 || $v === '1') ? '1' : '0';
            }
        }
        if (isset($jsonBody['kids_portal_tls_mode'])) {
            $pm = strtolower(trim((string)$jsonBody['kids_portal_tls_mode']));
            if (in_array($pm, ['http', 'self_signed', 'custom_cert'], true)) {
                $mdl->general->kids_portal_tls_mode = $pm;
            }
        }
        if (isset($jsonBody['kids_portal_certref'])) {
            $mdl->general->kids_portal_certref = preg_replace('/[^a-zA-Z0-9._-]/', '', trim((string)$jsonBody['kids_portal_certref']));
        }
        foreach (['plex_servers', 'jellyfin_servers'] as $srvKey) {
            if (isset($jsonBody[$srvKey])) {
                $cleanSrv = preg_replace('/[^a-zA-Z0-9._:\/,\- ]/', '', trim((string)$jsonBody[$srvKey]));
                $mdl->general->$srvKey = substr((string)$cleanSrv, 0, 512);
            }
        }
        if (isset($jsonBody['quarantine_default_profile'])) {
            $qProf = trim((string)$jsonBody['quarantine_default_profile']);
            if ($qProf === '' || in_array($qProf, ['__alert_only__', '__safe_guest__'], true) || pcValidUuid($qProf)) {
                $mdl->general->quarantine_default_profile = $qProf;
            }
        }
        $nowQuarantineOn = ((string)$mdl->general->quarantine_randomized_macs === '1');
        if (!$wasQuarantineOn && $nowQuarantineOn) {
            // Auto-baseline trust all currently connected LAN devices so enabling Quarantine never locks out existing household devices!
            $backend->configdpRun('kiddogate trust_mac', ['__ALL__']);
        }
        if (isset($jsonBody['suricata_mode'])) {
            $sm = strtolower(trim((string)$jsonBody['suricata_mode']));
            if (in_array($sm, ['ids', 'ips'], true)) {
                $mdl->general->suricata_mode = $sm;
            }
        }
        if (isset($jsonBody['youtube_restricted'])) {
            $mdl->general->youtube_restricted = trim($jsonBody['youtube_restricted']);
        }
        if (isset($jsonBody['webhook_url'])) {
            $wh = trim((string)$jsonBody['webhook_url']);
            if ($wh !== '' && !preg_match('/^https:\/\/[a-z0-9._-]+(?::\d{1,5})?(\/.*)?$/i', $wh)) {
                http_response_code(400);
                echo json_encode(['result' => 'failed', 'message' => 'Webhook URL must be a valid https:// URL.']);
                exit;
            }
            $mdl->general->webhook_url = $wh;
        }
        if (!empty($jsonBody['mobile_pin'])) {
            $newPin = trim((string)$jsonBody['mobile_pin']);
            $weakPins = ['1234', '123456', '654321', '000000', '111111', '12345678', 'password', 'qwerty', 'admin123', 'kiddogate'];
            if (strlen($newPin) < 6 || in_array(strtolower($newPin), $weakPins, true)) {
                http_response_code(400);
                echo json_encode(['result' => 'failed', 'message' => 'Passcode must be at least 6 characters and not a common weak password.']);
                exit;
            }
            $mdl->general->mobile_pin = $newPin;
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        $backend->configdRun('kiddogate sync', true);
        echo json_encode(['result' => 'ok']);
        break;

    case 'unlock_app':
        $uuid = trim($jsonBody['uuid'] ?? '');
        $app = trim($jsonBody['app'] ?? '');
        $minutes = max(0, min(1440, (int)($jsonBody['minutes'] ?? 30)));
        if (pcValidUuid($uuid) && pcValidApp($app)) {
            $raw = $backend->configdpRun('kiddogate unlock_app', [$uuid, $app, (string)$minutes]);
            echo $raw ?: json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'allow_domain':
        $profileName = trim($jsonBody['profile'] ?? '');
        $profileUuid = trim($jsonBody['uuid'] ?? $jsonBody['profile_uuid'] ?? '');
        $domain = strtolower(trim($jsonBody['domain'] ?? ''));
        if (!empty($domain) && pcValidDomain($domain) && (!empty($profileName) || pcValidUuid($profileUuid))) {
            $targetNode = null;
            foreach ($mdl->profiles->profile->iterateItems() as $pUuid => $pNode) {
                if ((!empty($profileUuid) && $pUuid === $profileUuid) ||
                    (!empty($profileName) && strcasecmp((string)$pNode->name, $profileName) === 0)) {
                    $targetNode = $pNode;
                    break;
                }
            }
            if ($targetNode !== null) {
                $existing = parseCsvList($targetNode->custom_allowed_domains);
                if (!in_array($domain, $existing, true)) {
                    $existing[] = $domain;
                    $targetNode->custom_allowed_domains = implode(',', $existing);
                    $mdl->serializeToConfig();
                    Config::getInstance()->save();
                    $backend->configdRun('kiddogate sync', true);
                }
                echo json_encode(['result' => 'ok', 'domain' => $domain]);
            } else {
                echo json_encode(['result' => 'failed']);
            }
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'block_domain':
        $profileName = trim($jsonBody['profile'] ?? '');
        $profileUuid = trim($jsonBody['uuid'] ?? $jsonBody['profile_uuid'] ?? '');
        $domain = strtolower(trim($jsonBody['domain'] ?? ''));
        if (!empty($domain) && pcValidDomain($domain) && (!empty($profileName) || pcValidUuid($profileUuid))) {
            $targetNode = null;
            foreach ($mdl->profiles->profile->iterateItems() as $pUuid => $pNode) {
                if ((!empty($profileUuid) && $pUuid === $profileUuid) ||
                    (!empty($profileName) && strcasecmp((string)$pNode->name, $profileName) === 0)) {
                    $targetNode = $pNode;
                    break;
                }
            }
            if ($targetNode !== null) {
                $existing = parseCsvList($targetNode->custom_blocked_domains);
                if (!in_array($domain, $existing, true)) {
                    $existing[] = $domain;
                    $targetNode->custom_blocked_domains = implode(',', $existing);
                }
                $allowed = array_values(array_filter(parseCsvList($targetNode->custom_allowed_domains), function ($d) use ($domain) {
                    return strcasecmp($d, $domain) !== 0;
                }));
                $targetNode->custom_allowed_domains = implode(',', $allowed);
                $mdl->serializeToConfig();
                Config::getInstance()->save();
                $backend->configdRun('kiddogate sync', true);
                echo json_encode(['result' => 'ok', 'domain' => $domain]);
            } else {
                echo json_encode(['result' => 'failed']);
            }
        } else {
            echo json_encode(['result' => 'failed']);
        }
        break;

    case 'clear_logs':
        $raw = $backend->configdRun('kiddogate clear_logs');
        echo $raw ?: json_encode(['result' => 'ok']);
        break;

    case 'update_asn':
        $raw = $backend->configdRun('kiddogate update_asn');
        echo $raw ?: json_encode(['result' => 'ok']);
        break;

    case 'update_feeds':
        $raw = $backend->configdRun('kiddogate update_feeds');
        echo $raw ?: json_encode(['result' => 'ok']);
        break;

    case 'resolve_request':
        $reqId = preg_replace('/[^a-zA-Z0-9_-]/', '', trim($jsonBody['id'] ?? ''));
        $reqAction = strtolower(trim($jsonBody['decision'] ?? ''));
        if (!empty($reqId) && in_array($reqAction, ['approve_15', 'approve_30', 'approve_resume', 'dismiss'], true)) {
            $raw = $backend->configdpRun('kiddogate resolve_request', [$reqId, $reqAction]);
            echo $raw ?: json_encode(['result' => 'ok']);
        } else {
            echo json_encode(['result' => 'failed', 'message' => 'Invalid request ID or decision']);
        }
        break;

    case 'test_webhook':
        $raw = $backend->configdpRun('kiddogate notify', ['KiddoGate Test Alert', 'Instant phone notifications are connected and working!']);
        $dec = json_decode((string)$raw, true);
        echo is_array($dec) ? json_encode($dec) : json_encode(['result' => 'failed', 'message' => 'Webhook test failed']);
        break;

    case 'export_policy':
        $profNameByUid = [];
        $expProfiles = [];
        foreach ($mdl->profiles->profile->iterateItems() as $pUid => $p) {
            $pName = (string)$p->name;
            $profNameByUid[$pUid] = $pName;
            $expProfiles[] = [
                'name' => $pName,
                'enabled' => (string)$p->enabled,
                'daily_quota_minutes' => (int)((string)$p->daily_quota_minutes),
                'weekend_quota_minutes' => (int)((string)$p->weekend_quota_minutes),
                'app_quotas' => (string)$p->app_quotas,
                'safesearch' => (string)$p->safesearch,
                'block_private_relay' => (string)$p->block_private_relay,
                'blocked_categories' => parseCsvList($p->blocked_categories),
                'blocked_services' => parseCsvList($p->blocked_services),
                'custom_blocked_domains' => parseCsvList($p->custom_blocked_domains),
                'custom_allowed_domains' => parseCsvList($p->custom_allowed_domains),
                'description' => (string)$p->description
            ];
        }
        $expSchedules = [];
        foreach ($mdl->schedules->schedule->iterateItems() as $s) {
            $pUid = (string)$s->profile;
            $expSchedules[] = [
                'name' => (string)$s->name,
                'enabled' => (string)$s->enabled,
                'profile_name' => $profNameByUid[$pUid] ?? '',
                'mode' => (string)$s->mode,
                'days' => parseCsvList($s->days),
                'start_time' => (string)$s->start_time,
                'end_time' => (string)$s->end_time,
                'start_date' => (string)$s->start_date,
                'end_date' => (string)$s->end_date
            ];
        }
        $expGeneral = [
            'global_safesearch' => (string)$mdl->general->global_safesearch,
            'youtube_restricted' => (string)$mdl->general->youtube_restricted,
            'block_doh' => (string)$mdl->general->block_doh,
            'redirect_dns' => (string)$mdl->general->redirect_dns,
            'block_private_relay' => (string)$mdl->general->block_private_relay,
            'block_ipv6' => (string)$mdl->general->block_ipv6,
            'suricata_l7_enabled' => (string)$mdl->general->suricata_l7_enabled,
            'suricata_mode' => in_array((string)$mdl->general->suricata_mode, ['ids', 'ips'], true) ? (string)$mdl->general->suricata_mode : 'ids',
            'suricata_alert_webhook' => (string)$mdl->general->suricata_alert_webhook !== '' ? (string)$mdl->general->suricata_alert_webhook : '1',
            'behavioral_alerts' => (string)$mdl->general->behavioral_alerts !== '' ? (string)$mdl->general->behavioral_alerts : '1',
            'auto_asn_update' => (string)$mdl->general->auto_asn_update,
            'community_blocklists' => (string)$mdl->general->community_blocklists,
            'kill_states_on_block' => (string)$mdl->general->kill_states_on_block
        ];
        echo json_encode([
            'result' => 'ok',
            'kiddogate_policy_backup' => '3.0',
            'exported_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'profiles' => $expProfiles,
            'schedules' => $expSchedules,
            'general' => $expGeneral
        ], JSON_PRETTY_PRINT);
        break;

    case 'import_policy':
        $policy = isset($jsonBody['policy']) && is_array($jsonBody['policy']) ? $jsonBody['policy'] : null;
        if (!$policy || empty($policy['kiddogate_policy_backup'])) {
            http_response_code(400);
            echo json_encode(['result' => 'failed', 'message' => 'Invalid KiddoGate policy backup JSON']);
            exit;
        }
        $existingByName = [];
        foreach ($mdl->profiles->profile->iterateItems() as $pUid => $p) {
            $existingByName[strtolower(trim((string)$p->name))] = $pUid;
        }
        $importedProfiles = 0;
        foreach (array_slice((array)($policy['profiles'] ?? []), 0, 50) as $pIn) {
            if (!is_array($pIn)) continue;
            $pName = trim((string)($pIn['name'] ?? ''));
            if ($pName === '') continue;
            $keyL = strtolower($pName);
            if (isset($existingByName[$keyL])) {
                $pNode = $mdl->profiles->profile->getNodeByReference($existingByName[$keyL]);
            } else {
                $pNode = $mdl->profiles->profile->Add();
                $pNode->name = $pName;
                $existingByName[$keyL] = $pNode->getAttributes()['uuid'] ?? '';
            }
            if (!$pNode) continue;
            $pNode->enabled = (($pIn['enabled'] ?? '1') === '0') ? '0' : '1';
            $pNode->daily_quota_minutes = (string)max(0, min(1440, (int)($pIn['daily_quota_minutes'] ?? 0)));
            $pNode->weekend_quota_minutes = (string)max(0, min(1440, (int)($pIn['weekend_quota_minutes'] ?? 0)));
            $cleanAq = [];
            foreach (explode(',', (string)($pIn['app_quotas'] ?? '')) as $aqPart) {
                if (preg_match('/^([a-z0-9_-]{1,32})=(\d{1,4})$/i', trim($aqPart), $mAq)) {
                    $cleanAq[] = strtolower($mAq[1]) . '=' . max(1, min(1440, (int)$mAq[2]));
                }
            }
            $pNode->app_quotas = implode(',', $cleanAq);
            $pNode->safesearch = (($pIn['safesearch'] ?? '1') === '0') ? '0' : '1';
            $pNode->block_private_relay = (($pIn['block_private_relay'] ?? '1') === '0') ? '0' : '1';
            if (is_array($pIn['blocked_categories'] ?? null)) {
                $pNode->blocked_categories = implode(',', array_filter(array_map('trim', $pIn['blocked_categories'])));
            }
            if (is_array($pIn['blocked_services'] ?? null)) {
                $pNode->blocked_services = implode(',', array_filter(array_map('trim', $pIn['blocked_services'])));
            }
            if (is_array($pIn['custom_blocked_domains'] ?? null)) {
                $pNode->custom_blocked_domains = implode(',', array_filter(array_map('trim', $pIn['custom_blocked_domains']), 'pcValidDomain'));
            }
            if (is_array($pIn['custom_allowed_domains'] ?? null)) {
                $pNode->custom_allowed_domains = implode(',', array_filter(array_map('trim', $pIn['custom_allowed_domains']), 'pcValidDomain'));
            }
            $importedProfiles++;
        }
        // Rebuild existing schedules index by (profile_uuid + name) to avoid duplicates
        $existingSchedKeys = [];
        foreach ($mdl->schedules->schedule->iterateItems() as $sUid => $sNode) {
            $existingSchedKeys[strtolower(trim((string)$sNode->profile) . '|' . trim((string)$sNode->name))] = $sUid;
        }
        $importedSchedules = 0;
        foreach (array_slice((array)($policy['schedules'] ?? []), 0, 100) as $sIn) {
            if (!is_array($sIn)) continue;
            $sName = trim((string)($sIn['name'] ?? ''));
            $pKey = strtolower(trim((string)($sIn['profile_name'] ?? '')));
            if ($sName === '' || !isset($existingByName[$pKey]) || $existingByName[$pKey] === '') continue;
            $pUid = $existingByName[$pKey];
            $sk = strtolower($pUid . '|' . $sName);
            $sNode = isset($existingSchedKeys[$sk])
                ? $mdl->schedules->schedule->getNodeByReference($existingSchedKeys[$sk])
                : $mdl->schedules->schedule->Add();
            if (!$sNode) continue;
            $sNode->name = $sName;
            $sNode->enabled = (($sIn['enabled'] ?? '1') === '0') ? '0' : '1';
            $sNode->profile = $pUid;
            $sMode = trim((string)($sIn['mode'] ?? 'block'));
            $sNode->mode = in_array($sMode, ['block', 'homework', 'allow_only'], true) ? $sMode : 'block';
            if (is_array($sIn['days'] ?? null)) {
                $sNode->days = implode(',', array_filter(array_map('trim', $sIn['days'])));
            }
            if (preg_match('/^\d{2}:\d{2}$/', (string)($sIn['start_time'] ?? ''))) $sNode->start_time = $sIn['start_time'];
            if (preg_match('/^\d{2}:\d{2}$/', (string)($sIn['end_time'] ?? ''))) $sNode->end_time = $sIn['end_time'];
            if (preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)($sIn['start_date'] ?? ''))) $sNode->start_date = $sIn['start_date'];
            if (preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)($sIn['end_date'] ?? ''))) $sNode->end_date = $sIn['end_date'];
            $importedSchedules++;
        }
        if (is_array($policy['general'] ?? null)) {
            foreach (['global_safesearch', 'block_doh', 'redirect_dns', 'block_private_relay', 'block_ipv6', 'suricata_l7_enabled', 'auto_asn_update', 'community_blocklists', 'kill_states_on_block'] as $gKey) {
                if (isset($policy['general'][$gKey])) {
                    $mdl->general->$gKey = ($policy['general'][$gKey] === '1' || $policy['general'][$gKey] === true) ? '1' : '0';
                }
            }
            if (isset($policy['general']['youtube_restricted']) && in_array($policy['general']['youtube_restricted'], ['off', 'moderate', 'strict'], true)) {
                $mdl->general->youtube_restricted = $policy['general']['youtube_restricted'];
            }
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        $backend->configdRun('kiddogate sync', true);
        echo json_encode(['result' => 'ok', 'profiles_imported' => $importedProfiles, 'schedules_imported' => $importedSchedules]);
        break;

    case 'relay_status':
        $st = pcRunRelayCli(['--status']);
        $st['enabled'] = ((string)$mdl->general->remote_relay_enabled === '1');
        $st['relay_url'] = trim((string)$mdl->general->remote_relay_url) ?: 'wss://relay.kiddogate.com/v1/router/ws';
        echo json_encode($st);
        break;

    case 'relay_toggle':
        $en = (!empty($jsonBody['enabled']) && $jsonBody['enabled'] !== '0' && $jsonBody['enabled'] !== false) ? '1' : '0';
        $mdl->general->remote_relay_enabled = $en;
        if (!empty($jsonBody['relay_url'])) {
            $u = trim((string)$jsonBody['relay_url']);
            if (preg_match('#^wss://[a-z0-9._:-]+(/.*)?$#i', $u)) {
                $mdl->general->remote_relay_url = $u;
            }
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        echo json_encode(['result' => 'ok', 'enabled' => ($en === '1')]);
        break;

    case 'create_pairing_qr':
        $serverIp = trim((string)($_SERVER['SERVER_ADDR'] ?? '192.168.1.1'));
        $safeHost = filter_var($serverIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $serverIp : '192.168.1.1';
        $lanUrl = 'http://' . $safeHost . ':8088';
        $relayUrl = trim((string)$mdl->general->remote_relay_url) ?: 'wss://relay.kiddogate.com/v1/router/ws';
        echo json_encode(pcRunRelayCli(['--create-pairing', '--lan-url', $lanUrl, '--relay-url', $relayUrl]));
        break;

    case 'revoke_paired_phone':
        $pid = trim((string)($jsonBody['phone_id'] ?? ''));
        if (!pcValidUuid($pid)) {
            echo json_encode(['result' => 'error', 'message' => 'Invalid phone_id']);
            break;
        }
        echo json_encode(pcRunRelayCli(['--revoke', $pid]));
        break;

    default:
        echo json_encode(['result' => 'unknown_action']);
        break;
}
