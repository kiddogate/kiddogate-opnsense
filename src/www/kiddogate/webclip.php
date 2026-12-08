<?php
/**
 * KiddoGate iOS Home Screen WebClip (.mobileconfig) Generator
 * Embeds the 180x180 PNG KiddoGate icon directly inside an Apple WebClip profile so
 * iPhones & iPads display the crisp KiddoGate logo on the Home Screen even over self-signed HTTPS.
 * Strictly restricted to private LAN / loopback addresses.
 */

$remoteIpRaw = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
if (strpos($remoteIpRaw, '%') !== false) {
    $remoteIpRaw = explode('%', $remoteIpRaw)[0];
}
if (!filter_var($remoteIpRaw, FILTER_VALIDATE_IP) ||
    filter_var($remoteIpRaw, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Forbidden: KiddoGate WebClip is restricted to local LAN addresses only.';
    exit;
}

// Pin WebClip URL strictly to the router's own SERVER_ADDR (never trust arbitrary Host header)
$serverIp = trim((string)($_SERVER['SERVER_ADDR'] ?? '192.168.1.1'));
$safeHost = filter_var($serverIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $serverIp : '192.168.1.1';
$scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
$targetUrl = $scheme . '://' . $safeHost . '/kiddogate/index.php';

$iconPath = __DIR__ . '/apple-touch-icon.png';
$iconB64 = file_exists($iconPath)
    ? chunk_split(base64_encode((string)file_get_contents($iconPath)), 68, "\n")
    : '';

// Stable deterministic UUIDs per host so reinstalling updates cleanly instead of duplicating
$rootUuid = strtoupper(vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(md5('kiddogate-root-' . $safeHost), 4)));
$clipUuid = strtoupper(vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(md5('kiddogate-clip-' . $safeHost), 4)));

$xmlUrl = htmlspecialchars($targetUrl, ENT_XML1 | ENT_QUOTES, 'UTF-8');
$xmlHost = htmlspecialchars($safeHost, ENT_XML1 | ENT_QUOTES, 'UTF-8');

header('Content-Type: application/x-apple-aspen-config; charset=utf-8');
header('Content-Disposition: attachment; filename="KiddoGate.mobileconfig"');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('X-Content-Type-Options: nosniff');

echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>FullScreen</key>
      <true/>
      <key>Icon</key>
      <data>
<?php echo $iconB64; ?>      </data>
      <key>IgnoreManifestScope</key>
      <false/>
      <key>IsRemovable</key>
      <true/>
      <key>Label</key>
      <string>KiddoGate</string>
      <key>PayloadDescription</key>
      <string>Adds the KiddoGate Home Screen app icon for <?php echo $xmlHost; ?>.</string>
      <key>PayloadDisplayName</key>
      <string>KiddoGate Web App</string>
      <key>PayloadIdentifier</key>
      <string>com.kiddogate.webclip.app</string>
      <key>PayloadType</key>
      <string>com.apple.webClip.managed</string>
      <key>PayloadUUID</key>
      <string><?php echo $clipUuid; ?></string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>Precomposed</key>
      <true/>
      <key>URL</key>
      <string><?php echo $xmlUrl; ?></string>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs the KiddoGate Parental Control Home Screen shortcut with full-screen mode and the KiddoGate logo.</string>
  <key>PayloadDisplayName</key>
  <string>KiddoGate Home Screen Icon</string>
  <key>PayloadIdentifier</key>
  <string>com.kiddogate.webclip.profile</string>
  <key>PayloadOrganization</key>
  <string>KiddoGate</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string><?php echo $rootUuid; ?></string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
