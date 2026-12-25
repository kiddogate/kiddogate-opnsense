<?php

namespace OPNsense\KiddoGate\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\KiddoGate\KiddoGate';
    protected static $internalServiceTemplate = 'OPNsense/KiddoGate';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceName = 'kiddogate';

    protected function reconfigureForceRestart()
    {
        return 0;
    }

    private function getBodyParam(string $key, $default = '')
    {
        $json = $this->request->getJsonRawBody(true);
        if (is_array($json) && array_key_exists($key, $json)) {
            return $json[$key];
        }
        $postVal = $this->request->getPost($key);
        if ($postVal !== null && $postVal !== '') {
            return $postVal;
        }
        return $default;
    }

    /**
     * Override reconfigureAction so it syncs pf and Unbound policies immediately after starting/restarting
     */
    public function reconfigureAction()
    {
        $result = parent::reconfigureAction();
        if ($this->request->isPost() && is_array($result) && ($result['status'] ?? '') === 'ok') {
            $backend = new Backend();
            $backend->configdRun('kiddogate sync', true);
        }
        return $result;
    }

    /**
     * Get live status of all child profiles, quota timers, and active rules
     */
    public function liveStatusAction()
    {
        $backend = new Backend();
        $response = $backend->configdRun('kiddogate live_status');
        $data = json_decode($response, true);
        if (is_array($data)) {
            return $data;
        }
        return [
            "status" => "error",
            "error" => "live_status_failed",
            "profiles" => [],
            "raw" => trim($response)
        ];
    }

    /**
     * Reset a profile's daily quota usage counter (or grant bonus minutes)
     */
    public function adjustQuotaAction($uuid = null)
    {
        if ($this->request->isPost() && !empty($uuid) && preg_match('/^[0-9a-f-]{36}$/i', (string)$uuid)) {
            $bonusMinutes = max(-1440, min(1440, (int)$this->getBodyParam('bonus_minutes', 0)));
            $reset = ((int)$this->getBodyParam('reset', 0)) ? 1 : 0;
            $backend = new Backend();
            $response = $backend->configdpRun('kiddogate adjust_quota', [(string)$uuid, (string)$reset, (string)$bonusMinutes]);
            $data = json_decode($response, true);
            return is_array($data) ? $data : ["result" => "ok"];
        }
        return ["result" => "failed"];
    }

    /**
     * Discover online LAN devices from ARP table & DHCP leases
     */
    public function discoverDevicesAction()
    {
        $backend = new Backend();
        $response = $backend->configdRun('kiddogate discover_devices');
        $data = json_decode($response, true);
        if (is_array($data)) {
            $data['caller_ip'] = $_SERVER['REMOTE_ADDR'] ?? '';
            return $data;
        }
        return ["devices" => [], "caller_ip" => $_SERVER['REMOTE_ADDR'] ?? ''];
    }

    /**
     * Fetch recent activity events, blocked attempts, and 7-day screen-time history
     */
    public function activityLogsAction()
    {
        $backend = new Backend();
        $response = $backend->configdRun('kiddogate activity_logs');
        $data = json_decode($response, true);
        if (is_array($data)) {
            return $data;
        }
        return ["events" => [], "history" => [], "asn_status" => []];
    }

    /**
     * Trigger an immediate ASN prefix update from RIPE Stat / BGP
     */
    public function updateAsnAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $response = $backend->configdRun('kiddogate update_asn');
            $data = json_decode($response, true);
            if (is_array($data)) {
                return $data;
            }
        }
        return ["result" => "failed"];
    }

    /**
     * Trigger an immediate download/update of community category blocklist feeds
     */
    public function updateFeedsAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $response = $backend->configdRun('kiddogate update_feeds');
            $data = json_decode($response, true);
            if (is_array($data)) {
                return $data;
            }
        }
        return ["result" => "failed"];
    }

    /**
     * Zero all Parental Control pf counters and clear plugin activity events
     */
    public function clearLogsAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $response = $backend->configdRun('kiddogate clear_logs');
            $data = json_decode($response, true);
            return is_array($data) ? $data : ["result" => "ok"];
        }
        return ["result" => "failed"];
    }

    /**
     * Temporarily unlock a blocked app for a profile (Reward Pass)
     */
    public function unlockAppAction($uuid = null)
    {
        if ($this->request->isPost() && !empty($uuid) && preg_match('/^[0-9a-f-]{36}$/i', (string)$uuid)) {
            $appId = trim((string)$this->getBodyParam('app', ''));
            $minutes = max(0, min(1440, (int)$this->getBodyParam('minutes', 30)));
            if (!empty($appId) && preg_match('/^[a-z0-9_-]{1,64}$/i', $appId)) {
                $backend = new Backend();
                $response = $backend->configdpRun('kiddogate unlock_app', [(string)$uuid, $appId, (string)$minutes]);
                $data = json_decode($response, true);
                return is_array($data) ? $data : ["result" => "ok"];
            }
        }
        return ["result" => "failed"];
    }

    /**
     * 1-Tap Allow a blocked DNS domain on a Child Profile directly from Activity Logs
     */
    public function allowDomainAction()
    {
        if ($this->request->isPost()) {
            $profileName = trim((string)$this->getBodyParam('profile', ''));
            $profileUuid = trim((string)$this->getBodyParam('uuid', ''));
            $domain = strtolower(trim((string)$this->getBodyParam('domain', '')));
            $validDomain = strlen($domain) <= 253 && (bool)preg_match('/^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i', $domain);
            if ($validDomain && (!empty($profileName) || !empty($profileUuid))) {
                $mdl = new \OPNsense\KiddoGate\KiddoGate();
                $targetNode = null;
                foreach ($mdl->profiles->profile->iterateItems() as $pUuid => $pNode) {
                    if ((!empty($profileUuid) && $pUuid === $profileUuid) ||
                        (!empty($profileName) && strcasecmp((string)$pNode->name, $profileName) === 0)) {
                        $targetNode = $pNode;
                        break;
                    }
                }
                if ($targetNode !== null) {
                    $existing = array_filter(array_map('trim', explode(',', (string)$targetNode->custom_allowed_domains)));
                    if (!in_array($domain, $existing, true)) {
                        $existing[] = $domain;
                        $targetNode->custom_allowed_domains = implode(',', $existing);
                        $mdl->serializeToConfig();
                        \OPNsense\Core\Config::getInstance()->save();
                        $backend = new Backend();
                        $backend->configdRun('kiddogate sync', true);
                    }
                    return ["result" => "ok", "domain" => $domain];
                }
            }
        }
        return ["result" => "failed"];
    }

    /**
     * 1-Tap Relink a suspected rotated randomized-MAC device (identified via Suricata L7 fingerprint)
     * to an existing managed device UUID, preserving its old MAC in mac_history.
     */
    public function relinkDeviceAction()
    {
        if ($this->request->isPost()) {
            $devUuid = trim((string)$this->getBodyParam('dev_uuid', ''));
            $newMac = strtolower(trim((string)$this->getBodyParam('mac_address', '')));
            $newIp = trim((string)$this->getBodyParam('ip_address', ''));
            if (preg_match('/^[0-9a-f-]{36}$/i', $devUuid) &&
                preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', $newMac) &&
                filter_var($newIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                $backend = new Backend();
                $raw = $backend->configdpRun('kiddogate relink_device', [$devUuid, $newMac, $newIp]);
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    return $decoded;
                }
                return ["result" => "ok"];
            }
        }
        return ["result" => "failed"];
    }

    /**
     * Trust / ignore an unknown LAN MAC address (or __ALL__) so it no longer triggers New Device alerts.
     */
    public function trustMacAction()
    {
        if ($this->request->isPost()) {
            $mac = strtolower(trim((string)$this->getBodyParam('mac_address', '')));
            if ($mac === '__all__' || preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', $mac)) {
                $backend = new Backend();
                $raw = $backend->configdpRun('kiddogate trust_mac', [$mac]);
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    return $decoded;
                }
                return ["result" => "ok"];
            }
        }
        return ["result" => "failed"];
    }

    private function runRelayCli(array $args): array
    {
        $cmd = array_merge(
            ['/usr/local/bin/python3', '/usr/local/opnsense/scripts/OPNsense/KiddoGate/kiddogate/relay.py'],
            $args
        );
        $spec = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = @proc_open($cmd, $spec, $pipes);
        if (!is_resource($proc)) {
            return ["result" => "error", "message" => "Failed to start relay CLI"];
        }
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($proc);
        $decoded = json_decode(trim((string)$out), true);
        return is_array($decoded) ? $decoded : ["result" => "error", "message" => trim((string)$err) ?: "Invalid relay output"];
    }

    private function getInstalledPluginVersion(): string
    {
        $spec = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = @proc_open(['/usr/local/sbin/pkg', 'query', '%v', 'os-kiddogate'], $spec, $pipes);
        if (is_resource($proc)) {
            fclose($pipes[0]);
            $out = trim((string)stream_get_contents($pipes[1]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($proc);
            if ($out !== '' && preg_match('/^[0-9][0-9A-Za-z._-]{0,31}$/', $out)) {
                return $out;
            }
        }
        return '3.3.0';
    }

    /**
     * Get live Zero-Knowledge Remote Relay connection status & paired mobile phones.
     */
    public function relayStatusAction()
    {
        $mdl = new \OPNsense\KiddoGate\KiddoGate();
        $st = $this->runRelayCli(['--status']);
        $st['enabled'] = ((string)$mdl->general->remote_relay_enabled === '1');
        $st['relay_url'] = trim((string)$mdl->general->remote_relay_url) ?: 'wss://relay.kiddogate.com/v1/router/ws';
        $st['plugin_version'] = $this->getInstalledPluginVersion();
        return $st;
    }

    /**
     * Generate a 90-second single-use LAN QR pairing session for the Native iOS/Android App.
     */
    public function createNativePairingAction()
    {
        if ($this->request->isPost()) {
            $mdl = new \OPNsense\KiddoGate\KiddoGate();
            $serverIp = trim((string)($_SERVER['SERVER_ADDR'] ?? '192.168.1.1'));
            $safeHost = filter_var($serverIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $serverIp : '192.168.1.1';
            $lanUrl = 'http://' . $safeHost . ':8088';
            $relayUrl = trim((string)$mdl->general->remote_relay_url) ?: 'wss://relay.kiddogate.com/v1/router/ws';
            return $this->runRelayCli(['--create-pairing', '--lan-url', $lanUrl, '--relay-url', $relayUrl]);
        }
        return ["result" => "failed"];
    }

    /**
     * Revoke a specific paired Native Mobile App phone by UUID.
     */
    public function revokePairedPhoneAction($phoneId = null)
    {
        if ($this->request->isPost()) {
            $pid = trim((string)($phoneId ?: $this->getBodyParam('phone_id', '')));
            if (preg_match('/^[0-9a-f-]{36}$/i', $pid)) {
                return $this->runRelayCli(['--revoke', $pid]);
            }
        }
        return ["result" => "failed"];
    }
}
