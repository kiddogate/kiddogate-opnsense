<?php

namespace OPNsense\KiddoGate\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\Core\Backend;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'kiddogate';
    protected static $internalModelClass = 'OPNsense\KiddoGate\KiddoGate';

    private function getBodyParam(string $key, $default = null)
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
     * Enrich quarantine_default_profile with dynamic dropdown options
     * (Block Internet, Safe Guest, Alert Only, plus all configured child profiles).
     */
    public function getAction()
    {
        $result = parent::getAction();
        if (isset($result['kiddogate']['general'])) {
            $current = trim((string)($result['kiddogate']['general']['quarantine_default_profile'] ?? ''));
            $options = [
                '' => [
                    'value' => 'Block Internet (Quarantine)',
                    'selected' => ($current === '') ? 1 : 0,
                ],
                '__safe_guest__' => [
                    'value' => 'Safe Guest (Block Adult, Gambling & VPNs)',
                    'selected' => ($current === '__safe_guest__') ? 1 : 0,
                ],
                '__alert_only__' => [
                    'value' => 'Alert Only (Notify Without Blocking)',
                    'selected' => ($current === '__alert_only__') ? 1 : 0,
                ],
            ];
            $mdl = $this->getModel();
            foreach ($mdl->profiles->profile->iterateItems() as $pUuid => $pNode) {
                $pName = trim((string)$pNode->name);
                if ($pName !== '') {
                    $options[(string)$pUuid] = [
                        'value' => 'Assign to Profile: ' . $pName,
                        'selected' => ($current === (string)$pUuid) ? 1 : 0,
                    ];
                }
            }
            $result['kiddogate']['general']['quarantine_default_profile'] = $options;

            // Populate Kids Portal Certificate dropdown from OPNsense System -> Trust -> Certificates (including Let's Encrypt / ACME)
            $curCert = trim((string)($result['kiddogate']['general']['kids_portal_certref'] ?? ''));
            $certOptions = [
                '' => [
                    'value' => 'Auto (WebGUI / Self-Signed Certificate)',
                    'selected' => ($curCert === '') ? 1 : 0,
                ],
            ];
            $cfgObj = Config::getInstance()->object();
            if (isset($cfgObj->cert)) {
                foreach ($cfgObj->cert as $cNode) {
                    $ref = trim((string)($cNode->refid ?? ''));
                    $descr = trim((string)($cNode->descr ?? ''));
                    if ($ref !== '') {
                        $certOptions[$ref] = [
                            'value' => $descr !== '' ? $descr : $ref,
                            'selected' => ($curCert === $ref) ? 1 : 0,
                        ];
                    }
                }
            }
            $result['kiddogate']['general']['kids_portal_certref'] = $certOptions;
        }
        return $result;
    }

    // Profile CRUD
    public function searchProfileAction()
    {
        return $this->searchBase('profiles.profile', ['enabled', 'name', 'paused', 'paused_until', 'homework_mode', 'homework_until', 'daily_quota_minutes', 'weekend_quota_minutes', 'blocked_categories', 'blocked_services', 'description']);
    }

    public function getProfileAction($uuid = null)
    {
        return $this->getBase('profile', 'profiles.profile', $uuid);
    }

    public function setProfileAction($uuid)
    {
        return $this->setBase('profile', 'profiles.profile', $uuid);
    }

    public function addProfileAction()
    {
        return $this->addBase('profile', 'profiles.profile');
    }

    public function delProfileAction($uuid)
    {
        return $this->delBase('profiles.profile', $uuid);
    }

    public function toggleProfileAction($uuid, $enabled = null)
    {
        return $this->toggleBase('profiles.profile', $uuid, $enabled);
    }

    /**
     * Quick Pause / Unpause a child profile with optional duration in minutes
     */
    public function pauseProfileAction($uuid = null)
    {
        $result = ["result" => "failed"];
        if ($this->request->isPost() && !empty($uuid)) {
            $mdl = $this->getModel();
            $node = $mdl->getNodeByReference('profiles.profile.' . $uuid);
            if ($node !== null) {
                $pausedRaw = $this->getBodyParam('paused', null);
                $paused = ($pausedRaw === null) ? null : (int)$pausedRaw;
                $duration = (int)$this->getBodyParam('duration_minutes', 0);

                if ($paused === null) {
                    $newPaused = ((string)$node->paused === '1') ? '0' : '1';
                } else {
                    $newPaused = $paused ? '1' : '0';
                }

                $node->paused = $newPaused;
                if ($newPaused === '1' && $duration > 0) {
                    $node->paused_until = date('Y-m-d H:i:s', time() + ($duration * 60));
                } else {
                    $node->paused_until = '';
                }

                $mdl->serializeToConfig();
                Config::getInstance()->save();

                $backend = new Backend();
                $backend->configdRun('kiddogate sync', true);

                $result = [
                    "result" => "saved",
                    "uuid" => $uuid,
                    "paused" => $newPaused,
                    "paused_until" => (string)$node->paused_until
                ];
            }
        }
        return $result;
    }

    /**
     * Quick Homework / Focus Mode toggle for a child profile with optional duration in minutes
     * Blocks Social Media, Gaming, Video Streaming, and Chat while keeping web browsing open for schoolwork.
     */
    public function homeworkProfileAction($uuid = null)
    {
        $result = ["result" => "failed"];
        if ($this->request->isPost() && !empty($uuid)) {
            $mdl = $this->getModel();
            $node = $mdl->getNodeByReference('profiles.profile.' . $uuid);
            if ($node !== null) {
                $hwRaw = $this->getBodyParam('homework_mode', null);
                $homework = ($hwRaw === null) ? null : (int)$hwRaw;
                $duration = (int)$this->getBodyParam('duration_minutes', 0);

                if ($homework === null) {
                    $newHomework = ((string)$node->homework_mode === '1') ? '0' : '1';
                } else {
                    $newHomework = $homework ? '1' : '0';
                }

                $node->homework_mode = $newHomework;
                if ($newHomework === '1' && $duration > 0) {
                    $node->homework_until = date('Y-m-d H:i:s', time() + ($duration * 60));
                } else {
                    $node->homework_until = '';
                }

                $mdl->serializeToConfig();
                Config::getInstance()->save();

                $backend = new Backend();
                $backend->configdRun('kiddogate sync', true);

                $result = [
                    "result" => "saved",
                    "uuid" => $uuid,
                    "homework_mode" => $newHomework,
                    "homework_until" => (string)$node->homework_until
                ];
            }
        }
        return $result;
    }

    // Device CRUD
    public function searchDeviceAction()
    {
        return $this->searchBase('devices.device', ['enabled', 'paused', 'name', 'profile', 'ip_address', 'mac_address', 'tracked_hostname', 'mac_history', 'auto_track_mac', 'dhcp_reservation', 'description']);
    }

    public function getDeviceAction($uuid = null)
    {
        return $this->getBase('device', 'devices.device', $uuid);
    }

    public function setDeviceAction($uuid)
    {
        $res = $this->setBase('device', 'devices.device', $uuid);
        if (($res['result'] ?? '') === 'saved') {
            $this->syncDhcpReservationForDevice($uuid);
        }
        return $res;
    }

    public function addDeviceAction()
    {
        if ($this->request->isPost()) {
            $postDev = $this->request->getPost('device');
            $reqIp = trim($postDev['ip_address'] ?? '');
            $reqMac = strtolower(trim($postDev['mac_address'] ?? ''));
            if (!empty($reqIp) || !empty($reqMac)) {
                $mdl = $this->getModel();
                foreach ($mdl->devices->device->iterateItems() as $dUuid => $dItem) {
                    $dIp = trim((string)$dItem->ip_address);
                    $dMac = strtolower(trim((string)$dItem->mac_address));
                    if (($reqIp !== '' && $dIp === $reqIp) || ($reqMac !== '' && $dMac !== '' && $dMac === $reqMac)) {
                        // Update existing device instead of inserting a duplicate
                        return $this->setDeviceAction($dUuid);
                    }
                }
            }
        }
        $res = $this->addBase('device', 'devices.device');
        if (($res['result'] ?? '') === 'saved' && !empty($res['uuid'])) {
            $this->syncDhcpReservationForDevice($res['uuid']);
        }
        return $res;
    }

    /**
     * Trigger configd action to create/update a DHCP static mapping (ISC DHCPv4, Kea, or Dnsmasq)
     * when dhcp_reservation=1 on a saved device.
     */
    private function syncDhcpReservationForDevice($uuid)
    {
        $mdl = $this->getModel();
        $node = $mdl->getNodeByReference('devices.device.' . $uuid);
        if ($node !== null && (string)$node->dhcp_reservation === '1') {
            $ip = trim((string)$node->ip_address);
            $mac = strtolower(trim((string)$node->mac_address));
            $name = trim((string)$node->name);
            if (!empty($ip) && !empty($mac) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $safeDhcpName = ltrim(preg_replace('/[^a-zA-Z0-9-]/', '-', $name), '-') ?: 'device';
                $backend = new Backend();
                $backend->configdpRun('kiddogate reserve_dhcp', [$ip, $mac, substr($safeDhcpName, 0, 48)]);
            }
        }
    }

    public function delDeviceAction($uuid)
    {
        $removedMacs = [];
        $mdl = $this->getModel();
        $node = $mdl->getNodeByReference('devices.device.' . $uuid);
        if ($node !== null) {
            $m0 = strtolower(trim((string)$node->mac_address));
            if (preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', $m0)) {
                $removedMacs[] = $m0;
            }
            foreach (array_filter(array_map('trim', explode(',', (string)$node->mac_history))) as $mh) {
                $mhL = strtolower($mh);
                if (preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', $mhL) && !in_array($mhL, $removedMacs, true)) {
                    $removedMacs[] = $mhL;
                }
            }
        }
        $res = $this->delBase('devices.device', $uuid);
        if (($res['result'] ?? '') === 'deleted' && !empty($removedMacs)) {
            $backend = new Backend();
            foreach ($removedMacs as $rmMac) {
                $backend->configdpRun('kiddogate trust_mac', [$rmMac]);
            }
        }
        return $res;
    }

    public function toggleDeviceAction($uuid, $enabled = null)
    {
        return $this->toggleBase('devices.device', $uuid, $enabled);
    }

    // Schedule CRUD
    public function searchScheduleAction()
    {
        return $this->searchBase('schedules.schedule', ['enabled', 'name', 'profile', 'mode', 'days', 'start_time', 'end_time', 'description']);
    }

    public function getScheduleAction($uuid = null)
    {
        return $this->getBase('schedule', 'schedules.schedule', $uuid);
    }

    public function setScheduleAction($uuid)
    {
        return $this->setBase('schedule', 'schedules.schedule', $uuid);
    }

    public function addScheduleAction()
    {
        return $this->addBase('schedule', 'schedules.schedule');
    }

    public function delScheduleAction($uuid)
    {
        return $this->delBase('schedules.schedule', $uuid);
    }

    public function toggleScheduleAction($uuid, $enabled = null)
    {
        return $this->toggleBase('schedules.schedule', $uuid, $enabled);
    }

    // Custom Service CRUD
    public function searchServiceAction()
    {
        return $this->searchBase('services.service', ['enabled', 'name', 'category', 'domains', 'cidrs', 'ports']);
    }

    public function getServiceAction($uuid = null)
    {
        return $this->getBase('service', 'services.service', $uuid);
    }

    public function setServiceAction($uuid)
    {
        return $this->setBase('service', 'services.service', $uuid);
    }

    public function addServiceAction()
    {
        return $this->addBase('service', 'services.service');
    }

    public function delServiceAction($uuid)
    {
        return $this->delBase('services.service', $uuid);
    }

    public function toggleServiceAction($uuid, $enabled = null)
    {
        return $this->toggleBase('services.service', $uuid, $enabled);
    }

    // Community Blocklist Feed CRUD
    public function searchFeedAction()
    {
        $this->seedDefaultFeedsIfEmpty();
        return $this->searchBase('feeds.feed', ['enabled', 'name', 'category', 'url', 'description']);
    }

    public function getFeedAction($uuid = null)
    {
        return $this->getBase('feed', 'feeds.feed', $uuid);
    }

    public function setFeedAction($uuid)
    {
        return $this->setBase('feed', 'feeds.feed', $uuid);
    }

    public function addFeedAction()
    {
        return $this->addBase('feed', 'feeds.feed');
    }

    public function delFeedAction($uuid)
    {
        return $this->delBase('feeds.feed', $uuid);
    }

    public function toggleFeedAction($uuid, $enabled = null)
    {
        return $this->toggleBase('feeds.feed', $uuid, $enabled);
    }

    /**
     * Pre-populate the built-in community blocklist feeds into config.xml on first view
     * so the user can view, toggle, edit, delete, or add more feeds directly from the GUI!
     */
    private function seedDefaultFeedsIfEmpty()
    {
        $mdl = $this->getModel();
        foreach ($mdl->feeds->feed->iterateItems() as $item) {
            return;
        }

        $defaults = [
            [
                'name' => 'BlocklistProject Adult / Porn',
                'category' => 'adult',
                'url' => 'https://blocklistproject.github.io/Lists/alt-version/porn-nl.txt',
                'description' => 'Built-in community adult domain blocklist (BlocklistProject)'
            ],
            [
                'name' => 'StevenBlack Adult / Porn Hosts',
                'category' => 'adult',
                'url' => 'https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts',
                'description' => 'Built-in community adult hosts feed (StevenBlack)'
            ],
            [
                'name' => 'BlocklistProject Gambling',
                'category' => 'gambling',
                'url' => 'https://blocklistproject.github.io/Lists/alt-version/gambling-nl.txt',
                'description' => 'Built-in community gambling & casino blocklist'
            ],
            [
                'name' => 'StevenBlack Gambling Hosts',
                'category' => 'gambling',
                'url' => 'https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts',
                'description' => 'Built-in community gambling hosts feed (StevenBlack)'
            ],
            [
                'name' => 'StevenBlack Social Media Hosts',
                'category' => 'social',
                'url' => 'https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts',
                'description' => 'Built-in community social media domain feed'
            ],
            [
                'name' => 'BlocklistProject Piracy',
                'category' => 'piracy',
                'url' => 'https://blocklistproject.github.io/Lists/alt-version/piracy-nl.txt',
                'description' => 'Built-in community piracy sites blocklist'
            ],
            [
                'name' => 'BlocklistProject Torrents',
                'category' => 'piracy',
                'url' => 'https://blocklistproject.github.io/Lists/alt-version/torrent-nl.txt',
                'description' => 'Built-in community torrent trackers & sites blocklist'
            ],
            [
                'name' => 'Community Dating Blocklist',
                'category' => 'dating',
                'url' => 'https://raw.githubusercontent.com/aziNs/Blocklist/main/Dating',
                'description' => 'Built-in community dating platforms blocklist'
            ],
            [
                'name' => 'BlocklistProject Online Gaming',
                'category' => 'gaming',
                'url' => 'https://blocklistproject.github.io/Lists/alt-version/gaming-nl.txt',
                'description' => 'Built-in community gaming sites blocklist'
            ]
        ];

        foreach ($defaults as $def) {
            $node = $mdl->feeds->feed->Add();
            $node->enabled = '1';
            $node->name = $def['name'];
            $node->category = $def['category'];
            $node->url = $def['url'];
            $node->description = $def['description'];
        }

        $mdl->serializeToConfig();
        Config::getInstance()->save();
    }

    /**
     * Generate a strong random 10-character Parent Passcode (e.g. "K9mP4-xR7vQ")
     */
    private function generateStrongPasscode()
    {
        $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
        $p1 = '';
        $p2 = '';
        for ($i = 0; $i < 5; $i++) {
            $p1 .= $alphabet[random_int(0, strlen($alphabet) - 1)];
            $p2 .= $alphabet[random_int(0, strlen($alphabet) - 1)];
        }
        return $p1 . '-' . $p2;
    }

    /**
     * Get or rotate the Companion Mobile App pairing token, strong passcode & QR URL
     */
    public function mobilePairingAction()
    {
        $mdl = $this->getModel();
        $token = trim((string)$mdl->general->mobile_token);
        $pin = trim((string)$mdl->general->mobile_pin);
        $rotate = $this->request->isPost() && ((int)$this->getBodyParam('rotate', 0) === 1);
        $changed = false;

        if (empty($token) || $rotate) {
            $token = bin2hex(random_bytes(16));
            $mdl->general->mobile_token = $token;
            $changed = true;
        }

        // Automatically replace legacy weak '1234' or empty PIN with a cryptographically random 10-char passcode
        if (empty($pin) || $pin === '1234' || $rotate) {
            $pin = $this->generateStrongPasscode();
            $mdl->general->mobile_pin = $pin;
            $changed = true;
        }

        if ($changed) {
            $mdl->serializeToConfig();
            Config::getInstance()->save();
        }

        return [
            "result" => "ok",
            "pin" => $pin,
            "token" => $token,
            "app_path" => "/kiddogate/index.php#token=" . urlencode($token)
        ];
    }
}
