<?php

/*
 * OPNsense firewall & service integration hook for os-kiddogate
 * Registers the service in the OPNsense UI and injects dynamic pf anchor & tables
 * so parental control blocks, per-profile app blocks, homework mode, and schedules
 * are enforced natively by pf at top priority (-200000).
 */

function kiddogate_services()
{
    $services = [];

    if (kiddogate_enabled()) {
        $services[] = [
            'description' => gettext('KiddoGate Parental Control'),
            'configd' => [
                'restart' => ['kiddogate restart'],
                'start' => ['kiddogate start'],
                'stop' => ['kiddogate stop'],
            ],
            'name' => 'kiddogate',
            'pidfile' => '/var/run/kiddogated.pid'
        ];
    }

    return $services;
}

function kiddogate_enabled()
{
    $model = new \OPNsense\KiddoGate\KiddoGate();
    return (string)$model->general->enabled === '1';
}

function kiddogate_firewall(\OPNsense\Firewall\Plugin $fw)
{
    if (!kiddogate_enabled()) {
        return;
    }

    // Register NAT rdr anchor at head so external DNS queries (port 53) from managed child devices
    // in <kg_dns_rdr> are transparently redirected to OPNsense's local Unbound (127.0.0.1:53)
    $fw->registerAnchor('kiddogate/*', 'rdr', -200000, 'head');
    $fw->registerAnchor('kiddogate/*', 'fw', -200000, 'head');

    // Transparent DNS Redirect (NAT Port 53 -> 127.0.0.1:53) for devices in <kg_dns_rdr>
    // Also redirect adult-filtered devices in <pc_family_dns> to Cloudflare Family DNS (1.1.1.3:53)
    // when they query external DNS, AND block known DoH/Private Relay endpoints.
    $fw->registerForwardRule(
        -200000,
        [
            'protocol' => 'tcp/udp',
            'from' => '<kg_dns_rdr>',
            'to' => '!<kg_local_ips>',
            'to_port' => '53',
            'target' => '127.0.0.1',
            'localport' => '53',
            'descr' => 'Parental Control: Transparently Redirect External DNS (Port 53) to Local Unbound',
            '#ref' => 'ui/kiddogate/index'
        ]
    );

    $model = new \OPNsense\KiddoGate\KiddoGate();
    $kidsPortalOn = (string)$model->general->kids_portal_enabled !== '0';

    // Redirect HTTP (TCP 80) from blocked/paused devices to the local KiddoGate Block Page (127.0.0.1:8088).
    // Also triggers native OS captive-portal popups (iOS/Android/Windows) on Pause/Bedtime/Quota Limit with zero CA certs.
    if ($kidsPortalOn) {
        $fw->registerForwardRule(
            -200000,
            [
                'protocol' => 'tcp',
                'from' => '<kiddogate_blocked>',
                'to' => 'any',
                'to_port' => '80',
                'target' => '127.0.0.1',
                'localport' => '8088',
                'descr' => 'Parental Control: Redirect Blocked Device HTTP (Port 80) to KiddoGate Block Page',
                '#ref' => 'ui/kiddogate/index'
            ]
        );
    }

    // 0. Allow local DNS (port 53) and the local KiddoGate Block Page (port 8088 / HTTPS 8448) for blocked devices
    //    strictly above (-200005) the full internet block (-200000) so captive-portal popups & status pages load cleanly.
    $fw->registerFilterRule(
        -200005,
        [
            'type' => 'pass',
            'quick' => true,
            'floating' => 'yes',
            'direction' => 'in',
            'protocol' => 'tcp/udp',
            'from' => '<kiddogate_blocked>',
            'to' => '<kg_local_ips>',
            'to_port' => '53',
            'descr' => 'Parental Control: Allow Local DNS for Blocked Devices (Captive Portal / Block Page)',
            '#ref' => 'ui/kiddogate/index'
        ]
    );
    $fw->registerFilterRule(
        -200005,
        [
            'type' => 'pass',
            'quick' => true,
            'floating' => 'yes',
            'direction' => 'in',
            'protocol' => 'tcp',
            'from' => '<kiddogate_blocked>',
            'to' => '<kg_local_ips>',
            'to_port' => '8088',
            'descr' => 'Parental Control: Allow KiddoGate Block Page (Port 8088) for Blocked Devices',
            '#ref' => 'ui/kiddogate/index'
        ]
    );
    if ($kidsPortalOn) {
        $fw->registerFilterRule(
            -200005,
            [
                'type' => 'pass',
                'quick' => true,
                'floating' => 'yes',
                'direction' => 'in',
                'protocol' => 'tcp',
                'from' => '<kiddogate_blocked>',
                'to' => '<kg_local_ips>',
                'to_port' => '8448',
                'descr' => 'Parental Control: Allow KiddoGate HTTPS Kids Portal (Port 8448) for Blocked Devices',
                '#ref' => 'ui/kiddogate/index'
            ]
        );
    }
    // Allow newly quarantined unknown devices (<kg_quarantine>) to reach OPNsense WebGUI & /kiddogate/ (HTTPS 443)
    // so a brand-new parent device can ALWAYS sign in with Parent PIN and trust itself without lockout.
    $fw->registerFilterRule(
        -200005,
        [
            'type' => 'pass',
            'quick' => true,
            'floating' => 'yes',
            'direction' => 'in',
            'protocol' => 'tcp',
            'from' => '<kg_quarantine>',
            'to' => '<kg_local_ips>',
            'to_port' => '443',
            'descr' => 'Parental Control: Allow Firewall WebGUI / KiddoGate App (HTTPS 443) for Quarantined Devices',
            '#ref' => 'ui/kiddogate/index'
        ]
    );

    // 1. Paused / Bedtime / Quota-Exceeded / Quarantined devices full block
    $fw->registerFilterRule(
        -200000,
        [
            'type' => 'block',
            'quick' => true,
            'floating' => 'yes',
            'direction' => 'in',
            'log' => true,
            'from' => '<kiddogate_blocked>',
            'descr' => 'Parental Control: Block Paused / Bedtime / Quota-Exceeded Devices (Inbound)',
            '#ref' => 'ui/kiddogate/index'
        ]
    );
    $fw->registerFilterRule(
        -200000,
        [
            'type' => 'block',
            'quick' => true,
            'floating' => 'yes',
            'direction' => 'out',
            'log' => true,
            'to' => '<kiddogate_blocked>',
            'descr' => 'Parental Control: Block Paused / Bedtime / Quota-Exceeded Devices (Outbound)',
            '#ref' => 'ui/kiddogate/index'
        ]
    );

    // 2. Per-Profile strictly isolated App / Service / Category / Homework Mode blocks
    // Supports up to 12 completely independent child profiles with zero cross-profile rule leakage.
    for ($slot = 1; $slot <= 12; $slot++) {
        $fw->registerFilterRule(
            -199990,
            [
                'type' => 'block',
                'quick' => true,
                'floating' => 'yes',
                'direction' => 'in',
                'log' => true,
                'from' => "<kg_src_{$slot}>",
                'to' => "<kg_dst_{$slot}>",
                'descr' => "Parental Control: Profile #{$slot} Restricted Apps & Categories (Isolated)",
                '#ref' => 'ui/kiddogate/profiles'
            ]
        );
    }

    // 3. QUIC (UDP 443) & DNS-over-TLS (Port 853) bypass prevention for app-filtered / managed devices
    $fw->registerFilterRule(
        -199985,
        [
            'type' => 'block',
            'quick' => true,
            'floating' => 'yes',
            'direction' => 'in',
            'log' => true,
            'protocol' => 'udp',
            'from' => '<kg_app_devs>',
            'to_port' => '443',
            'descr' => 'Parental Control: Block QUIC (UDP 443) for App-Filtered Devices',
            '#ref' => 'ui/kiddogate/profiles'
        ]
    );
    $fw->registerFilterRule(
        -199980,
        [
            'type' => 'block',
            'quick' => true,
            'floating' => 'yes',
            'direction' => 'in',
            'log' => true,
            'protocol' => 'tcp/udp',
            'from' => '<kg_managed_devs>',
            'to_port' => '853',
            'descr' => 'Parental Control: Block DNS-over-TLS (Port 853) Bypass for Managed Devices',
            '#ref' => 'ui/kiddogate/index'
        ]
    );
    $fw->registerFilterRule(
        -199975,
        [
            'type' => 'block',
            'quick' => true,
            'floating' => 'yes',
            'direction' => 'in',
            'log' => true,
            'ipprotocol' => 'inet6',
            'from' => '<kg_ipv6_devs>',
            'to' => '!fe80::/10',
            'descr' => 'Parental Control: Block Internet IPv6 Bypass for Managed Child Devices',
            '#ref' => 'ui/kiddogate/index'
        ]
    );

    // 4. Optional automatic Suricata Divert (IPS) anchor strictly AFTER all KiddoGate block rules (-199970).
    // Populated dynamically by kiddogated.py ONLY when Suricata IPS mode + `suricata -d 8000` are active
    // (automatically flushes for fail-open safety if Suricata stops).
    $fw->registerAnchor('kiddogate_divert/*', 'fw', -199970, 'head');
}

function kiddogate_xmlrpc_sync()
{
    $result = [];
    $result['id'] = 'kiddogate';
    $result['section'] = 'OPNsense.KiddoGate';
    $result['description'] = gettext('KiddoGate Policies');
    $result['services'] = ['kiddogate'];
    return [$result];
}
