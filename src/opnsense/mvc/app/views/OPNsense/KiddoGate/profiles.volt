<script>
    var discoveredDevicesCache = [];
    var discoveredCallerIp = "";

    function populateDeviceModalFields(idx, dev) {
        if (!dev) return;
        var defaultName = dev.hostname || dev.vendor || ("Device-" + dev.ip_address.split('.').pop());
        $("#online_device_picker").val(idx);
        $("#device\\.name").val(defaultName);
        $("#device\\.ip_address").val(dev.ip_address);
        $("#device\\.mac_address").val(dev.mac_address);
        if (dev.raw_hostname) {
            $("#device\\.tracked_hostname").val(dev.raw_hostname);
        }
        $("#device\\.auto_track_mac").prop("checked", true);
        $("#device\\.enabled").prop("checked", true);
        $("#device\\.dhcp_reservation").prop("checked", true);
    }

    window.assignDiscoveredDevice = function(idx) {
        var dev = discoveredDevicesCache[idx];
        if (!dev) {
            return false;
        }

        // Open DialogDevice modal immediately
        $("#DialogDevice").modal("show");
        populateDeviceModalFields(idx, dev);

        // Fetch fresh form template (including Child Profile dropdown options)
        var urlMap = {'frm_DialogDevice': "/api/kiddogate/settings/getDevice/"};
        mapDataToFormUI(urlMap).done(function() {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            if (typeof clearFormValidation === "function") {
                clearFormValidation('frm_DialogDevice');
            }
            populateDeviceModalFields(idx, dev);
        });

        setTimeout(function() {
            populateDeviceModalFields(idx, dev);
        }, 300);

        // Wire the Save button on DialogDevice
        $("#btn_DialogDevice_save").off("click").on("click", function() {
            saveFormToEndpoint("/api/kiddogate/settings/addDevice/", 'frm_DialogDevice', function() {
                $("#DialogDevice").modal('hide');
                $("#grid-devices").bootgrid("reload");
                if (typeof window.reloadDiscoveredDevices === "function") {
                    window.reloadDiscoveredDevices();
                }
                $("#ProfileChangeMessage").slideDown();
            }, true);
        });

        return false;
    };

    $(document).ready(function() {
        updateServiceControlUI('kiddogate');

        $("#grid-profiles").UIBootgrid({
            search: '/api/kiddogate/settings/searchProfile',
            get: '/api/kiddogate/settings/getProfile/',
            set: '/api/kiddogate/settings/setProfile/',
            add: '/api/kiddogate/settings/addProfile/',
            del: '/api/kiddogate/settings/delProfile/',
            toggle: '/api/kiddogate/settings/toggleProfile/'
        });

        $("#grid-devices").UIBootgrid({
            search: '/api/kiddogate/settings/searchDevice',
            get: '/api/kiddogate/settings/getDevice/',
            set: '/api/kiddogate/settings/setDevice/',
            add: '/api/kiddogate/settings/addDevice/',
            del: '/api/kiddogate/settings/delDevice/',
            toggle: '/api/kiddogate/settings/toggleDevice/'
        });

        $("#grid-schedules").UIBootgrid({
            search: '/api/kiddogate/settings/searchSchedule',
            get: '/api/kiddogate/settings/getSchedule/',
            set: '/api/kiddogate/settings/setSchedule/',
            add: '/api/kiddogate/settings/addSchedule/',
            del: '/api/kiddogate/settings/delSchedule/',
            toggle: '/api/kiddogate/settings/toggleSchedule/'
        });

        $("#grid-services").UIBootgrid({
            search: '/api/kiddogate/settings/searchService',
            get: '/api/kiddogate/settings/getService/',
            set: '/api/kiddogate/settings/setService/',
            add: '/api/kiddogate/settings/addService/',
            del: '/api/kiddogate/settings/delService/',
            toggle: '/api/kiddogate/settings/toggleService/'
        });

        $("#grid-feeds").UIBootgrid({
            search: '/api/kiddogate/settings/searchFeed',
            get: '/api/kiddogate/settings/getFeed/',
            set: '/api/kiddogate/settings/setFeed/',
            add: '/api/kiddogate/settings/addFeed/',
            del: '/api/kiddogate/settings/delFeed/',
            toggle: '/api/kiddogate/settings/toggleFeed/'
        });

        function renderDiscoveredDevices(filterText) {
            var tbody = $("#discovered-devices-tbody");
            tbody.empty();
            var q = (filterText || "").toLowerCase().trim();
            var matchCount = 0;

            $.each(discoveredDevicesCache, function(idx, dev) {
                var hay = ((dev.hostname || "") + " " + (dev.vendor || "") + " " + (dev.ip_address || "") + " " + (dev.mac_address || "")).toLowerCase();
                if (q && hay.indexOf(q) === -1) {
                    return;
                }
                matchCount++;

                var stateBadge = dev.online
                    ? '<span class="label label-success">{{ lang._("Online") }}</span>'
                    : '<span class="label label-default">{{ lang._("DHCP Lease") }}</span>';
                if (dev.is_randomized) {
                    stateBadge += ' <span class="label label-warning" title="{{ lang._("Locally Administered / Private Wi-Fi MAC Address") }}"><i class="fa fa-random"></i> {{ lang._("Private MAC") }}</span>';
                }
                if (dev.l7_detected) {
                    stateBadge += ' <span class="label" style="background:#7c3aed; color:#fff;" title="{{ lang._("Fingerprinted via Suricata Layer-7 TLS/QUIC/HTTP metadata") }}">L7</span>';
                }

                var actionBtn = dev.configured
                    ? '<span class="label label-info"><i class="fa fa-check"></i> ' + $('<div>').text(dev.assigned_profile_name || '{{ lang._("Assigned") }}').html() + '</span>'
                    : '<button type="button" class="btn btn-xs btn-primary act-pick-discovered" data-idx="' + idx + '" onclick="return window.assignDiscoveredDevice(' + idx + ');">' +
                      '<i class="fa fa-plus"></i> {{ lang._("Assign to Profile") }}</button>';

                if (!dev.configured && dev.suspected_relink) {
                    var sr = dev.suspected_relink;
                    actionBtn =
                        '<div style="margin-bottom:4px;">' +
                        '<button type="button" class="btn btn-xs btn-warning act-relink-device" ' +
                        'data-dev-uuid="' + $('<div>').text(sr.dev_uuid).html() + '" ' +
                        'data-mac="' + $('<div>').text(dev.mac_address).html() + '" ' +
                        'data-ip="' + $('<div>').text(dev.ip_address).html() + '" ' +
                        'title="' + $('<div>').text(sr.reason || '').html() + '">' +
                        '<i class="fa fa-refresh"></i> {{ lang._("Relink") }} → ' + $('<div>').text(sr.dev_name).html() + ' (' + sr.confidence + '%)</button>' +
                        '</div>' + actionBtn;
                }

                var isYou = (discoveredCallerIp && dev.ip_address === discoveredCallerIp);
                var youBadge = isYou ? ' <span class="label label-primary"><i class="fa fa-user"></i> {{ lang._("This Device / You") }}</span>' : '';
                var srcBadge = dev.name_source ? ' <small class="text-muted">[' + $('<div>').text(dev.name_source).html() + ']</small>' : '';

                var displayHost = (dev.hostname
                    ? '<strong>' + $('<div>').text(dev.hostname).html() + '</strong>'
                    : '<span class="text-muted"><em>{{ lang._("Unknown Hostname") }}</em></span>') + youBadge + srcBadge;

                var vendorText = dev.os_fingerprint ? (dev.vendor ? dev.vendor + " (" + dev.os_fingerprint + ")" : dev.os_fingerprint) : (dev.vendor || "");
                var displayVendor = vendorText
                    ? '<span class="text-info">' + $('<div>').text(vendorText).html() + '</span>'
                    : '<span class="text-muted">—</span>';

                var tr = '<tr>' +
                    '<td>' + stateBadge + '</td>' +
                    '<td>' + displayHost + '</td>' +
                    '<td>' + displayVendor + '</td>' +
                    '<td><code>' + $('<div>').text(dev.ip_address).html() + '</code></td>' +
                    '<td><code>' + $('<div>').text(dev.mac_address).html() + '</code></td>' +
                    '<td>' + actionBtn + '</td>' +
                    '</tr>';
                tbody.append(tr);
            });

            if (matchCount === 0) {
                tbody.html('<tr><td colspan="6" class="text-muted">{{ lang._("No matching network devices found.") }}</td></tr>');
            }
        }

        function loadDiscoveredDevices() {
            $("#discovered-devices-tbody").html('<tr><td colspan="6" class="text-muted"><i class="fa fa-spinner fa-pulse"></i> {{ lang._("Scanning ARP table, DHCP leases, and IEEE OUI vendor database...") }}</td></tr>');
            ajaxGet("/api/kiddogate/service/discoverDevices", {}, function(data, status) {
                discoveredDevicesCache = (data && data.devices) ? data.devices : [];
                discoveredCallerIp = (data && data.caller_ip) ? data.caller_ip : "";

                // Also populate quick-pick dropdown inside DialogDevice modal
                var picker = $("#online_device_picker");
                if (picker.length === 0) {
                    var pickerRow = $(
                        '<tr id="row_online_device_picker">' +
                        '<td style="width:22%"><a id="help_for_online_picker" href="#" class="showhelp"><i class="fa fa-info-circle"></i></a> {{ lang._("Pick Online Device") }}</td>' +
                        '<td style="width:78%">' +
                        '<select id="online_device_picker" class="form-control">' +
                        '<option value="">{{ lang._("-- Select an online device to auto-fill IP, MAC & Name --") }}</option>' +
                        '</select>' +
                        '<div class="hidden" data-for="help_for_online_picker">' +
                        '<small>{{ lang._("Choose a discovered network device to automatically fill in its IPv4 address, MAC address, and hostname below.") }}</small>' +
                        '</div>' +
                        '</td>' +
                        '</tr>'
                    );
                    $("#row_device\\.name").before(pickerRow);
                    picker = $("#online_device_picker");
                } else {
                    picker.find('option:not(:first)').remove();
                }

                $.each(discoveredDevicesCache, function(idx, dev) {
                    var nameLabel = dev.hostname || dev.vendor || ("Device-" + dev.ip_address.split('.').pop());
                    var vendorPart = (dev.vendor && dev.hostname) ? " [" + dev.vendor + "]" : "";
                    var optLabel = nameLabel + vendorPart + " — " + dev.ip_address + " (" + dev.mac_address + ")" + (dev.configured ? " ✓" : "");
                    picker.append($('<option>', {
                        value: idx,
                        text: optLabel
                    }));
                });

                renderDiscoveredDevices($("#discovered-search-input").val());
            });
        }

        loadDiscoveredDevices();
        window.reloadDiscoveredDevices = loadDiscoveredDevices;

        $(document).on("keyup input", "#discovered-search-input", function() {
            renderDiscoveredDevices($(this).val());
        });

        $("#btn-refresh-discovered").click(function(e) {
            e.preventDefault();
            loadDiscoveredDevices();
        });

        $(document).on("click", ".act-allow-domain", function(e) {
            e.preventDefault();
            e.stopPropagation();
            allowBlockedDomain(this, $(this).attr("data-profile") || "", $(this).attr("data-domain") || "");
        });

        $(document).on("click", ".act-relink-device", function(e) {
            e.preventDefault();
            var btn = $(this);
            var devUuid = btn.data("dev-uuid");
            var mac = btn.data("mac");
            var ip = btn.data("ip");
            btn.prop("disabled", true).html('<i class="fa fa-spinner fa-spin"></i> Relinking...');
            ajaxCall("/api/kiddogate/service/relinkDevice", {
                dev_uuid: devUuid,
                mac_address: mac,
                ip_address: ip
            }, function(data) {
                $("#grid-devices").bootgrid("reload");
                loadDiscoveredDevices();
            });
        });

        $(document).on("change", "#online_device_picker", function() {
            var idx = $(this).val();
            if (idx !== "" && discoveredDevicesCache[idx]) {
                populateDeviceModalFields(idx, discoveredDevicesCache[idx]);
            }
        });

        // Refresh discovered list whenever a device is saved or deleted
        $("#grid-devices").on("loaded.rs.jquery.bootgrid", function() {
            loadDiscoveredDevices();
        });

        function loadActivityAndHistory() {
            ajaxGet("/api/kiddogate/service/activityLogs", {}, function(data, status) {
                if (!data) return;

                // 1. Render 7-Day Screen-Time History Table
                var histHeader = $("#history-dates-tr");
                var histBody = $("#history-profiles-tbody");
                histHeader.empty();
                histBody.empty();

                var dates = data.dates || [];
                histHeader.append('<th>{{ lang._("Child Profile") }}</th>');
                histHeader.append('<th>{{ lang._("Daily Quota") }}</th>');
                $.each(dates, function(i, d) {
                    histHeader.append('<th>' + $('<div>').text(d).html() + '</th>');
                });

                var histories = data.history || [];
                if (histories.length === 0) {
                    histBody.html('<tr><td colspan="' + (dates.length + 2) + '" class="text-muted">{{ lang._("No profile screen-time history yet.") }}</td></tr>');
                } else {
                    $.each(histories, function(i, ph) {
                        var quotaLabel = ph.daily_quota_minutes > 0 ? (ph.daily_quota_minutes + " min") : "{{ lang._('Unlimited') }}";
                        var tr = '<tr><td><strong>' + $('<div>').text(ph.name).html() + '</strong></td><td>' + quotaLabel + '</td>';
                        $.each(ph.days || [], function(j, dayObj) {
                            var mins = dayObj.minutes || 0;
                            var minsLabel = (Math.round(mins) >= 60)
                                ? (Math.floor(Math.round(mins) / 60) + "h " + (Math.round(mins) % 60) + "m")
                                : (mins + " min");
                            var badgeCls = "label-default";
                            if (ph.daily_quota_minutes > 0 && mins >= ph.daily_quota_minutes) {
                                badgeCls = "label-danger";
                            } else if (mins > 0) {
                                badgeCls = "label-info";
                            }
                            tr += '<td><span class="label ' + badgeCls + '">' + minsLabel + '</span></td>';
                        });
                        tr += '</tr>';
                        histBody.append(tr);
                    });
                }

                // 2. Render ASN BGP Prefix Status & Community Category Blocklist Feeds Status
                var asn = data.asn_status || {};
                var asnServices = asn.services || {};
                var asnSummaryParts = [];
                $.each(asnServices, function(svc, count) {
                    asnSummaryParts.push(svc + ": " + count + " CIDRs");
                });
                var asnSummaryText = asnSummaryParts.length > 0 ? asnSummaryParts.join(" | ") : "{{ lang._('Using built-in ASN CIDRs (click Update BGP ASNs Now to fetch latest RIPE prefixes)') }}";
                $("#asn-updated-at").text(asn.updated_at || "Never");
                $("#asn-services-summary").text(asnSummaryText);

                var feeds = data.feeds_status || {};
                var feedsCats = feeds.categories || {};
                var feedsSummaryParts = [];
                $.each(feedsCats, function(cat, count) {
                    feedsSummaryParts.push(cat + ": " + count + " domains");
                });
                var feedsSummaryText = feedsSummaryParts.length > 0 ? feedsSummaryParts.join(" | ") : "{{ lang._('Click Update Category Feeds Now to download StevenBlack / BlocklistProject category domain lists') }}";
                $("#feeds-updated-at").text(feeds.updated_at || "Never");
                $("#feeds-categories-summary").text(feedsSummaryText);

                var suri = data.suricata_status || {};
                if (!suri.enabled) {
                    $("#suricata-l7-status-text").html('<span class="label label-default">Disabled</span> — {{ lang._("Using DNS + pf Fallback Mode (enable in General Settings to activate Layer-7 TLS/QUIC SNI inspection).") }}');
                } else if (suri.detected) {
                    $("#suricata-l7-status-text").html('<span class="label label-success">Active (IDS + Auto pf Block)</span> — ' +
                        (suri.dynamic_ip_count || 0) + ' {{ lang._("L7 server IPs dynamically enforced in pf") }} • ' +
                        (suri.l7_block_count || 0) + ' {{ lang._("recent L7 SNI/Protocol blocks") }}');
                } else {
                    $("#suricata-l7-status-text").html('<span class="label label-warning">Suricata Not Detected (DNS + pf Fallback Active)</span> — {{ lang._("Enable Services -> Intrusion Detection (IDS mode) to add automatic TLS/QUIC SNI & VPN/Torrent Layer-7 blocking.") }}');
                }

                // 3. Render Collapsible Per-Hostname Firewall (pf), Suricata L7 & Unbound DNS Blocks
                var accContainer = $("#pf-host-accordion");
                accContainer.empty();
                var hits = data.pf_hits || [];
                var dnsBlocks = data.dns_blocks || [];
                var suriBlocks = data.suricata_blocks || [];

                // Group pf counters, Suricata L7 blocks, and Unbound DNS blocks by Source Device Hostname
                var hostGroups = {};
                var hostOrder = [];
                function ensureHostGroup(hName, pName) {
                    var key = hName || "All Managed Devices";
                    if (!hostGroups[key]) {
                        hostGroups[key] = {
                            hostname: key,
                            profile: pName || "Global",
                            total_packets: 0,
                            total_bytes: 0,
                            pf_rules: [],
                            dns_items: [],
                            suri_items: []
                        };
                        hostOrder.push(key);
                    }
                    return hostGroups[key];
                }

                $.each(hits, function(i, h) {
                    var grp = ensureHostGroup(h.hostname, h.profile);
                    grp.total_packets += (h.packets || 0);
                    grp.total_bytes += (h.bytes || 0);
                    grp.pf_rules.push(h);
                });

                $.each(dnsBlocks, function(i, db) {
                    var grp = ensureHostGroup(db.hostname, db.profile);
                    grp.dns_items.push(db);
                });

                $.each(suriBlocks, function(i, sb) {
                    var grp = ensureHostGroup(sb.hostname, sb.profile);
                    grp.suri_items.push(sb);
                });

                if (hostOrder.length === 0) {
                    accContainer.html('<div class="alert alert-warning">{{ lang._("No active firewall rules or DNS blocks found. Assign a device to a profile first.") }}</div>');
                } else {
                    $.each(hostOrder, function(idx, hKey) {
                        var g = hostGroups[hKey];
                        var collapseId = "pc-host-collapse-" + idx;
                        var totalKb = (g.total_bytes / 1024.0).toFixed(1) + " KB";
                        var pktBadgeCls = g.total_packets > 0 ? "label-warning" : "label-default";

                        function buildDetailsDrawer(detailId, detailsArr, isDns) {
                            if (!detailsArr || detailsArr.length === 0) return "";
                            var activeRowsHtml = "";
                            var ruleRowsHtml = "";
                            var activeCount = 0;
                            $.each(detailsArr, function(k, item) {
                                var hasHit = item.packets && item.packets > 0;
                                if (hasHit) activeCount++;
                                var ikb = ((item.bytes || 0) / 1024.0).toFixed(1) + " KB";
                                var hitCol = hasHit
                                    ? '<span class="label label-warning">' + item.packets + ' pkts (' + ikb + ')</span>'
                                    : '<span class="text-muted">Enforced (0 pkts)</span>';
                                var svcCls = hasHit ? "label-danger" : "label-info";
                                var svcBadge = item.service ? '<span class="label ' + svcCls + '">' + $('<div>').text(item.service).html() + '</span>' : '—';
                                var resHost = item.resolved_host ? $('<div>').text(item.resolved_host).html() : '';
                                var escA = function(s) { return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); };
                                var safeU = (item.url && /^https?:\/\//i.test(String(item.url).trim())) ? String(item.url).trim() : '';
                                var urlLink = safeU
                                    ? '<a href="' + escA(safeU) + '" target="_blank" rel="noopener noreferrer" class="text-info"><i class="fa fa-external-link"></i> ' + $('<div>').text(safeU).html() + '</a>'
                                    : '<span class="text-muted">—</span>';
                                var hostAndUrl = (resHost ? '<div><strong>' + resHost + '</strong></div>' : '') + '<div>' + urlLink + '</div>';
                                var fullIpTooltip = item.all_ips ? ' title="' + escA(item.all_ips) + '"' : '';

                                var rowHtml = '<tr>' +
                                    '<td style="font-family:monospace; font-size:90%;"' + fullIpTooltip + '><strong>' + $('<div>').text(item.target || "").html() + '</strong></td>' +
                                    '<td>' + svcBadge + '</td>' +
                                    '<td style="font-family:monospace; font-size:88%;">' + hostAndUrl + '</td>' +
                                    '<td style="width:11em;">' + hitCol + '</td>' +
                                    '</tr>';
                                if (hasHit) {
                                    activeRowsHtml += rowHtml;
                                } else {
                                    ruleRowsHtml += rowHtml;
                                }
                            });

                            var activeSection = activeCount > 0
                                ? '<div style="margin-bottom:10px;">' +
                                      '<div style="margin-bottom:4px; font-weight:bold; font-size:90%;" class="text-warning">' +
                                          '<i class="fa fa-bolt"></i> {{ lang._("Actively Blocked Connection Attempts from This Device:") }} (' + activeCount + ')' +
                                      '</div>' +
                                      '<table class="table table-condensed table-bordered table-hover" style="margin-bottom:0;">' +
                                          '<thead><tr>' +
                                              '<th style="width:24%;">{{ lang._("Blocked Public IP : Port") }}</th>' +
                                              '<th style="width:24%;">{{ lang._("Matched App / Category") }}</th>' +
                                              '<th>{{ lang._("Resolved Hostname (PTR) & URL") }}</th>' +
                                              '<th style="width:11em;">{{ lang._("Blocked Traffic") }}</th>' +
                                          '</tr></thead>' +
                                          '<tbody>' + activeRowsHtml + '</tbody>' +
                                      '</table>' +
                                  '</div>'
                                : '';

                            var ruleSection = ruleRowsHtml !== ""
                                ? '<div>' +
                                      '<div style="margin-bottom:4px; font-weight:bold; font-size:90%;" class="text-info">' +
                                          '<i class="fa fa-list-ul"></i> ' + (isDns ? '{{ lang._("Enforced Blocked Domains & URLs in Unbound DNS View:") }}' : '{{ lang._("Enforced Blocked Destination IPs / Subnets, Hostnames & URLs in Firewall Rule:") }}') +
                                      '</div>' +
                                      '<div style="max-height:240px; overflow-y:auto;">' +
                                          '<table class="table table-condensed table-bordered table-hover" style="margin-bottom:0;">' +
                                              '<thead><tr>' +
                                                  '<th style="width:24%;">' + (isDns ? '{{ lang._("Blocked Domain") }}' : '{{ lang._("Public IP / CIDR Subnet") }}') + '</th>' +
                                                  '<th style="width:24%;">{{ lang._("App / Category") }}</th>' +
                                                  '<th>{{ lang._("Resolved Hostname & URL") }}</th>' +
                                                  '<th style="width:11em;">{{ lang._("Status") }}</th>' +
                                              '</tr></thead>' +
                                              '<tbody>' + ruleRowsHtml + '</tbody>' +
                                          '</table>' +
                                      '</div>' +
                                  '</div>'
                                : '';

                            return '<tr id="' + detailId + '" style="display:none;">' +
                                '<td colspan="4" style="padding:10px 18px; border-top:none;">' +
                                    activeSection +
                                    ruleSection +
                                '</td>' +
                            '</tr>';
                        }

                        var pfRows = "";
                        $.each(g.pf_rules, function(j, r) {
                            var rKb = ((r.bytes || 0) / 1024.0).toFixed(1) + " KB";
                            var rCls = r.packets > 0 ? "label-warning" : "label-default";
                            var rDetails = r.details || [];
                            var rDetId = "pc-rule-det-" + idx + "-pf-" + j;
                            var hasDet = rDetails.length > 0;
                            var expandHint = hasDet
                                ? ' <span class="label label-info" style="margin-left:6px;"><i class="fa fa-search-plus"></i> ' + rDetails.length + ' IPs/CIDRs</span>'
                                : '';
                            var rowClick = hasDet
                                ? ' style="cursor:pointer;" onclick="$(\'#' + rDetId + '\').fadeToggle(120); $(this).find(\'.pc-rchev\').toggleClass(\'fa-caret-right fa-caret-down\');"'
                                : '';
                            var caretIcon = hasDet ? '<i class="fa fa-caret-right text-info pc-rchev" style="margin-right:6px;"></i>' : '';

                            pfRows += '<tr' + rowClick + '>' +
                                '<td style="width:13em;"><span class="label label-danger"><i class="fa fa-fire"></i> pf Firewall</span></td>' +
                                '<td style="font-family:monospace; font-size:90%;">' + caretIcon + $('<div>').text(r.rule || "").html() + expandHint + '</td>' +
                                '<td style="width:10em;"><span class="label ' + rCls + '">' + (r.packets || 0) + ' pkts</span></td>' +
                                '<td style="width:9em;">' + rKb + '</td>' +
                                '</tr>' +
                                (hasDet ? buildDetailsDrawer(rDetId, rDetails, false) : '');
                        });

                        var dnsRows = "";
                        $.each(g.dns_items, function(j, d) {
                            var isQueryHit = d.action !== "Active Unbound DNS Policy";
                            var actBadge = isQueryHit
                                ? '<span class="label ' + ((d.action || "").indexOf("SafeSearch") !== -1 ? 'label-primary' : 'label-warning') + '"><i class="fa fa-ban"></i> ' + $('<div>').text(d.action).html() + '</span>'
                                : '<span class="label label-success"><i class="fa fa-shield"></i> Unbound DNS View</span>';
                            var hitText = isQueryHit
                                ? '<span class="label label-warning">' + (d.hits || 0) + ' blocked</span>'
                                : '<span class="label label-primary">' + (d.hits || 0) + ' zones</span>';
                            var dDetails = d.details || [];
                            var dDetId = "pc-rule-det-" + idx + "-dns-" + j;
                            var hasDet = dDetails.length > 0;
                            var expandHint = hasDet
                                ? ' <span class="label label-info" style="margin-left:6px;"><i class="fa fa-search-plus"></i> View Domains</span>'
                                : '';
                            var rowClick = hasDet
                                ? ' style="cursor:pointer;" onclick="$(\'#' + dDetId + '\').fadeToggle(120); $(this).find(\'.pc-rchev\').toggleClass(\'fa-caret-right fa-caret-down\');"'
                                : '';
                            var caretIcon = hasDet ? '<i class="fa fa-caret-right text-info pc-rchev" style="margin-right:6px;"></i>' : '';
                            var domMain = $('<div>').text(d.domain || "").html();
                            var allowBtnHtml = "";
                            if (isQueryHit) {
                                var escAttr = function(s) { return $('<div>').text(s || "").html().replace(/"/g, '&quot;').replace(/'/g, '&#39;'); };
                                if (d.url) {
                                    domMain = '<strong>' + domMain + '</strong> <a href="' + escAttr(d.url) + '" target="_blank" rel="noopener noreferrer" class="text-info" style="margin-left:6px;"><i class="fa fa-external-link"></i></a>';
                                }
                                allowBtnHtml = ' <button type="button" class="btn btn-xs btn-success act-allow-domain" style="margin-left:8px;" data-profile="' + escAttr(g.profile || '') + '" data-domain="' + escAttr(d.domain || '') + '"><i class="fa fa-check"></i> {{ lang._("+ Allow") }}</button>';
                            }
                            var reasonLine = d.reason ? '<div class="text-muted" style="font-family:sans-serif; font-size:86%; margin-top:2px;">' + $('<div>').text(d.reason).html() + '</div>' : '';

                            dnsRows += '<tr' + rowClick + '>' +
                                '<td style="width:15em;">' + actBadge + '</td>' +
                                '<td style="font-family:monospace; font-size:90%;">' + caretIcon + domMain + allowBtnHtml + expandHint + reasonLine + '</td>' +
                                '<td style="width:10em;">' + hitText + '</td>' +
                                '<td style="width:9em;"><small class="text-muted">' + $('<div>').text(d.last_seen || "").html() + '</small></td>' +
                                '</tr>' +
                                (hasDet ? buildDetailsDrawer(dDetId, dDetails, true) : '');
                        });

                        var suriRows = "";
                        var suriTotal = (g.suri_items || []).length;
                        var suriExtraCls = "pc-suri-extra-" + idx;
                        $.each(g.suri_items || [], function(j, sb) {
                            var escAttrS = function(s) { return $('<div>').text(s || "").html().replace(/"/g, '&quot;').replace(/'/g, '&#39;'); };
                            var sniMain = '<strong>' + $('<div>').text(sb.sni || "").html() + '</strong>';
                            var allowSuri = (sb.url && sb.sni && sb.sni.indexOf(" ") === -1)
                                ? ' <button type="button" class="btn btn-xs btn-success act-allow-domain" style="margin-left:8px;" data-profile="' + escAttrS(g.profile || '') + '" data-domain="' + escAttrS(sb.sni || '') + '"><i class="fa fa-check"></i> {{ lang._("+ Allow") }}</button>'
                                : '';
                            var detailSub = '<div class="text-muted" style="font-family:sans-serif; font-size:86%; margin-top:2px;">' +
                                $('<div>').text((sb.layer || "L7") + " • " + (sb.reason || "") + " • Blocked Server " + (sb.dst_ip || "")).html() +
                                '</div>';
                            var hitLbl = (sb.hits && sb.hits > 1) ? ('State Killed ×' + sb.hits) : 'State Killed';
                            var extraAttr = (j >= 10) ? (' class="' + suriExtraCls + '" style="display:none;"') : '';
                            suriRows += '<tr' + extraAttr + '>' +
                                '<td style="width:15em;"><span class="label" style="background:#7c3aed;"><i class="fa fa-eye"></i> Suricata L7</span></td>' +
                                '<td style="font-family:monospace; font-size:90%;">' + sniMain + allowSuri + detailSub + '</td>' +
                                '<td style="width:10em;"><span class="label label-danger">' + hitLbl + '</span></td>' +
                                '<td style="width:9em;"><small class="text-muted">' + $('<div>').text(sb.timestamp || "").html() + '</small></td>' +
                                '</tr>';
                        });
                        if (suriTotal > 10) {
                            suriRows += '<tr style="cursor:pointer;" onclick="$(\'.' + suriExtraCls + '\').show(); $(this).remove();">' +
                                '<td colspan="4" class="text-center text-info" style="padding:6px;"><strong><i class="fa fa-angle-double-down"></i> Show ' + (suriTotal - 10) + ' more Suricata L7 blocks</strong></td>' +
                                '</tr>';
                        }

                        var panelHtml =
                            '<div class="panel panel-default" style="margin-bottom: 8px;">' +
                                '<div class="panel-heading" style="cursor: pointer; padding: 10px 14px;" onclick="$(\'#' + collapseId + '\').slideToggle(150); $(this).find(\'.pc-chev\').toggleClass(\'fa-chevron-right fa-chevron-down\');">' +
                                    '<div class="clearfix">' +
                                        '<div class="pull-left">' +
                                            '<i class="fa fa-chevron-right text-muted pc-chev" style="margin-right:6px;"></i> ' +
                                            '<strong><i class="fa fa-laptop text-info"></i> ' + $('<div>').text(g.hostname).html() + '</strong> ' +
                                            '<span class="label label-primary" style="margin-left:6px;">' + $('<div>').text(g.profile).html() + '</span>' +
                                        '</div>' +
                                        '<div class="pull-right">' +
                                            '<span class="label ' + pktBadgeCls + '" style="margin-right:6px;">' + g.total_packets + ' pf pkts (' + totalKb + ')</span>' +
                                            '<span class="label label-info">' + g.pf_rules.length + ' FW / ' + g.dns_items.length + ' DNS' + ((g.suri_items && g.suri_items.length > 0) ? (' / ' + g.suri_items.length + ' L7') : '') + '</span> ' +
                                            '<small class="text-muted" style="margin-left:6px;">{{ lang._("Click to expand") }}</small>' +
                                        '</div>' +
                                    '</div>' +
                                '</div>' +
                                '<div id="' + collapseId + '" class="pc-host-body" style="display: none;">' +
                                    '<div class="panel-body" style="padding: 0;">' +
                                        '<table class="table table-condensed table-hover table-striped" style="margin-bottom: 0;">' +
                                            '<thead>' +
                                                '<tr>' +
                                                    '<th style="width: 15em;">{{ lang._("Layer / Action") }}</th>' +
                                                    '<th>{{ lang._("Firewall Rule / Blocked DNS / Suricata L7 SNI") }}</th>' +
                                                    '<th style="width: 10em;">{{ lang._("Blocked Hits") }}</th>' +
                                                    '<th style="width: 9em;">{{ lang._("Volume / Status") }}</th>' +
                                                '</tr>' +
                                            '</thead>' +
                                            '<tbody>' + suriRows + dnsRows + pfRows + '</tbody>' +
                                        '</table>' +
                                    '</div>' +
                                '</div>' +
                            '</div>';

                        accContainer.append(panelHtml);
                    });
                }

                // 3b. Render Top Sites, Category Breakdown & 24h Hourly Timeline per Child Profile
                var topContainer = $("#top-sites-container");
                topContainer.empty();
                var topSites = data.top_sites || [];
                var catBreak = data.category_breakdown || {};
                var histByName = {};
                $.each(data.history || [], function(hi, hObj) {
                    if (hObj && hObj.name) histByName[hObj.name] = hObj;
                });
                var catColors = { Video: "#e11d48", Gaming: "#7c3aed", Social: "#d97706", Education: "#059669", Web: "#0284c7" };
                function fmtBytesWeb(b) {
                    if (!b || b <= 0) return "";
                    if (b >= 1073741824) return (b / 1073741824).toFixed(1) + " GB";
                    if (b >= 1048576) return Math.round(b / 1048576) + " MB";
                    if (b >= 1024) return Math.round(b / 1024) + " KB";
                    return b + " B";
                }
                function fmtMinsWeb(m) {
                    m = Math.round(m || 0);
                    if (m <= 0) return "";
                    if (m < 60) return m + "m";
                    var h = Math.floor(m / 60), r = m % 60;
                    return r > 0 ? (h + "h " + r + "m") : (h + "h");
                }
                if (topSites.length === 0) {
                    topContainer.html('<div class="text-muted" style="margin-bottom:14px;">{{ lang._("No allowed DNS/L7 site telemetry recorded yet today.") }}</div>');
                } else {
                    var cardsHtml = '<div class="row">';
                    $.each(topSites, function(ti, tsObj) {
                        var cats = catBreak[tsObj.profile] || [];
                        var catBarHtml = "";
                        if (cats.length > 0) {
                            catBarHtml += '<div style="display:flex;height:8px;border-radius:6px;overflow:hidden;background:#e5e7eb;margin-bottom:5px;">';
                            var legHtml = '<div style="margin-bottom:8px;font-size:11px;">';
                            $.each(cats, function(ci, cItem) {
                                if (cItem.pct > 0) {
                                    var col = catColors[cItem.category] || "#0284c7";
                                    catBarHtml += '<div title="' + cItem.category + ' ' + cItem.pct + '%" style="flex:' + cItem.pct + ';background:' + col + ';"></div>';
                                    legHtml += '<span style="margin-right:10px;"><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:' + col + ';margin-right:4px;"></span>' + cItem.category + ' <strong>' + cItem.pct + '%</strong></span>';
                                }
                            });
                            catBarHtml += '</div>' + legHtml + '</div>';
                        }
                        var hrHtml = "";
                        var hObj = histByName[tsObj.profile];
                        if (hObj && Array.isArray(hObj.hourly_today) && hObj.hourly_today.length === 24) {
                            var maxH = 15;
                            $.each(hObj.hourly_today, function(_, v) { if (v > maxH) maxH = v; });
                            hrHtml += '<div style="margin-top:8px;padding-top:6px;border-top:1px solid rgba(128,128,128,0.2);">' +
                                '<div style="font-size:10px;opacity:0.7;margin-bottom:3px;">24h Activity Timeline (00:00 – 23:00)</div>' +
                                '<div style="display:flex;align-items:flex-end;height:28px;gap:2px;">';
                            $.each(hObj.hourly_today, function(hIdx, v) {
                                var pct = v > 0 ? Math.max(14, Math.round((v / maxH) * 100)) : 6;
                                var bg = v > 0 ? "#0d9488" : "rgba(128,128,128,0.22)";
                                hrHtml += '<div title="' + String(hIdx).padStart(2, "0") + ':00 — ' + Math.round(v) + 'm" style="flex:1;height:' + pct + '%;background:' + bg + ';border-radius:2px;"></div>';
                            });
                            hrHtml += '</div><div style="display:flex;justify-content:space-between;font-size:9px;opacity:0.65;margin-top:2px;"><span>12a</span><span>6a</span><span>12p</span><span>6p</span><span>11p</span></div></div>';
                        }
                        var badges = "";
                        $.each(tsObj.sites || [], function(si, sItem) {
                            var col = catColors[sItem.category] || "#0284c7";
                            var mTxt = fmtMinsWeb(sItem.minutes);
                            var bTxt = fmtBytesWeb(sItem.bytes);
                            var metric = [mTxt, bTxt].filter(Boolean).join(" · ") || (sItem.queries + " hits");
                            badges += '<span class="label" style="display:inline-block;margin:2px 4px 2px 0;padding:5px 8px;font-size:85%;background:' + col + ';color:#fff;">' +
                                $('<div>').text(sItem.site).html() + ' <span class="badge" style="background:rgba(0,0,0,0.25);color:#fff;">' + metric + '</span></span>';
                        });
                        cardsHtml += '<div class="col-md-6" style="margin-bottom:10px;">' +
                            '<div class="panel panel-default" style="margin-bottom:0;">' +
                            '<div class="panel-heading" style="padding:7px 12px;"><strong><i class="fa fa-child text-info"></i> ' + $('<div>').text(tsObj.profile).html() + '</strong></div>' +
                            '<div class="panel-body" style="padding:10px 12px;">' + catBarHtml + badges + hrHtml + '</div>' +
                            '</div></div>';
                    });
                    cardsHtml += '</div>';
                    topContainer.html(cardsHtml);
                }

                // 3c. Render Live Active Kid Connections
                var liveTbody = $("#live-connections-tbody");
                liveTbody.empty();
                var liveConns = data.live_connections || [];
                if (liveConns.length === 0) {
                    liveTbody.html('<tr><td colspan="6" class="text-muted">{{ lang._("No active kid device connections right now.") }}</td></tr>');
                } else {
                    $.each(liveConns, function(li, lc) {
                        var cCol = catColors[lc.category] || "#0284c7";
                        liveTbody.append(
                            '<tr>' +
                            '<td><strong>' + $('<div>').text(lc.profile || "").html() + '</strong></td>' +
                            '<td>' + $('<div>').text(lc.device || lc.src_ip || "").html() + ' <small class="text-muted">(' + $('<div>').text(lc.src_ip || "").html() + ')</small></td>' +
                            '<td><strong>' + $('<div>').text(lc.app || lc.dst || "").html() + '</strong></td>' +
                            '<td><span class="label" style="background:' + cCol + ';color:#fff;">' + $('<div>').text(lc.category || "Web").html() + '</span></td>' +
                            '<td><code>' + $('<div>').text((lc.proto || "TCP") + " (" + (lc.flows || 1) + ")").html() + '</code></td>' +
                            '<td>' + fmtBytesWeb(lc.bytes) + '</td>' +
                            '</tr>'
                        );
                    });
                }

                // 3d. Render Clean Recent Blocked Sites Feed (matching Mobile App: deduplicated, newest-first, no SafeSearch, 1-click + Allow)
                var cleanBlkTbody = $("#recent-blocked-sites-tbody");
                var cleanBlkCountEl = $("#recent-blocked-count");
                if (cleanBlkTbody.length) {
                    var hideNoiseWeb = !!window._kgHideNoiseWeb;
                    function shortReasonWeb(item) {
                        var comb = ((item.action || "") + " " + (item.reason || "") + " " + (item.layer || "")).toLowerCase();
                        var dom = (item.domain || "").toLowerCase();
                        if (comb.indexOf("private relay") !== -1 || dom.indexOf("mask.icloud.com") !== -1) return "Private Relay";
                        if (comb.indexOf("doh") !== -1 || dom === "dns.google" || dom === "cloudflare-dns.com" || dom === "dns.quad9.net") return "DoH Bypass";
                        var am = ((item.action || "") + " " + (item.reason || "")).match(/App:\s*([A-Za-z0-9 .+/&-]+)/i);
                        if (am) {
                            var ra = am[1].trim().replace(/\s+filter.*$/i, "");
                            var pm = { tiktok: "TikTok", youtube: "YouTube", chatgpt: "ChatGPT", whatsapp: "WhatsApp" };
                            return "App: " + (pm[ra.toLowerCase()] || ra);
                        }
                        if (comb.indexOf("tracker") !== -1 || comb.indexOf("ads") !== -1 || dom.indexOf("weborama") !== -1) return "Ads / Tracker";
                        var cm = ((item.action || "") + " " + (item.reason || "")).match(/Category:\s*([A-Za-z0-9 .+/&-]+)/i);
                        if (cm) return cm[1].trim().replace(/\s+filter.*$/i, "");
                        if (comb.indexOf("custom") !== -1) return "Custom Block";
                        if (comb.indexOf("vpn") !== -1 || comb.indexOf("tor") !== -1 || comb.indexOf("proxy") !== -1) return "VPN / Proxy";
                        return item.layer || "Blocked";
                    }
                    function isNoiseWeb(item) {
                        var tag = shortReasonWeb(item);
                        return tag === "Private Relay" || tag === "DoH Bypass" || tag === "Ads / Tracker";
                    }
                    var dedupWeb = {};
                    $.each(dnsBlocks, function(_, d) {
                        if (!d.domain || d.action === "Active Unbound DNS Policy") return;
                        if (((d.action || "") + " " + (d.reason || "")).toLowerCase().indexOf("safesearch") !== -1) return;
                        var dk = (d.profile || "").toLowerCase() + "|" + (d.domain || "").toLowerCase();
                        var ex = dedupWeb[dk];
                        var tsV = Number(d.ts || 0), hV = Math.max(1, Number(d.hits || 1));
                        if (!ex) {
                            dedupWeb[dk] = { profile: d.profile || "LAN", domain: d.domain, action: d.action || "", reason: d.reason || "", layer: "DNS Filter", ts: tsV, timestamp: d.last_seen || "", hits: hV };
                        } else {
                            ex.hits += hV;
                            if (tsV > ex.ts) { ex.ts = tsV; ex.timestamp = d.last_seen || ex.timestamp; }
                        }
                    });
                    $.each(suriBlocks, function(_, sb) {
                        if (!sb.sni) return;
                        var dk = (sb.profile || "").toLowerCase() + "|" + (sb.sni || "").toLowerCase();
                        var ex = dedupWeb[dk];
                        var tsV = Number(sb.ts || 0), hV = Math.max(1, Number(sb.hits || 1));
                        if (!ex) {
                            dedupWeb[dk] = { profile: sb.profile || "LAN", domain: sb.sni, action: "", reason: sb.reason || "", layer: sb.layer || "Suricata L7", ts: tsV, timestamp: sb.timestamp || "", hits: hV };
                        } else {
                            ex.hits += hV;
                            if (tsV > ex.ts) { ex.ts = tsV; ex.timestamp = sb.timestamp || ex.timestamp; }
                        }
                    });
                    var cleanList = Object.keys(dedupWeb).map(function(k) { return dedupWeb[k]; }).sort(function(a, b) {
                        if ((b.ts || 0) !== (a.ts || 0)) return (b.ts || 0) - (a.ts || 0);
                        return (b.timestamp || "").localeCompare(a.timestamp || "");
                    });
                    var noiseCntWeb = cleanList.filter(isNoiseWeb).length;
                    var shownClean = hideNoiseWeb ? cleanList.filter(function(x) { return !isNoiseWeb(x); }) : cleanList;
                    cleanBlkCountEl.text(shownClean.length);
                    $("#btn-toggle-noise-web").html(hideNoiseWeb ? ('<i class="fa fa-eye"></i> Show Noise (' + noiseCntWeb + ')') : ('<i class="fa fa-eye-slash"></i> Hide Noise (' + noiseCntWeb + ')'));
                    cleanBlkTbody.empty();
                    if (shownClean.length === 0) {
                        cleanBlkTbody.html('<tr><td colspan="5" class="text-muted">{{ lang._("No blocked sites to display.") }}</td></tr>');
                    } else {
                        var escAttrW = function(s) { return $('<div>').text(s || "").html().replace(/"/g, '&quot;').replace(/'/g, '&#39;'); };
                        $.each(shownClean.slice(0, 30), function(_, item) {
                            var rTag = shortReasonWeb(item);
                            var hitPill = item.hits > 1 ? ' <span class="label label-danger">×' + item.hits + '</span>' : '';
                            cleanBlkTbody.append(
                                '<tr>' +
                                '<td><strong>' + $('<div>').text(item.domain).html() + '</strong>' + hitPill + '</td>' +
                                '<td><span class="label label-primary">' + $('<div>').text(item.profile).html() + '</span></td>' +
                                '<td><span class="label label-default">' + $('<div>').text(rTag).html() + '</span></td>' +
                                '<td><small class="text-muted">' + $('<div>').text(item.timestamp || "—").html() + '</small></td>' +
                                '<td style="text-align:right;"><button type="button" class="btn btn-xs btn-success act-allow-domain" data-profile="' + escAttrW(item.profile) + '" data-domain="' + escAttrW(item.domain) + '"><i class="fa fa-check"></i> {{ lang._("+ Allow") }}</button></td>' +
                                '</tr>'
                            );
                        });
                    }
                }

                // 4. Render Activity & Security Alerts Event Log
                var eventsTbody = $("#activity-events-tbody");
                eventsTbody.empty();
                var events = data.events || [];
                if (events.length === 0) {
                    eventsTbody.html('<tr><td colspan="4" class="text-muted">{{ lang._("No policy or security events logged yet.") }}</td></tr>');
                } else {
                    $.each(events, function(i, ev) {
                        var typeCls = "label-info";
                        if ((ev.type || "").indexOf("PAUSED") !== -1 || (ev.type || "").indexOf("QUOTA") !== -1 || (ev.type || "").indexOf("Alert") !== -1 || (ev.type || "").indexOf("Randomized") !== -1) {
                            typeCls = "label-danger";
                        } else if ((ev.type || "").indexOf("BEDTIME") !== -1 || (ev.type || "").indexOf("HOMEWORK") !== -1) {
                            typeCls = "label-warning";
                        } else if ((ev.type || "").indexOf("ALLOWED") !== -1) {
                            typeCls = "label-success";
                        }
                        eventsTbody.append(
                            '<tr>' +
                            '<td><small>' + $('<div>').text(ev.timestamp || "").html() + '</small></td>' +
                            '<td><strong>' + $('<div>').text(ev.profile || "").html() + '</strong></td>' +
                            '<td><span class="label ' + typeCls + '">' + $('<div>').text(ev.type || "").html() + '</span></td>' +
                            '<td>' + $('<div>').text(ev.detail || "").html() + '</td>' +
                            '</tr>'
                        );
                    });
                }
            });
        }

        loadActivityAndHistory();

        $("#btn-refresh-activity").click(function(e) {
            e.preventDefault();
            loadActivityAndHistory();
        });

        $("#btn-clear-logs").click(function(e) {
            e.preventDefault();
            var $btn = $(this);
            $btn.prop("disabled", true);
            ajaxCall("/api/kiddogate/service/clearLogs", {}, function(data, status) {
                $btn.prop("disabled", false);
                loadActivityAndHistory();
            });
        });

        window.allowBlockedDomain = function(btnEl, profileName, domain) {
            if (!profileName || !domain) return;
            var $btn = $(btnEl);
            $btn.prop("disabled", true).html('<i class="fa fa-spinner fa-pulse"></i>');
            ajaxCall("/api/kiddogate/service/allowDomain", {profile: profileName, domain: domain}, function(data, status) {
                $btn.removeClass("btn-success").addClass("btn-default").html('<i class="fa fa-check"></i> {{ lang._("Allowed") }}');
                loadActivityAndHistory();
            });
        };

        $("#btn-update-asn").click(function(e) {
            e.preventDefault();
            var $btn = $(this);
            $btn.prop("disabled", true).find("i").addClass("fa-spin");
            ajaxCall("/api/kiddogate/service/updateAsn", {}, function(data, status) {
                $btn.prop("disabled", false).find("i").removeClass("fa-spin");
                loadActivityAndHistory();
            });
        });

        $("#btn-update-feeds, #btn-update-feeds-tab").click(function(e) {
            e.preventDefault();
            var $btn = $(this);
            $btn.prop("disabled", true).find("i").addClass("fa-spin");
            ajaxCall("/api/kiddogate/service/updateFeeds", {}, function(data, status) {
                $btn.prop("disabled", false).find("i").removeClass("fa-spin");
                loadActivityAndHistory();
            });
        });

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function() {
                const dfObj = new $.Deferred();
                dfObj.resolve();
                return dfObj;
            },
            onAction: function(data, status) {
                updateServiceControlUI('kiddogate');
            }
        });
    });
</script>

<style>
  #maintabs > li.active > a,
  #maintabs > li.active > a:hover,
  #maintabs > li.active > a:focus {
    background: rgba(56, 189, 248, 0.16) !important;
    color: #38bdf8 !important;
    border-top: 3px solid #38bdf8 !important;
    font-weight: 700 !important;
  }
</style>
<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#tab_profiles"><i class="fa fa-users"></i> {{ lang._('Child Profiles') }}</a></li>
    <li><a data-toggle="tab" href="#tab_devices"><i class="fa fa-laptop"></i> {{ lang._('Devices (IP / MAC)') }}</a></li>
    <li><a data-toggle="tab" href="#tab_schedules"><i class="fa fa-clock-o"></i> {{ lang._('Time Schedules & Bedtimes') }}</a></li>
    <li><a data-toggle="tab" href="#tab_feeds"><i class="fa fa-list-alt"></i> {{ lang._('Community Blocklist Feeds') }}</a></li>
    <li><a data-toggle="tab" href="#tab_services"><i class="fa fa-ban"></i> {{ lang._('Custom App / Service Signatures') }}</a></li>
    <li><a data-toggle="tab" href="#tab_activity"><i class="fa fa-bar-chart"></i> {{ lang._('Activity Logs, 7-Day Screen Time & ASNs') }}</a></li>
</ul>

<div class="tab-content content-box">
    <!-- Profiles Tab -->
    <div id="tab_profiles" class="tab-pane fade in active" style="padding: 15px;">
        <p class="text-muted">
            {{ lang._('Create a profile for each child or device group. Assign daily screen-time quotas, content categories (adult, gambling, malware, social, gaming, streaming), and specific apps (tiktok, youtube, discord, roblox, fortnite, instagram, snapchat, steam, twitch, netflix, reddit).') }}
        </p>
        <table id="grid-profiles" class="table table-condensed table-hover table-striped" data-editDialog="DialogProfile" data-editAlert="ProfileChangeMessage">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="name" data-type="string">{{ lang._('Child / Profile Name') }}</th>
                    <th data-column-id="paused" data-width="6em" data-type="string" data-formatter="boolean">{{ lang._('Paused') }}</th>
                    <th data-column-id="homework_mode" data-width="8em" data-type="string" data-formatter="boolean">{{ lang._('Homework Mode') }}</th>
                    <th data-column-id="daily_quota_minutes" data-width="9em" data-type="string">{{ lang._('Weekday Quota (min)') }}</th>
                    <th data-column-id="weekend_quota_minutes" data-width="9em" data-type="string">{{ lang._('Weekend Quota (min)') }}</th>
                    <th data-column-id="blocked_categories" data-type="string">{{ lang._('Blocked Categories') }}</th>
                    <th data-column-id="blocked_services" data-type="string">{{ lang._('Blocked Apps') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                    <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
    </div>

    <!-- Devices Tab -->
    <div id="tab_devices" class="tab-pane fade" style="padding: 15px;">
        <p class="text-muted">
            {{ lang._('Map child devices by IPv4 and optional MAC address to a Child Profile. If a MAC address is specified, the daemon automatically tracks ARP table IP updates.') }}
        </p>

        <div class="panel panel-default" style="margin-bottom: 18px;">
            <div class="panel-heading clearfix">
                <h4 class="panel-title pull-left" style="padding-top: 6px;">
                    <i class="fa fa-wifi text-success"></i> {{ lang._('Discovered Online Network Devices (ARP & DHCP Leases)') }}
                </h4>
                <div class="pull-right form-inline">
                    <input type="text" id="discovered-search-input" class="form-control input-sm" style="width: 240px; display: inline-block; margin-right: 8px;" placeholder="{{ lang._('Filter by name, vendor, IP or MAC...') }}" />
                    <button id="btn-refresh-discovered" type="button" class="btn btn-sm btn-default">
                        <i class="fa fa-refresh"></i> {{ lang._('Rescan Network') }}
                    </button>
                </div>
            </div>
            <div class="panel-body" style="max-height: 240px; overflow-y: auto; padding: 0;">
                <table class="table table-condensed table-hover table-striped" style="margin-bottom: 0;">
                    <thead>
                        <tr>
                            <th style="width: 8em;">{{ lang._('Status') }}</th>
                            <th>{{ lang._('Hostname') }}</th>
                            <th>{{ lang._('Manufacturer / Vendor') }}</th>
                            <th>{{ lang._('IPv4 Address') }}</th>
                            <th>{{ lang._('MAC Address') }}</th>
                            <th style="width: 12em;">{{ lang._('Quick Action') }}</th>
                        </tr>
                    </thead>
                    <tbody id="discovered-devices-tbody">
                        <tr><td colspan="6" class="text-muted">{{ lang._('Loading online devices...') }}</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <style>
            #devices .tabulator, #devices .tabulator-tableholder {
                min-height: 280px !important;
                height: auto !important;
            }
        </style>
        <h4>{{ lang._('Managed Child Devices') }}</h4>
        <table id="grid-devices" class="table table-condensed table-hover table-striped" data-editDialog="DialogDevice">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="name" data-type="string">{{ lang._('Device Name') }}</th>
                    <th data-column-id="profile" data-type="string">{{ lang._('Profile') }}</th>
                    <th data-column-id="paused" data-width="6em" data-type="string" data-formatter="boolean">{{ lang._('Paused') }}</th>
                    <th data-column-id="ip_address" data-type="string">{{ lang._('IPv4 Address') }}</th>
                    <th data-column-id="mac_address" data-type="string">{{ lang._('MAC Address') }}</th>
                    <th data-column-id="tracked_hostname" data-type="string">{{ lang._('Tracked Hostname') }}</th>
                    <th data-column-id="auto_track_mac" data-width="8em" data-type="string" data-formatter="boolean">{{ lang._('Auto-Track MAC') }}</th>
                    <th data-column-id="dhcp_reservation" data-width="9em" data-type="string" data-formatter="boolean">{{ lang._('DHCP Reserved') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                    <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
    </div>

    <!-- Schedules Tab -->
    <div id="tab_schedules" class="tab-pane fade" style="padding: 15px;">
        <p class="text-muted">
            {{ lang._('Configure Bedtime, Homework / Study hours, or Weekend schedules. Supports overnight intervals (e.g., 21:00 to 07:00).') }}
        </p>
        <table id="grid-schedules" class="table table-condensed table-hover table-striped" data-editDialog="DialogSchedule">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="name" data-type="string">{{ lang._('Schedule Name') }}</th>
                    <th data-column-id="profile" data-type="string">{{ lang._('Profile') }}</th>
                    <th data-column-id="mode" data-type="string">{{ lang._('Mode') }}</th>
                    <th data-column-id="days" data-type="string">{{ lang._('Days') }}</th>
                    <th data-column-id="start_time" data-width="8em" data-type="string">{{ lang._('Start') }}</th>
                    <th data-column-id="end_time" data-width="8em" data-type="string">{{ lang._('End') }}</th>
                    <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
    </div>

    <!-- Community Blocklist Feeds Tab -->
    <div id="tab_feeds" class="tab-pane fade" style="padding: 15px;">
        <div class="clearfix" style="margin-bottom: 10px;">
            <p class="text-muted pull-left" style="margin-bottom: 0; padding-top: 4px;">
                {{ lang._('Manage community domain/hosts blocklist feeds mapped to Content Categories (Adult, Gambling, Dating, Piracy, Social Media, Gaming, Streaming, Chat). The 9 built-in community lists are pre-populated below—you can toggle, edit, delete, or add new feed URLs.') }}
            </p>
            <button id="btn-update-feeds-tab" type="button" class="btn btn-sm btn-primary pull-right">
                <i class="fa fa-cloud-download"></i> {{ lang._('Download & Refresh All Enabled Feeds Now') }}
            </button>
        </div>
        <table id="grid-feeds" class="table table-condensed table-hover table-striped" data-editDialog="DialogFeed" data-editAlert="ProfileChangeMessage">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="name" data-type="string">{{ lang._('Feed Name') }}</th>
                    <th data-column-id="category" data-width="11em" data-type="string">{{ lang._('Content Category') }}</th>
                    <th data-column-id="url" data-type="string">{{ lang._('Feed URL') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                    <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
    </div>

    <!-- Custom Services Tab -->
    <div id="tab_services" class="tab-pane fade" style="padding: 15px;">
        <p class="text-muted">
            {{ lang._('Built-in services (tiktok, youtube, instagram, snapchat, discord, roblox, fortnite, steam, twitch, netflix, reddit, facebook, x) are available out-of-the-box. Define additional custom app signatures here.') }}
        </p>
        <table id="grid-services" class="table table-condensed table-hover table-striped" data-editDialog="DialogService">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="name" data-type="string">{{ lang._('Service ID') }}</th>
                    <th data-column-id="category" data-type="string">{{ lang._('Category') }}</th>
                    <th data-column-id="domains" data-type="string">{{ lang._('Domains') }}</th>
                    <th data-column-id="cidrs" data-type="string">{{ lang._('CIDRs') }}</th>
                    <th data-column-id="ports" data-type="string">{{ lang._('Ports') }}</th>
                    <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
    </div>

    <!-- Activity Logs, 7-Day Screen Time & ASN Status Tab -->
    <div id="tab_activity" class="tab-pane fade" style="padding: 15px;">
        <div class="clearfix" style="margin-bottom: 12px;">
            <div class="pull-left">
                <h4 style="margin-top: 4px;"><i class="fa fa-calendar"></i> {{ lang._('7-Day Screen-Time Usage History (Minutes per Day)') }}</h4>
            </div>
            <div class="pull-right">
                <button id="btn-update-feeds" type="button" class="btn btn-sm btn-primary" style="margin-right: 6px;">
                    <i class="fa fa-list-alt"></i> {{ lang._('Update Category Feeds Now') }}
                </button>
                <button id="btn-update-asn" type="button" class="btn btn-sm btn-info" style="margin-right: 6px;">
                    <i class="fa fa-cloud-download"></i> {{ lang._('Update BGP ASNs Now') }}
                </button>
                <button id="btn-clear-logs" type="button" class="btn btn-sm btn-warning" style="margin-right: 6px;">
                    <i class="fa fa-eraser"></i> {{ lang._('Reset Counters & Clear Logs') }}
                </button>
                <button id="btn-refresh-activity" type="button" class="btn btn-sm btn-default">
                    <i class="fa fa-refresh"></i> {{ lang._('Refresh Logs') }}
                </button>
            </div>
        </div>

        <table class="table table-condensed table-bordered table-striped" style="margin-bottom: 18px;">
            <thead>
                <tr id="history-dates-tr"></tr>
            </thead>
            <tbody id="history-profiles-tbody"></tbody>
        </table>

        <div class="alert alert-info" style="margin-bottom: 10px;">
            <strong><i class="fa fa-globe"></i> {{ lang._('Dynamic BGP / ASN Prefix Updater:') }}</strong>
            {{ lang._('Last Updated:') }} <code id="asn-updated-at">Never</code> —
            <span id="asn-services-summary"></span>
        </div>

        <div class="alert alert-info" style="margin-bottom: 10px;">
            <strong><i class="fa fa-list-alt"></i> {{ lang._('Community Category Blocklist Feeds (StevenBlack / BlocklistProject):') }}</strong>
            {{ lang._('Last Updated:') }} <code id="feeds-updated-at">Never</code> —
            <span id="feeds-categories-summary"></span>
        </div>

        <div class="alert alert-info" style="margin-bottom: 18px;">
            <strong><i class="fa fa-eye"></i> {{ lang._('Suricata Layer-7 NGFW Integration (IDS + Auto pf Block):') }}</strong>
            <span id="suricata-l7-status-text">{{ lang._('Checking Suricata eve.json...') }}</span>
        </div>

        <h4><i class="fa fa-line-chart"></i> {{ lang._('Top Sites, Categories & 24h Activity Today') }}</h4>
        <div id="top-sites-container" style="margin-bottom: 14px;"></div>

        <h4><i class="fa fa-bolt text-success"></i> {{ lang._('Live Active Kid Connections') }}</h4>
        <div style="max-height: 240px; overflow-y: auto; margin-bottom: 18px;">
            <table class="table table-condensed table-hover table-striped">
                <thead>
                    <tr>
                        <th style="width: 11em;">{{ lang._('Profile') }}</th>
                        <th style="width: 16em;">{{ lang._('Device') }}</th>
                        <th>{{ lang._('App / Destination') }}</th>
                        <th style="width: 8em;">{{ lang._('Category') }}</th>
                        <th style="width: 8em;">{{ lang._('Flows') }}</th>
                        <th style="width: 8em;">{{ lang._('Traffic') }}</th>
                    </tr>
                </thead>
                <tbody id="live-connections-tbody"></tbody>
            </table>
        </div>

        <div class="clearfix" style="margin-bottom: 8px;">
            <h4 class="pull-left" style="margin: 0;"><i class="fa fa-ban text-danger"></i> {{ lang._('Recent Blocked Sites') }} <span class="badge" id="recent-blocked-count">0</span></h4>
            <div class="pull-right">
                <button type="button" id="btn-toggle-noise-web" class="btn btn-xs btn-default" onclick="window._kgHideNoiseWeb = !window._kgHideNoiseWeb; $('#btn-refresh-activity').click();">
                    <i class="fa fa-eye-slash"></i> {{ lang._('Hide Noise') }}
                </button>
            </div>
        </div>
        <div style="max-height: 280px; overflow-y: auto; margin-bottom: 18px;">
            <table class="table table-condensed table-hover table-striped">
                <thead>
                    <tr>
                        <th>{{ lang._('Blocked Domain') }}</th>
                        <th style="width: 11em;">{{ lang._('Profile') }}</th>
                        <th style="width: 13em;">{{ lang._('Reason') }}</th>
                        <th style="width: 9em;">{{ lang._('Last Seen') }}</th>
                        <th style="width: 8em; text-align: right;">{{ lang._('Action') }}</th>
                    </tr>
                </thead>
                <tbody id="recent-blocked-sites-tbody"></tbody>
            </table>
        </div>

        <div class="clearfix" style="margin-bottom: 8px;">
            <h4 class="pull-left" style="margin: 0;"><i class="fa fa-shield"></i> {{ lang._('Firewall Rules & Policy Details — Grouped by Device') }}</h4>
            <div class="pull-right">
                <button type="button" class="btn btn-xs btn-default" onclick="$('#pf-host-accordion .pc-host-body').slideDown(150); $('#pf-host-accordion .pc-chev').removeClass('fa-chevron-right').addClass('fa-chevron-down');">
                    <i class="fa fa-plus-square-o"></i> {{ lang._('Expand All') }}
                </button>
                <button type="button" class="btn btn-xs btn-default" onclick="$('#pf-host-accordion .pc-host-body').slideUp(150); $('#pf-host-accordion .pc-chev').removeClass('fa-chevron-down').addClass('fa-chevron-right');">
                    <i class="fa fa-minus-square-o"></i> {{ lang._('Collapse All') }}
                </button>
            </div>
        </div>
        <div id="pf-host-accordion" style="margin-bottom: 18px;"></div>

        <h4><i class="fa fa-history"></i> {{ lang._('Recent Policy Transitions & Randomized-MAC Security Alerts') }}</h4>
        <div style="max-height: 300px; overflow-y: auto;">
            <table class="table table-condensed table-hover table-striped">
                <thead>
                    <tr>
                        <th style="width: 13em;">{{ lang._('Timestamp') }}</th>
                        <th style="width: 12em;">{{ lang._('Profile / Source') }}</th>
                        <th style="width: 14em;">{{ lang._('Event Type') }}</th>
                        <th>{{ lang._('Details') }}</th>
                    </tr>
                </thead>
                <tbody id="activity-events-tbody"></tbody>
            </table>
        </div>
    </div>
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <div id="ProfileChangeMessage" class="alert alert-info" style="display: none" role="alert">
                {{ lang._('After changing policies, please click Apply Policies below to activate your changes.') }}
            </div>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/kiddogate/service/reconfigure"
                    data-label="{{ lang._('Apply Policies') }}"
                    data-error-title="{{ lang._('Error reconfiguring Parental Control') }}"
                    type="button"
            ></button>
            <a href="/ui/kiddogate/index" class="btn btn-default">
                <i class="fa fa-tachometer"></i> {{ lang._('Back to Dashboard') }}
            </a>
            <br/><br/>
        </div>
    </div>
</section>

{{ partial("layout_partials/base_dialog", ['fields':formDialogProfile, 'id':'DialogProfile', 'label':lang._('Edit Child Profile')]) }}
{{ partial("layout_partials/base_dialog", ['fields':formDialogDevice, 'id':'DialogDevice', 'label':lang._('Edit Child Device')]) }}
{{ partial("layout_partials/base_dialog", ['fields':formDialogSchedule, 'id':'DialogSchedule', 'label':lang._('Edit Schedule Rule')]) }}
{{ partial("layout_partials/base_dialog", ['fields':formDialogFeed, 'id':'DialogFeed', 'label':lang._('Edit Community Blocklist Feed')]) }}
{{ partial("layout_partials/base_dialog", ['fields':formDialogService, 'id':'DialogService', 'label':lang._('Edit Custom App / Service')]) }}
