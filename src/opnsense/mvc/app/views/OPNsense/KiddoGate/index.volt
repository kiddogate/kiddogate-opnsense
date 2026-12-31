<script>
    /**
     * Self-contained ISO/IEC 18004 QR Code SVG generator (Byte mode, Versions 1-6, ECC Level L)
     * Zero external dependencies and 100% compliant with OPNsense Content-Security-Policy!
     */
    function generateQrSvg(text) {
        var bytes = [];
        for (var i = 0; i < text.length; i++) {
            var c = text.charCodeAt(i);
            if (c < 128) bytes.push(c);
            else if (c < 2048) bytes.push(192 | (c >> 6), 128 | (c & 63));
            else bytes.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63));
        }
        // Version table for ECC Level L: [version, totalCodewords, dataCodewords, ecCodewordsPerBlock, numBlocks, alignPos]
        var VERS = [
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
        var vInfo = VERS[VERS.length - 1];
        for (var vIdx = 0; vIdx < VERS.length; vIdx++) {
            if (bytes.length + 2 <= VERS[vIdx][2]) {
                vInfo = VERS[vIdx];
                break;
            }
        }
        var ver = vInfo[0], dataCap = vInfo[2], ecLen = vInfo[3], numBlocks = vInfo[4], align = vInfo[5];
        var size = ver * 4 + 17;

        // Build bit stream: 4-bit Byte mode (0100) + 8-bit length + data + terminator + pad bytes
        var bits = [];
        function pushBits(val, len) {
            for (var b = len - 1; b >= 0; b--) bits.push((val >> b) & 1);
        }
        pushBits(4, 4);
        pushBits(bytes.length, 8);
        for (var i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
        var maxBits = dataCap * 8;
        pushBits(0, Math.min(4, maxBits - bits.length));
        while (bits.length % 8 !== 0) bits.push(0);
        var dataWords = [];
        for (var i = 0; i < bits.length; i += 8) {
            var w = 0;
            for (var b = 0; b < 8; b++) w = (w << 1) | bits[i + b];
            dataWords.push(w);
        }
        var padByte = 0xEC;
        while (dataWords.length < dataCap) {
            dataWords.push(padByte);
            padByte ^= (0xEC ^ 0x11);
        }

        // GF(256) Reed-Solomon tables (primitive poly 0x11D)
        var gfExp = new Array(512), gfLog = new Array(256);
        var x = 1;
        for (var i = 0; i < 255; i++) {
            gfExp[i] = x;
            gfLog[x] = i;
            x <<= 1;
            if (x & 256) x ^= 0x11D;
        }
        for (var i = 255; i < 512; i++) gfExp[i] = gfExp[i - 255];
        function gfMul(a, b) { return (a === 0 || b === 0) ? 0 : gfExp[gfLog[a] + gfLog[b]]; }

        var gen = [1];
        for (var i = 0; i < ecLen; i++) {
            var nextG = new Array(gen.length + 1).fill(0);
            for (var j = 0; j < gen.length; j++) {
                nextG[j] ^= gen[j];
                nextG[j + 1] ^= gfMul(gen[j], gfExp[i]);
            }
            gen = nextG;
        }

        // Exact ISO 18004 block splitting (e.g. Version 5-6 has 2 blocks)
        var shortBlockLen = Math.floor(dataCap / numBlocks);
        var numLongBlocks = dataCap % numBlocks;
        var numShortBlocks = numBlocks - numLongBlocks;
        var dataBlocks = [], ecBlocks = [], offset = 0;
        for (var b = 0; b < numBlocks; b++) {
            var bLen = shortBlockLen + (b >= numShortBlocks ? 1 : 0);
            var blk = dataWords.slice(offset, offset + bLen);
            offset += bLen;
            dataBlocks.push(blk);
            var rem = new Array(ecLen).fill(0);
            for (var i = 0; i < blk.length; i++) {
                var factor = blk[i] ^ rem[0];
                rem.shift();
                rem.push(0);
                for (var j = 0; j < ecLen; j++) rem[j] ^= gfMul(gen[j + 1], factor);
            }
            ecBlocks.push(rem);
        }

        var finalWords = [];
        var maxBlkLen = shortBlockLen + (numLongBlocks > 0 ? 1 : 0);
        for (var i = 0; i < maxBlkLen; i++) {
            for (var b = 0; b < numBlocks; b++) {
                if (i < dataBlocks[b].length) finalWords.push(dataBlocks[b][i]);
            }
        }
        for (var i = 0; i < ecLen; i++) {
            for (var b = 0; b < numBlocks; b++) finalWords.push(ecBlocks[b][i]);
        }

        // Initialize QR matrix
        var mat = [], isFunc = [];
        for (var r = 0; r < size; r++) {
            mat.push(new Array(size).fill(0));
            isFunc.push(new Array(size).fill(false));
        }
        function setFunc(r, c, val) {
            if (r >= 0 && r < size && c >= 0 && c < size) {
                mat[r][c] = val ? 1 : 0;
                isFunc[r][c] = true;
            }
        }
        function drawFinder(row, col) {
            for (var dr = -1; dr <= 7; dr++) {
                for (var dc = -1; dc <= 7; dc++) {
                    var v = (dr >= 0 && dr <= 6 && (dc === 0 || dc === 6)) ||
                            (dc >= 0 && dc <= 6 && (dr === 0 || dr === 6)) ||
                            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
                    setFunc(row + dr, col + dc, v);
                }
            }
        }
        drawFinder(0, 0);
        drawFinder(0, size - 7);
        drawFinder(size - 7, 0);

        // Draw alignment patterns BEFORE timing patterns so timing line doesn't overwrite alignment boxes
        for (var i = 0; i < align.length; i++) {
            for (var j = 0; j < align.length; j++) {
                if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) continue;
                var ar = align[i], ac = align[j];
                for (var dr = -2; dr <= 2; dr++) {
                    for (var dc = -2; dc <= 2; dc++) {
                        setFunc(ar + dr, ac + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
                    }
                }
            }
        }

        for (var i = 8; i < size - 8; i++) {
            if (!isFunc[6][i]) setFunc(6, i, i % 2 === 0);
            if (!isFunc[i][6]) setFunc(i, 6, i % 2 === 0);
        }
        setFunc(size - 8, 8, true);

        // Reserve format info bits (both copies around top-left, top-right, and bottom-left finders)
        for (var i = 0; i <= 8; i++) {
            if (i !== 6) { isFunc[8][i] = true; isFunc[i][8] = true; }
            if (i < 8) { isFunc[8][size - 1 - i] = true; }
            if (i < 7) { isFunc[size - 1 - i][8] = true; }
        }

        // Write 18-bit ISO-18004 version information blocks for QR Versions 7-9
        var VER_BITS = { 7: 0x07C94, 8: 0x085BC, 9: 0x09A99 };
        if (ver >= 7 && VER_BITS[ver]) {
            var vBits = VER_BITS[ver];
            for (var i = 0; i < 18; i++) {
                var vb = ((vBits >> i) & 1) === 1;
                var vr = Math.floor(i / 3), vc = size - 11 + (i % 3);
                setFunc(vr, vc, vb);
                setFunc(vc, vr, vb);
            }
        }

        // Place data bits in upward/downward 2-column zig-zag
        var bitIdx = 0, totalBits = finalWords.length * 8;
        var upward = true;
        for (var right = size - 1; right >= 1; right -= 2) {
            if (right === 6) right = 5;
            for (var vert = 0; vert < size; vert++) {
                var r = upward ? (size - 1 - vert) : vert;
                for (var j = 0; j < 2; j++) {
                    var c = right - j;
                    if (!isFunc[r][c]) {
                        var bit = 0;
                        if (bitIdx < totalBits) {
                            bit = (finalWords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
                            bitIdx++;
                        }
                        // Apply Mask 0: (r + c) % 2 === 0
                        if ((r + c) % 2 === 0) bit ^= 1;
                        mat[r][c] = bit;
                    }
                }
            }
            upward = !upward;
        }

        // Format info for ECC Level L (01), Mask 0 (000) -> 15-bit BCH value is 0x77C4 (MSB=bit 14, LSB=bit 0)
        // Top-left copy: bit 0 at (8,0), ..., bit 14 at (0,8)
        // Second copy: bits 0..6 at (size-1..size-7, 8), bits 7..14 at (8, size-8..size-1)
        var fmt = 0x77C4;
        var fCoords1 = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
        for (var i = 0; i < 15; i++) {
            var b = (fmt >> (14 - i)) & 1;
            mat[fCoords1[i][0]][fCoords1[i][1]] = b;
            if (i < 7) mat[size - 1 - i][8] = b;
            else mat[8][size - 15 + i] = b;
        }

        // Render SVG
        var rects = [];
        for (var r = 0; r < size; r++) {
            for (var c = 0; c < size; c++) {
                if (mat[r][c]) rects.push('<rect x="' + (c + 2) + '" y="' + (r + 2) + '" width="1" height="1" fill="#0f172a"/>');
            }
        }
        var dim = size + 4;
        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + dim + ' ' + dim + '" width="204" height="204" shape-rendering="crispEdges">' +
               '<rect width="100%" height="100%" fill="#ffffff"/>' + rects.join('') + '</svg>';
    }

    function renderPairingQrCode(text) {
        var container = document.getElementById("mobile-qr-container");
        if (!container) return;
        container.innerHTML = generateQrSvg(text);
    }

    $(document).ready(function() {
        var data_get_map = {'frm_general_settings': "/api/kiddogate/settings/get"};
        mapDataToFormUI(data_get_map).done(function(data){
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });

        updateServiceControlUI('kiddogate');

        function fmtMins(m) {
            var n = Math.round(Number(m || 0));
            if (n >= 60) {
                var h = Math.floor(n / 60);
                var r = n % 60;
                return r > 0 ? (h + "h " + r + "m") : (h + "h");
            }
            return (Math.round(Number(m || 0) * 10) / 10) + " min";
        }

        function refreshLiveDashboard() {
            ajaxGet("/api/kiddogate/service/liveStatus", {}, function(data, status) {
                if (data && data.router_clock) {
                    var clockDisp = data.router_clock;
                    if (data.timestamp && data.timestamp.length >= 16) {
                        var dtParts = data.timestamp.substring(0, 10).split("-");
                        var months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
                        var mIdx = parseInt(dtParts[1], 10) - 1;
                        if (mIdx >= 0 && mIdx < 12) {
                            clockDisp = data.router_clock.replace(/^(\w+)\s+/, "$1, " + months[mIdx] + " " + parseInt(dtParts[2], 10) + " • ");
                        }
                    }
                    $("#pc-router-clock").text("🕒 " + clockDisp).css("display", "inline-block");
                }
                var container = $("#profile-cards-container");
                container.empty();

                // Render "New / Unknown Devices on Wi-Fi" alert banner if any untrusted, unconfigured devices are online
                var unkBox = $("#unknown-devices-banner");
                var unkList = (data && data.unknown_devices) ? data.unknown_devices : [];
                if (unkList.length > 0) {
                    var unkRows = '';
                    $.each(unkList, function(ui, ud) {
                        var badges = '';
                        if (ud.is_randomized) badges += ' <span class="label label-warning"><i class="fa fa-random"></i> Private MAC</span>';
                        if (ud.l7_detected) badges += ' <span class="label" style="background:#7c3aed; color:#fff;">L7</span>';
                        var fpTxt = ud.os_fingerprint ? (' — <span class="text-info">' + $('<div>').text(ud.os_fingerprint).html() + '</span>') : (ud.vendor ? (' — <span class="text-muted">' + $('<div>').text(ud.vendor).html() + '</span>') : '');
                        var relinkBtn = '';
                        var escAttr = function(s) { return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); };
                        if (ud.suspected_relink) {
                            var sr = ud.suspected_relink;
                            relinkBtn = '<button type="button" class="btn btn-xs btn-warning act-dash-relink" ' +
                                'data-dev-uuid="' + escAttr(sr.dev_uuid) + '" ' +
                                'data-mac="' + escAttr(ud.mac_address) + '" ' +
                                'data-ip="' + escAttr(ud.ip_address) + '" ' +
                                'title="' + escAttr(sr.reason || '') + '" style="margin-right:4px;">' +
                                '<i class="fa fa-refresh"></i> Relink → ' + $('<div>').text(sr.dev_name).html() + ' (' + sr.confidence + '%)</button>';
                        }
                        unkRows +=
                            '<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px; padding:6px 0; border-top:1px solid rgba(255,255,255,0.08);">' +
                            '<div><strong>' + $('<div>').text(ud.hostname).html() + '</strong>' + badges +
                            ' <small><code>' + $('<div>').text(ud.ip_address).html() + '</code> • <code>' + $('<div>').text(ud.mac_address).html() + '</code></small>' + fpTxt + '</div>' +
                            '<div>' + relinkBtn +
                            '<a href="/ui/kiddogate/profiles" class="btn btn-xs btn-primary" style="margin-right:4px;"><i class="fa fa-plus"></i> Assign</a>' +
                            '<button type="button" class="btn btn-xs btn-default act-dash-trust" data-mac="' + escAttr(ud.mac_address) + '" title="Trust &amp; ignore this device"><i class="fa fa-check"></i> Trust</button>' +
                            '</div></div>';
                    });
                    var wasOpen = unkBox.data("expanded") === true;
                    unkBox.html(
                        '<div class="panel panel-warning" style="margin-bottom:0; border-left:4px solid #f0ad4e;">' +
                        '<div class="panel-heading clearfix" style="padding:8px 12px; cursor:pointer;" id="unk-banner-toggle">' +
                        '<span class="pull-left" style="font-weight:bold;"><i class="fa fa-wifi"></i> ' + unkList.length + ' {{ lang._("New / Unassigned Device(s) on Wi-Fi") }} ' +
                        '<small class="text-muted">({{ lang._("Click to review, assign, relink, or trust") }})</small></span>' +
                        '<span class="pull-right">' +
                        '<button type="button" class="btn btn-xs btn-default act-dash-trust-all" style="margin-right:6px;"><i class="fa fa-check-circle"></i> {{ lang._("Trust All Current") }}</button>' +
                        '<i class="fa fa-chevron-' + (wasOpen ? 'up' : 'down') + '" id="unk-banner-chev"></i>' +
                        '</span></div>' +
                        '<div class="panel-body" id="unk-banner-body" style="padding:6px 12px; ' + (wasOpen ? '' : 'display:none;') + '">' + unkRows + '</div>' +
                        '</div>'
                    ).show();
                } else {
                    unkBox.hide().empty();
                }

                if (!data || data.status === 'error' || data.error) {
                    container.html(
                        '<div class="col-xs-12">' +
                        '<div class="alert alert-danger">' +
                        '<i class="fa fa-exclamation-triangle"></i> {{ lang._("Unable to load live KiddoGate status from the router daemon. Try restarting the KiddoGate service or checking the system logs.") }}' +
                        '</div></div>'
                    );
                    return;
                }

                if (!data.profiles || data.profiles.length === 0) {
                    container.html(
                        '<div class="col-xs-12">' +
                        '<div class="alert alert-info">' +
                        '<i class="fa fa-info-circle"></i> {{ lang._("No child profiles configured yet.") }} ' +
                        '<a href="/ui/kiddogate/profiles"><strong>{{ lang._("Create your first child profile") }}</strong></a>.' +
                        '</div></div>'
                    );
                    return;
                }

                $.each(data.profiles, function(idx, prof) {
                    var hasDevices = (prof.devices && prof.devices.length > 0);
                    var isOnline = hasDevices && (prof.is_online !== false);
                    var badgeClass = isOnline ? "label-success" : "label-default";
                    var statusText = !hasDevices
                        ? "{{ lang._('No Devices') }}"
                        : (isOnline ? "{{ lang._('Online / Allowed') }}" : "{{ lang._('Offline / Allowed') }}");
                    var iconClass = isOnline ? "fa-check-circle text-success" : "fa-minus-circle text-muted";
                    var borderColor = isOnline ? "#5cb85c" : "#6c757d";

                    var escHtml = function(s) { return $('<div>').text(s || '').html(); };
                    if (prof.effective_state === "disabled") {
                        badgeClass = "label-default";
                        statusText = "{{ lang._('Disabled') }}";
                        iconClass = "fa-ban text-muted";
                        borderColor = "#6c757d";
                    } else if (prof.effective_state === "paused") {
                        badgeClass = "label-danger";
                        statusText = "{{ lang._('Paused by Parent') }}";
                        if (prof.paused_until) {
                            statusText += " ({{ lang._('until') }} " + escHtml((prof.paused_until.split(" ")[1] || prof.paused_until)) + ")";
                        }
                        iconClass = "fa-pause-circle text-danger";
                        borderColor = "#d9534f";
                    } else if (prof.effective_state === "bedtime") {
                        badgeClass = "label-warning";
                        statusText = "{{ lang._('Scheduled Block') }} (" + escHtml(prof.active_schedule || "Schedule") + ")";
                        iconClass = "fa-moon-o text-warning";
                        borderColor = "#f0ad4e";
                    } else if (prof.effective_state === "quota_exceeded") {
                        badgeClass = "label-danger";
                        statusText = "{{ lang._('Daily Quota Reached') }}";
                        iconClass = "fa-hourglass-end text-danger";
                        borderColor = "#d9534f";
                    } else if (prof.effective_state === "homework") {
                        badgeClass = "label-info";
                        statusText = "{{ lang._('Homework / Focus Mode') }}";
                        if (prof.homework_until) {
                            statusText += " ({{ lang._('until') }} " + escHtml((prof.homework_until.split(" ")[1] || prof.homework_until)) + ")";
                        } else if (prof.active_schedule) {
                            statusText += " (" + escHtml(prof.active_schedule) + ")";
                        }
                        iconClass = "fa-book text-info";
                        borderColor = "#5bc0de";
                    }

                    var quotaHtml = "";
                    var safeProfName = $('<div>').text(prof.name || '').html();
                    if (prof.daily_quota_minutes > 0) {
                        var pct = Math.min(100, Math.round((prof.used_minutes / prof.daily_quota_minutes) * 100));
                        var barClass = pct >= 100 ? "progress-bar-danger" : (pct >= 80 ? "progress-bar-warning" : "progress-bar-info");
                        var dayTypeLabel = prof.is_weekend ? "{{ lang._('Weekend Quota:') }}" : "{{ lang._('Weekday Quota:') }}";
                        quotaHtml =
                            '<div style="margin-top:10px;">' +
                            '<small><strong>' + dayTypeLabel + '</strong> ' + fmtMins(prof.used_minutes) + ' / ' + fmtMins(prof.daily_quota_minutes) + '</small>' +
                            '<div class="progress" style="height: 10px; margin-bottom: 6px;">' +
                            '<div class="progress-bar ' + barClass + '" role="progressbar" style="width: ' + pct + '%;"></div>' +
                            '</div>' +
                            '<div class="btn-group" style="margin-right:4px;">' +
                            '<button class="btn btn-xs btn-default act-bonus-quota" data-uuid="' + prof.uuid + '" data-bonus="15">+15m</button>' +
                            '<button class="btn btn-xs btn-default act-bonus-quota" data-uuid="' + prof.uuid + '" data-bonus="30">+30m</button>' +
                            '<button class="btn btn-xs btn-primary act-open-bonus-modal" data-uuid="' + prof.uuid + '" data-name="' + safeProfName + '">' +
                            '<i class="fa fa-clock-o"></i> +Time</button>' +
                            '</div> ' +
                            '<button class="btn btn-xs btn-default act-reset-quota" data-uuid="' + prof.uuid + '">' +
                            '<i class="fa fa-refresh"></i> {{ lang._("Reset Today") }}</button>' +
                            '</div>';
                    } else {
                        quotaHtml =
                            '<div style="margin-top:10px;">' +
                            '<small class="text-muted">{{ lang._("Daily Quota: Unlimited") }} (' + fmtMins(prof.used_minutes || 0) + ' active today)</small>' +
                            '<div style="margin-top:6px;">' +
                            '<button class="btn btn-xs btn-primary act-open-bonus-modal" data-uuid="' + prof.uuid + '" data-name="' + safeProfName + '">' +
                            '<i class="fa fa-clock-o"></i> +Time</button>' +
                            '</div></div>';
                    }

                    if (prof.app_quotas_status && prof.app_quotas_status.length > 0) {
                        var aqPills = '';
                        $.each(prof.app_quotas_status, function(ai, aq) {
                            var aCls = aq.exceeded ? 'label-danger' : ((aq.used_minutes >= aq.limit_minutes * 0.8) ? 'label-warning' : 'label-info');
                            var aSuffix = aq.exceeded ? ' (Time Up)' : (aq.unlocked_until ? (' (Free til ' + aq.unlocked_until + ')') : '');
                            aqPills += '<span class="label ' + aCls + '" style="display:inline-block; margin:2px 4px 2px 0;">' +
                                $('<div>').text(aq.app).html() + ': ' + aq.used_minutes + '/' + aq.limit_minutes + 'm' + aSuffix + '</span>';
                        });
                        quotaHtml += '<div style="margin-top:6px;"><small><strong>{{ lang._("Per-App Limits:") }}</strong></small><div style="margin-top:2px;">' + aqPills + '</div></div>';
                    }

                    var pauseBtnHtml = '';
                    if (prof.paused === "1" || prof.effective_state === "paused") {
                        pauseBtnHtml =
                            '<button class="btn btn-xs btn-success act-pause-profile" data-uuid="' + prof.uuid + '" data-paused="0" data-duration="0">' +
                            '<i class="fa fa-play"></i> {{ lang._("Resume Internet") }}</button>';
                    } else {
                        pauseBtnHtml =
                            '<div class="btn-group" style="margin-right: 6px;">' +
                            '<button class="btn btn-xs btn-danger act-pause-profile" data-uuid="' + prof.uuid + '" data-paused="1" data-duration="0">' +
                            '<i class="fa fa-pause"></i> {{ lang._("Pause") }}</button>' +
                            '<button class="btn btn-xs btn-warning act-pause-profile" data-uuid="' + prof.uuid + '" data-paused="1" data-duration="30">30m</button>' +
                            '<button class="btn btn-xs btn-warning act-pause-profile" data-uuid="' + prof.uuid + '" data-paused="1" data-duration="60">1h</button>' +
                            '</div>';
                    }

                    var homeworkBtnHtml = '';
                    if (prof.homework_mode === "1" || prof.effective_state === "homework") {
                        homeworkBtnHtml =
                            '<button class="btn btn-xs btn-info act-homework-profile" data-uuid="' + prof.uuid + '" data-homework="0" data-duration="0">' +
                            '<i class="fa fa-check"></i> {{ lang._("End Homework Mode") }}</button>';
                    } else {
                        homeworkBtnHtml =
                            '<div class="btn-group">' +
                            '<button class="btn btn-xs btn-info act-homework-profile" data-uuid="' + prof.uuid + '" data-homework="1" data-duration="60" title="{{ lang._("Block games, social media & video while keeping web open for school") }}">' +
                            '<i class="fa fa-book"></i> {{ lang._("Homework 1h") }}</button>' +
                            '<button class="btn btn-xs btn-default act-homework-profile" data-uuid="' + prof.uuid + '" data-homework="1" data-duration="120">2h</button>' +
                            '</div>';
                    }

                    var devicesList = (prof.devices && prof.devices.length > 0) ? prof.devices.join(", ") : "{{ lang._('No devices assigned') }}";
                    var servicesList = (prof.blocked_services && prof.blocked_services.length > 0) ? prof.blocked_services.join(", ") : "{{ lang._('None') }}";
                    var categoriesList = (prof.blocked_categories && prof.blocked_categories.length > 0) ? prof.blocked_categories.join(", ") : "{{ lang._('None') }}";

                    var card =
                        '<div class="col-md-4 col-sm-6" style="margin-bottom: 18px; display: flex;">' +
                        '<div class="panel panel-default" style="border-left: 4px solid ' + borderColor + '; padding: 12px; width: 100%; display: flex; flex-direction: column; margin-bottom: 0;">' +
                        '<div class="clearfix">' +
                        '<h4 class="pull-left" style="margin-top: 2px;"><i class="fa ' + iconClass + '"></i> ' + $('<div>').text(prof.name).html() + '</h4>' +
                        '<span class="label ' + badgeClass + ' pull-right" style="font-size: 85%; margin-top: 4px;">' + statusText + '</span>' +
                        '</div>' +
                        '<hr style="margin: 8px 0;"/>' +
                        '<div><small><strong>{{ lang._("Devices:") }}</strong> ' + $('<div>').text(devicesList).html() + '</small></div>' +
                        '<div><small><strong>{{ lang._("Blocked Apps:") }}</strong> ' + $('<div>').text(servicesList).html() + '</small></div>' +
                        '<div><small><strong>{{ lang._("Blocked Categories:") }}</strong> ' + $('<div>').text(categoriesList).html() + '</small></div>' +
                        quotaHtml +
                        '<div style="margin-top: auto; padding-top: 10px;">' +
                        '<hr style="margin: 0 0 10px 0;"/>' +
                        '<div class="text-right">' + pauseBtnHtml + homeworkBtnHtml + '</div>' +
                        '</div>' +
                        '</div>' +
                        '</div>';

                    container.append(card);
                });
            });
        }

        refreshLiveDashboard();
        setInterval(refreshLiveDashboard, 15000);

        var pcBusyCount = 0;
        function showDesktopBusy(msg) {
            pcBusyCount++;
            $("#pc-desktop-busy-msg").text(msg || "Applying Parental Control policy...");
            $("#pc-desktop-busy").stop(true, true).fadeIn(120);
        }

        function hideDesktopBusy() {
            pcBusyCount = Math.max(0, pcBusyCount - 1);
            if (pcBusyCount === 0) {
                $("#pc-desktop-busy").stop(true, true).fadeOut(150);
            }
        }

        function setDesktopBtnBusy($btn, busy) {
            if (!$btn || !$btn.length) return;
            if (busy) {
                $btn.data("orig-html", $btn.html());
                $btn.prop("disabled", true).html('<i class="fa fa-spinner fa-pulse"></i>');
            } else {
                var orig = $btn.data("orig-html");
                if (orig !== undefined) $btn.html(orig);
                $btn.prop("disabled", false);
            }
        }

        $(document).on("click", ".act-pause-profile", function(e) {
            e.preventDefault();
            var $btn = $(this);
            var uuid = $btn.data("uuid");
            var paused = $btn.data("paused");
            var duration = $btn.data("duration");
            setDesktopBtnBusy($btn, true);
            showDesktopBusy(paused ? "Pausing internet and terminating active sessions..." : "Resuming internet access...");
            ajaxCall("/api/kiddogate/settings/pauseProfile/" + uuid, {
                paused: paused,
                duration_minutes: duration
            }, function(data, status) {
                refreshLiveDashboard();
                setDesktopBtnBusy($btn, false);
                hideDesktopBusy();
            });
        });

        $(document).on("click", ".act-homework-profile", function(e) {
            e.preventDefault();
            var $btn = $(this);
            var uuid = $btn.data("uuid");
            var homework = $btn.data("homework");
            var duration = $btn.data("duration");
            setDesktopBtnBusy($btn, true);
            showDesktopBusy(homework ? "Activating Homework Focus Mode..." : "Ending Homework Focus Mode...");
            ajaxCall("/api/kiddogate/settings/homeworkProfile/" + uuid, {
                homework_mode: homework,
                duration_minutes: duration
            }, function(data, status) {
                refreshLiveDashboard();
                setDesktopBtnBusy($btn, false);
                hideDesktopBusy();
            });
        });

        var modalBonusMinutes = 30;
        function updateDesktopBonusPreview() {
            var h = Math.floor(modalBonusMinutes / 60);
            var m = modalBonusMinutes % 60;
            var lbl = fmtMins(modalBonusMinutes);
            $("#modal-bonus-hours").text(h + "h");
            $("#modal-bonus-mins").text((m < 10 ? "0" : "") + m + "m");
            $("#modal-bonus-preview").text("+" + lbl + " (" + modalBonusMinutes + " min)");
            $("#btn-modal-bonus-grant").html('<i class="fa fa-check"></i> Grant +' + lbl);
        }

        function submitDesktopBonus(uuid, bonus) {
            if (!uuid) return;
            showDesktopBusy("Granting +" + fmtMins(bonus) + " bonus screen time...");
            ajaxCall("/api/kiddogate/service/adjustQuota/" + uuid, {
                reset: 0,
                bonus_minutes: bonus
            }, function(data, status) {
                refreshLiveDashboard();
                hideDesktopBusy();
            });
        }

        $(document).on("click", ".act-open-bonus-modal", function(e) {
            e.preventDefault();
            var uuid = $(this).data("uuid");
            var name = $(this).data("name") || "";
            $("#modal-bonus-uuid").val(uuid);
            $("#modal-bonus-title").text("Add Time" + (name ? " — " + name : ""));
            modalBonusMinutes = 30;
            updateDesktopBonusPreview();
            $("#ModalBonusTime").modal("show");
        });

        $(document).on("click", ".act-bonus-step", function(e) {
            e.preventDefault();
            var delta = parseInt($(this).data("delta"), 10) || 0;
            modalBonusMinutes = Math.max(5, Math.min(720, modalBonusMinutes + delta));
            updateDesktopBonusPreview();
        });

        $(document).on("click", ".act-modal-bonus-preset", function(e) {
            e.preventDefault();
            var uuid = $("#modal-bonus-uuid").val();
            var bonus = parseInt($(this).data("bonus"), 10) || 0;
            $("#ModalBonusTime").modal("hide");
            submitDesktopBonus(uuid, bonus);
        });

        $(document).on("click", "#btn-modal-bonus-grant", function(e) {
            e.preventDefault();
            var uuid = $("#modal-bonus-uuid").val();
            $("#ModalBonusTime").modal("hide");
            submitDesktopBonus(uuid, modalBonusMinutes);
        });

        $(document).on("click", "#btn-modal-bonus-reset", function(e) {
            e.preventDefault();
            var uuid = $("#modal-bonus-uuid").val();
            $("#ModalBonusTime").modal("hide");
            showDesktopBusy("Resetting today screen-time counter...");
            ajaxCall("/api/kiddogate/service/adjustQuota/" + uuid, {
                reset: 1,
                bonus_minutes: 0
            }, function(data, status) {
                refreshLiveDashboard();
                hideDesktopBusy();
            });
        });

        $(document).on("click", ".act-bonus-quota", function(e) {
            e.preventDefault();
            var $btn = $(this);
            var uuid = $btn.data("uuid");
            var bonus = parseInt($btn.data("bonus"), 10) || 0;
            setDesktopBtnBusy($btn, true);
            showDesktopBusy("Granting +" + fmtMins(bonus) + " bonus screen time...");
            ajaxCall("/api/kiddogate/service/adjustQuota/" + uuid, {
                reset: 0,
                bonus_minutes: bonus
            }, function(data, status) {
                refreshLiveDashboard();
                setDesktopBtnBusy($btn, false);
                hideDesktopBusy();
            });
        });

        $(document).on("click", ".act-reset-quota", function(e) {
            e.preventDefault();
            var $btn = $(this);
            var uuid = $btn.data("uuid");
            setDesktopBtnBusy($btn, true);
            showDesktopBusy("Resetting today screen-time counter...");
            ajaxCall("/api/kiddogate/service/adjustQuota/" + uuid, {
                reset: 1,
                bonus_minutes: 0
            }, function(data, status) {
                refreshLiveDashboard();
                setDesktopBtnBusy($btn, false);
                hideDesktopBusy();
            });
        });

        $("#saveAct").click(function() {
            saveFormToEndpoint("/api/kiddogate/settings/set", 'frm_general_settings', function() {
                $("#saveAct_progress").addClass("fa fa-spinner fa-pulse");
                ajaxCall("/api/kiddogate/service/reconfigure", {}, function(data, status) {
                    updateServiceControlUI('kiddogate');
                    refreshLiveDashboard();
                    refreshCompanionStatus();
                    $("#saveAct_progress").removeClass("fa fa-spinner fa-pulse");
                });
            });
        });

        function loadMobilePairingInfo(rotate) {
            var method = rotate ? ajaxCall : ajaxGet;
            method("/api/kiddogate/settings/mobilePairing", rotate ? {rotate: 1} : {}, function(data, status) {
                if (!data || !data.app_path) return;
                var fullUrl = window.location.origin + data.app_path;
                var baseUrl = window.location.origin + "/kiddogate/index.php";
                $("#mobile-pair-url").val(fullUrl);
                $("#mobile-open-link").attr("href", fullUrl);
                $("#mobile-base-link").text(baseUrl).attr("href", baseUrl);
                $("#mobile-pair-pin").text(data.pin || "—");
                renderPairingQrCode(fullUrl);
            });
        }

        $("#btn-open-mobile-modal").click(function(e) {
            e.preventDefault();
            loadMobilePairingInfo(false);
            $("#ModalMobilePair").modal("show");
        });

        $("#btn-rotate-mobile-token").click(function(e) {
            e.preventDefault();
            loadMobilePairingInfo(true);
        });

        $(document).on("click", "#unk-banner-toggle", function(e) {
            if ($(e.target).closest(".act-dash-trust-all").length) return;
            var body = $("#unk-banner-body");
            var openNow = !body.is(":visible");
            $("#unknown-devices-banner").data("expanded", openNow);
            body.slideToggle(140);
            $("#unk-banner-chev").toggleClass("fa-chevron-down fa-chevron-up");
        });

        $(document).on("click", ".act-dash-trust", function(e) {
            e.preventDefault();
            var mac = $(this).data("mac");
            $(this).prop("disabled", true);
            ajaxCall("/api/kiddogate/service/trustMac", {mac_address: mac}, function() {
                refreshLiveDashboard();
            });
        });

        $(document).on("click", ".act-dash-trust-all", function(e) {
            e.preventDefault();
            e.stopPropagation();
            $(this).prop("disabled", true);
            ajaxCall("/api/kiddogate/service/trustMac", {mac_address: "__ALL__"}, function() {
                refreshLiveDashboard();
            });
        });

        $(document).on("click", ".act-dash-relink", function(e) {
            e.preventDefault();
            var btn = $(this);
            setDesktopBtnBusy(btn, true);
            showDesktopBusy("Relinking rotated MAC and syncing rules...");
            ajaxCall("/api/kiddogate/service/relinkDevice", {
                dev_uuid: btn.data("dev-uuid"),
                mac_address: btn.data("mac"),
                ip_address: btn.data("ip")
            }, function() {
                refreshLiveDashboard();
                setDesktopBtnBusy(btn, false);
                hideDesktopBusy();
            });
        });

        function fmtRelTime(ts) {
            if (!ts || ts <= 0) return 'Never';
            var diff = Math.max(0, Math.floor(Date.now() / 1000) - Number(ts));
            if (diff < 60) return 'Just now';
            if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
            if (diff < 86400) return Math.floor(diff / 3600) + 'h ago';
            return Math.floor(diff / 86400) + 'd ago';
        }

        function renderPairedPhonesHtml(phones, compact) {
            if (!phones.length) {
                return '<div class="text-muted" style="font-size:12px;">No companion mobile apps paired yet. Click <strong>Pair Mobile App</strong> to connect an iPhone or Android device.</div>';
            }
            var html = '';
            phones.forEach(function(p) {
                var safeLbl = $('<div>').text(p.label || 'Parent Phone').html();
                var platRaw = String(p.platform || '').toLowerCase();
                var safePlat = $('<div>').text(p.platform || 'mobile').html();
                var safeId = $('<div>').text(p.phone_id || '').html();
                var iconCls = platRaw === 'ios' ? 'fa-apple' : (platRaw === 'android' ? 'fa-android' : 'fa-mobile');
                var pushBadge = p.has_push
                    ? '<span class="label label-success" style="font-size:10px; margin-left:6px;"><i class="fa fa-bell"></i> Push Active</span>'
                    : '<span class="label label-default" style="font-size:10px; margin-left:6px;">No Push</span>';
                var lastTxt = fmtRelTime(p.last_seen || p.paired_at);
                html += '<div style="display:flex; justify-content:space-between; align-items:center; padding:7px 0; border-top:1px solid rgba(128,128,128,0.18);">' +
                        '<div style="text-align:left; display:flex; align-items:center; flex-wrap:wrap; gap:4px;">' +
                        '<i class="fa ' + iconCls + '" style="width:16px; text-align:center; color:#38bdf8;"></i> ' +
                        '<strong>' + safeLbl + '</strong> ' +
                        '<span class="text-muted" style="font-size:11px;">(' + safePlat + ' &middot; ' + safeId.slice(0, 8) + ')</span>' +
                        (compact ? '' : pushBadge) +
                        (compact ? '' : ' <span class="text-muted" style="font-size:11px; margin-left:8px;"><i class="fa fa-clock-o"></i> Last seen ' + lastTxt + '</span>') +
                        '</div>' +
                        '<button type="button" class="btn btn-xs btn-danger btn-revoke-native-phone" data-pid="' + safeId + '"><i class="fa fa-ban"></i> Revoke</button>' +
                        '</div>';
            });
            return html;
        }

        function refreshCompanionStatus() {
            ajaxGet('/api/kiddogate/service/relayStatus', {}, function(st) {
                var phones = (st && Array.isArray(st.paired_phones)) ? st.paired_phones : [];
                var badgeText, badgeCls;
                if (!st || !st.enabled) {
                    badgeText = 'Relay Off (LAN Only)';
                    badgeCls = 'label label-default';
                } else if (st.connected) {
                    badgeText = 'Remote Relay Connected';
                    badgeCls = 'label label-success';
                } else {
                    badgeText = 'Connecting... ' + (st.last_error || '');
                    badgeCls = 'label label-warning';
                }
                $('#dash-companion-relay-badge').text(badgeText).attr('class', badgeCls);
                $('#dash-companion-count').text(phones.length + (phones.length === 1 ? ' Paired Phone' : ' Paired Phones'));
                if (st && st.plugin_version) {
                    $('#kg-plugin-version').text('v' + String(st.plugin_version)).show();
                }
                var rid = (st && st.router_id) ? String(st.router_id) : '';
                if (rid) {
                    $('#dash-support-router-id').text(rid);
                    $('#dash-support-router-row').css('display', 'flex');
                } else {
                    $('#dash-support-router-row').hide();
                }
                $('#dash-companion-phones-list').html(renderPairedPhonesHtml(phones, false));

                $('#native-relay-badge').text(badgeText).attr('class', badgeCls);
                $('#native-paired-phones-list').html(renderPairedPhonesHtml(phones, true));
            });
        }

        function loadNativeRelayModal(generateQr) {
            refreshCompanionStatus();
            if (generateQr) {
                $('#native-qr-container').html('<i class="fa fa-spinner fa-pulse fa-2x" style="margin-top:85px; color:#0f172a;"></i>');
                ajaxCall('/api/kiddogate/service/createNativePairing', {}, function(res) {
                    if (res && res.result === 'ok' && res.pairing) {
                        var p = res.pairing;
                        var uri = String(p.short_uri || '').replace(/&amp;/gi, '&');
                        if (!uri && p.lan_url && p.pairing_nonce) {
                            var boxParam = p.router_box_pub
                                ? '&b=' + encodeURIComponent(String(p.router_box_pub).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''))
                                : '';
                            uri = 'kiddogate://pair?u=' + p.lan_url + '&n=' + p.pairing_nonce + '&fp=' + (p.fp || '') + boxParam;
                        }
                        if (!uri) {
                            uri = 'kiddogate://pair?data=' + encodeURIComponent(btoa(JSON.stringify(p)));
                        }
                        $('#native-qr-container').html(generateQrSvg(uri));
                        $('#native-pair-code').val(uri);
                    } else {
                        $('#native-qr-container').html('<span class="text-danger">Failed to generate pairing QR</span>');
                    }
                });
            }
        }

        refreshCompanionStatus();
        $('#btn-refresh-companion-status').click(function() {
            refreshCompanionStatus();
        });
        $('#btn-copy-router-id').click(function() {
            var rid = $('#dash-support-router-id').text().trim();
            if (!rid) return;
            var $btn = $(this);
            var done = function() {
                var orig = $btn.html();
                $btn.html('<i class="fa fa-check"></i> Copied');
                setTimeout(function() { $btn.html(orig); }, 1800);
            };
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(rid).then(done).catch(function() {
                    window.prompt('Copy Router Support ID:', rid);
                });
            } else {
                var ta = document.createElement('textarea');
                ta.value = rid;
                document.body.appendChild(ta);
                ta.select();
                try { document.execCommand('copy'); done(); } catch (e) { window.prompt('Copy Router Support ID:', rid); }
                document.body.removeChild(ta);
            }
        });
        $('#btn-dash-pair-phone').click(function() {
            $('#ModalNativePair').modal('show');
            loadNativeRelayModal(true);
        });
        $('#btn-open-native-pair-modal').click(function() {
            $('#ModalNativePair').modal('show');
            loadNativeRelayModal(true);
        });
        $('#btn-regen-native-qr').click(function() {
            loadNativeRelayModal(true);
        });
        $(document).on('click', '.btn-revoke-native-phone', function() {
            var pid = $(this).data('pid');
            if (!pid || !confirm('Revoke access for this paired phone immediately?')) return;
            var btn = $(this);
            btn.prop('disabled', true);
            ajaxCall('/api/kiddogate/service/revokePairedPhone/' + encodeURIComponent(pid), {}, function() {
                refreshCompanionStatus();
            });
        });
    });
</script>

<div id="pc-desktop-busy" style="display:none; position:fixed; top:64px; left:50%; transform:translateX(-50%); z-index:9999; pointer-events:none;">
    <div style="background:rgba(15,23,42,0.95); color:#f8fafc; border:1px solid #38bdf8; padding:9px 18px; border-radius:999px; box-shadow:0 8px 24px rgba(0,0,0,0.45); display:flex; align-items:center; gap:10px; font-size:13px; font-weight:600; white-space:nowrap;">
        <i class="fa fa-spinner fa-pulse" style="color:#38bdf8;"></i>
        <span id="pc-desktop-busy-msg">Applying Parental Control policy...</span>
    </div>
</div>

<div class="content-box" style="padding: 15px; margin-bottom: 20px;">
    <div class="clearfix" style="margin-bottom: 12px;">
        <h3 class="pull-left" style="margin: 0; display:flex; align-items:center; gap:8px;">
            <img src="/kiddogate/logo.png?v=1" alt="KiddoGate" style="width:28px; height:28px; object-fit:contain;" />
            <span><strong>Kiddo<span style="color:#38bdf8;">Gate</span></strong> &middot; {{ lang._('Live Family Profiles') }}</span>
            <span id="kg-plugin-version" class="label label-default" style="display:none; font-size:11px; vertical-align:middle;"></span>
            <a href="/ui/core/firmware#updates" class="btn btn-default btn-xs" style="margin-left:2px;" title="{{ lang._('Check for os-kiddogate updates in OPNsense Firmware') }}">
                <i class="fa fa-cloud-download"></i> {{ lang._('Updates') }}
            </a>
            <span id="pc-router-clock" style="display:none; font-size:13px; font-weight:600; padding:4px 12px; border-radius:999px; background:#1e293b; color:#f8fafc; border:1px solid #38bdf8; vertical-align:middle; margin-left:6px; letter-spacing:0.02em;"></span>
        </h3>
        <div class="pull-right">
            <button id="btn-open-native-pair-modal" type="button" class="btn btn-success btn-sm" style="margin-right: 6px; background:#15803d; border-color:#166534; color:#ffffff; font-weight:600;">
                <i class="fa fa-qrcode"></i> {{ lang._('Pair Mobile App') }}
            </button>
            <button id="btn-open-mobile-modal" type="button" class="btn btn-info btn-sm" style="margin-right: 6px;">
                <i class="fa fa-mobile fa-lg"></i> {{ lang._('Web App (QR / Link)') }}
            </button>
            <a href="/ui/kiddogate/profiles" class="btn btn-primary btn-sm">
                <i class="fa fa-sliders"></i> {{ lang._('Manage Profiles, Devices, Schedules & Activity Logs') }}
            </a>
        </div>
    </div>
    <div id="unknown-devices-banner" style="display:none; margin-bottom: 14px;"></div>
    <div class="row" id="profile-cards-container" style="display: flex; flex-wrap: wrap;">
        <div class="col-xs-12 text-muted"><i class="fa fa-spinner fa-pulse"></i> {{ lang._('Loading live profile status...') }}</div>
    </div>
</div>

<div class="content-box" style="padding: 14px 15px; margin-bottom: 20px;">
    <div style="margin-bottom: 8px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
        <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
            <strong style="font-size:14px;"><i class="fa fa-mobile fa-lg" style="color:#38bdf8;"></i> {{ lang._('Companion Mobile Apps') }}</strong>
            <span id="dash-companion-relay-badge" class="label label-default">Checking...</span>
            <span id="dash-companion-count" class="text-muted" style="font-size:12px;"></span>
        </div>
        <div>
            <button id="btn-refresh-companion-status" type="button" class="btn btn-default btn-xs" style="margin-right:4px;" title="Refresh status">
                <i class="fa fa-refresh"></i>
            </button>
            <button id="btn-dash-pair-phone" type="button" class="btn btn-success btn-xs" style="background:#15803d; border-color:#166534; color:#ffffff; font-weight:600;">
                <i class="fa fa-qrcode"></i> {{ lang._('Pair Phone') }}
            </button>
        </div>
    </div>
    <div id="dash-support-router-row" style="display:none; margin-bottom: 8px; padding: 6px 10px; border-radius: 6px; background: rgba(128,128,128,0.08); align-items:center; justify-content:space-between; flex-wrap:wrap; gap:6px;">
        <div style="font-size:12px;">
            <span class="text-muted"><i class="fa fa-life-ring"></i> {{ lang._('Router Support ID:') }}</span>
            <code id="dash-support-router-id" style="margin-left:6px; font-size:12px; user-select:all;"></code>
        </div>
        <button id="btn-copy-router-id" type="button" class="btn btn-default btn-xs" title="Copy Router Support ID">
            <i class="fa fa-copy"></i> {{ lang._('Copy ID') }}
        </button>
    </div>
    <div id="dash-companion-phones-list">
        <div class="text-muted" style="font-size:12px;"><i class="fa fa-spinner fa-pulse"></i> {{ lang._('Loading paired mobile apps...') }}</div>
    </div>
</div>

<div class="content-box" style="padding-bottom: 1.5em;">
    {{ partial("layout_partials/base_form", ['fields':generalForm, 'id':'frm_general_settings']) }}
    <div class="col-md-12">
        <hr />
        <button class="btn btn-primary" id="saveAct" type="button">
            <b>{{ lang._('Apply General Settings') }}</b> <i id="saveAct_progress"></i>
        </button>
    </div>
</div>

<!-- Native iOS/Android App E2EE Pairing Modal -->
<div class="modal fade" id="ModalNativePair" tabindex="-1" role="dialog">
    <div class="modal-dialog" role="document">
        <div class="modal-content">
            <div class="modal-header">
                <button type="button" class="close" data-dismiss="modal"><span>&times;</span></button>
                <h4 class="modal-title"><i class="fa fa-qrcode"></i> {{ lang._('Pair KiddoGate Native App (iOS / Android)') }}</h4>
            </div>
            <div class="modal-body" style="text-align: center;">
                <div style="margin-bottom: 10px;">
                    <span id="native-relay-badge" class="label label-default">Checking relay status...</span>
                </div>
                <p class="text-muted">
                    {{ lang._('Open the KiddoGate Mobile App on your iPhone or Android while on Home Wi-Fi and scan this 90-second single-use pairing QR code:') }}
                </p>
                <div id="native-qr-container" style="margin: 12px auto; background: #fff; padding: 14px; display: inline-block; border-radius: 12px; min-width: 228px; min-height: 228px;"></div>
                <div class="form-group" style="margin-top: 10px; text-align: left;">
                    <label>{{ lang._('Or copy pairing code:') }}</label>
                    <input type="text" id="native-pair-code" class="form-control" readonly onclick="this.select();" />
                </div>
                <div style="margin-top: 14px; text-align: left;">
                    <strong>{{ lang._('Paired Mobile Phones:') }}</strong>
                    <div id="native-paired-phones-list" style="margin-top: 6px;"></div>
                </div>
            </div>
            <div class="modal-footer">
                <button type="button" id="btn-regen-native-qr" class="btn btn-info pull-left">
                    <i class="fa fa-refresh"></i> {{ lang._('Generate New QR') }}
                </button>
                <button type="button" class="btn btn-default" data-dismiss="modal">{{ lang._('Close') }}</button>
            </div>
        </div>
    </div>
</div>

<!-- Flexible Bonus Time Modal -->
<div class="modal fade" id="ModalBonusTime" tabindex="-1" role="dialog">
    <div class="modal-dialog modal-sm" role="document">
        <div class="modal-content">
            <div class="modal-header">
                <button type="button" class="close" data-dismiss="modal"><span>&times;</span></button>
                <h4 class="modal-title"><i class="fa fa-clock-o"></i> <span id="modal-bonus-title">{{ lang._('Add Time') }}</span></h4>
            </div>
            <div class="modal-body">
                <input type="hidden" id="modal-bonus-uuid" />
                <div class="btn-group btn-group-justified" role="group" style="margin-bottom:14px;">
                    <div class="btn-group"><button type="button" class="btn btn-default btn-sm act-modal-bonus-preset" data-bonus="5">+5m</button></div>
                    <div class="btn-group"><button type="button" class="btn btn-default btn-sm act-modal-bonus-preset" data-bonus="15">+15m</button></div>
                    <div class="btn-group"><button type="button" class="btn btn-default btn-sm act-modal-bonus-preset" data-bonus="30">+30m</button></div>
                    <div class="btn-group"><button type="button" class="btn btn-default btn-sm act-modal-bonus-preset" data-bonus="60">+1h</button></div>
                    <div class="btn-group"><button type="button" class="btn btn-default btn-sm act-modal-bonus-preset" data-bonus="120">+2h</button></div>
                </div>
                <div class="well well-sm" style="text-align:center; margin-bottom:10px;">
                    <div id="modal-bonus-preview" style="font-size:18px; font-weight:bold; margin-bottom:10px;">+30m (30 min)</div>
                    <div class="row">
                        <div class="col-xs-6">
                            <small class="text-muted"><strong>{{ lang._('Hours') }}</strong></small><br/>
                            <div class="btn-group" style="margin-top:4px;">
                                <button type="button" class="btn btn-default btn-xs act-bonus-step" data-delta="-60">&minus;</button>
                                <span id="modal-bonus-hours" class="btn btn-default btn-xs disabled" style="min-width:34px; color:#333;">0h</span>
                                <button type="button" class="btn btn-default btn-xs act-bonus-step" data-delta="60">+</button>
                            </div>
                        </div>
                        <div class="col-xs-6">
                            <small class="text-muted"><strong>{{ lang._('Minutes') }}</strong></small><br/>
                            <div class="btn-group" style="margin-top:4px;">
                                <button type="button" class="btn btn-default btn-xs act-bonus-step" data-delta="-5">&minus;</button>
                                <span id="modal-bonus-mins" class="btn btn-default btn-xs disabled" style="min-width:34px; color:#333;">30m</span>
                                <button type="button" class="btn btn-default btn-xs act-bonus-step" data-delta="5">+</button>
                            </div>
                        </div>
                    </div>
                </div>
                <button type="button" id="btn-modal-bonus-grant" class="btn btn-primary btn-block"><i class="fa fa-check"></i> {{ lang._('Grant +30m') }}</button>
                <button type="button" id="btn-modal-bonus-reset" class="btn btn-danger btn-xs btn-block" style="margin-top:8px;"><i class="fa fa-refresh"></i> {{ lang._("Reset Today's Time & Bonus") }}</button>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-default" data-dismiss="modal">{{ lang._('Close') }}</button>
            </div>
        </div>
    </div>
</div>

<!-- Companion Mobile App Pairing Modal -->
<div class="modal fade" id="ModalMobilePair" tabindex="-1" role="dialog">
    <div class="modal-dialog" role="document">
        <div class="modal-content">
            <div class="modal-header">
                <button type="button" class="close" data-dismiss="modal"><span>&times;</span></button>
                <h4 class="modal-title"><i class="fa fa-mobile"></i> {{ lang._('Pair KiddoGate Companion Mobile App') }}</h4>
            </div>
            <div class="modal-body" style="text-align: center;">
                <p class="text-muted">
                    {{ lang._('Scan this QR code with your iPhone or Android camera while connected to Wi-Fi, then tap "Add to Home Screen" in Safari or Chrome to install the standalone KiddoGate app!') }}
                </p>
                <div id="mobile-qr-container" style="margin: 15px auto; background: #fff; padding: 14px; display: inline-block; border-radius: 12px; min-width: 228px; min-height: 228px;">
                </div>
                <div style="margin-top: 10px;">
                    <strong>{{ lang._('Or open on your phone:') }}</strong>
                    <a id="mobile-base-link" href="/kiddogate/" target="_blank"></a>
                    <br/>
                    <span>{{ lang._('Parent Sign-In Passcode:') }} <code id="mobile-pair-pin" style="font-size: 115%;"></code></span>
                </div>
                <div class="form-group" style="margin-top: 14px; text-align: left;">
                    <label>{{ lang._('One-Click Auto-Sign-In Pairing Link:') }}</label>
                    <input type="text" id="mobile-pair-url" class="form-control" readonly onclick="this.select();" />
                </div>
            </div>
            <div class="modal-footer">
                <button type="button" id="btn-rotate-mobile-token" class="btn btn-warning pull-left">
                    <i class="fa fa-refresh"></i> {{ lang._('Revoke & Regenerate QR Token') }}
                </button>
                <a id="mobile-open-link" href="/kiddogate/" target="_blank" class="btn btn-primary">
                    <i class="fa fa-external-link"></i> {{ lang._('Preview Mobile App') }}
                </a>
                <button type="button" class="btn btn-default" data-dismiss="modal">{{ lang._('Close') }}</button>
            </div>
        </div>
    </div>
</div>
