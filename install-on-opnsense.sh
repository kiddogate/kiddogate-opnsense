#!/bin/sh
# Installer & seamless migrator for os-kiddogate on OPNsense
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# 1. Gracefully migrate from legacy os-famsense or os-parentalcontrol if present
if [ -f /usr/local/etc/rc.d/os-famsense ] || [ -f /etc/inc/plugins.inc.d/famsense.inc ] || pkg info -e os-famsense >/dev/null 2>&1; then
    echo "[*] Previous os-famsense detected - stopping old daemon and migrating config/state to os-kiddogate..."
    /usr/local/sbin/configctl famsense stop >/dev/null 2>&1 || true
    pkill -f famsensed.py >/dev/null 2>&1 || true
    if pkg info -e os-famsense >/dev/null 2>&1; then
        pkg delete -y os-famsense >/dev/null 2>&1 || true
    fi
    rm -f /etc/inc/plugins.inc.d/famsense.inc /usr/local/etc/inc/plugins.inc.d/famsense.inc
    rm -f /usr/local/etc/rc.d/os-famsense /etc/rc.conf.d/famsense
    rm -f /var/unbound/etc/famsense_dns.conf /usr/local/etc/unbound.opnsense.d/famsense_dns.conf
    rm -f /usr/local/etc/suricata/conf.d/famsense_l7.yaml
    rm -f /usr/local/etc/suricata/opnsense.rules/famsense.rules /usr/local/etc/suricata/rules/famsense.rules
    if [ -f /usr/local/etc/suricata/installed_rules.yaml ]; then
        sed -i '' '/famsense\.rules/d' /usr/local/etc/suricata/installed_rules.yaml 2>/dev/null || true
    fi
    rm -f /usr/local/opnsense/service/conf/actions.d/actions_famsense.conf
    rm -f /usr/local/etc/pkg/repos/LocalFamSense.conf
    rm -rf /var/db/famsense-repo
    for sfx in state requests trusted hostnames asn_cache feeds_cache dns_ip_cache catalog_cache; do
        if [ -f "/var/db/famsense_${sfx}.json" ] && [ ! -f "/var/db/kiddogate_${sfx}.json" ]; then
            cp -p "/var/db/famsense_${sfx}.json" "/var/db/kiddogate_${sfx}.json"
        fi
    done
    if [ -f /conf/config.xml ]; then
        cp -p /conf/config.xml "/conf/config.xml.bak.kiddogate.$(date +%Y%m%d%H%M%S)"
        /usr/local/bin/python3 - <<'PYEOF'
import copy, xml.etree.ElementTree as ET
cfg_path = "/conf/config.xml"
tree = ET.parse(cfg_path)
root = tree.getroot()
opn = root.find("OPNsense")
if opn is not None:
    old_el = opn.find("FamSense")
    new_el = opn.find("KiddoGate")
    if old_el is not None and new_el is None:
        cloned = copy.deepcopy(old_el)
        cloned.tag = "KiddoGate"
        opn.append(cloned)
        tree.write(cfg_path, encoding="utf-8", xml_declaration=True)
        print("[+] Migrated <OPNsense><FamSense> config to <OPNsense><KiddoGate>.")
PYEOF
    fi
fi

if [ -f /usr/local/etc/rc.d/os-parentalcontrol ] || [ -f /etc/inc/plugins.inc.d/parentalcontrol.inc ] || pkg info -e os-parentalcontrol >/dev/null 2>&1; then
    echo "[*] Legacy os-parentalcontrol detected - stopping old daemon and migrating config/state to os-kiddogate..."
    /usr/local/sbin/configctl parentalcontrol stop >/dev/null 2>&1 || true
    pkill -f parentalcontrold.py >/dev/null 2>&1 || true
    if pkg info -e os-parentalcontrol >/dev/null 2>&1; then
        pkg delete -y os-parentalcontrol >/dev/null 2>&1 || true
    fi
    rm -f /etc/inc/plugins.inc.d/parentalcontrol.inc /usr/local/etc/inc/plugins.inc.d/parentalcontrol.inc
    rm -f /usr/local/etc/rc.d/os-parentalcontrol /etc/rc.conf.d/parentalcontrol
    rm -f /var/unbound/etc/parentalcontrol_dns.conf /usr/local/etc/unbound.opnsense.d/parentalcontrol_dns.conf
    rm -f /usr/local/etc/suricata/conf.d/parentalcontrol_l7.yaml
    rm -f /usr/local/opnsense/service/conf/actions.d/actions_parentalcontrol.conf
    rm -f /usr/local/etc/pkg/repos/LocalParentalControl.conf
    rm -rf /usr/local/www/parentalcontrol-repo
    # Copy legacy state/trusted/cache JSONs to kiddogate_* if not already present
    for sfx in state requests trusted hostnames asn_cache feeds_cache; do
        if [ -f "/var/db/parentalcontrol_${sfx}.json" ] && [ ! -f "/var/db/kiddogate_${sfx}.json" ]; then
            cp -p "/var/db/parentalcontrol_${sfx}.json" "/var/db/kiddogate_${sfx}.json"
        fi
    done
    # Migrate <OPNsense><ParentalControl> -> <OPNsense><KiddoGate> inside /conf/config.xml safely
    if [ -f /conf/config.xml ]; then
        cp -p /conf/config.xml "/conf/config.xml.bak.kiddogate.$(date +%Y%m%d%H%M%S)"
        /usr/local/bin/python3 - <<'PYEOF'
import copy, xml.etree.ElementTree as ET
cfg_path = "/conf/config.xml"
tree = ET.parse(cfg_path)
root = tree.getroot()
opn = root.find("OPNsense")
if opn is not None:
    old_el = opn.find("ParentalControl")
    new_el = opn.find("KiddoGate")
    if old_el is not None and new_el is None:
        cloned = copy.deepcopy(old_el)
        cloned.tag = "KiddoGate"
        opn.append(cloned)
        tree.write(cfg_path, encoding="utf-8", xml_declaration=True)
        print("[+] Migrated <OPNsense><ParentalControl> config to <OPNsense><KiddoGate>.")
PYEOF
    fi
fi

echo "[*] Copying KiddoGate MVC files, templates, scripts, Mobile PWA, and rc.d hooks to / ..."
mkdir -p /usr/local/etc/inc/plugins.inc.d
mkdir -p /usr/local/opnsense/www/kiddogate
mkdir -p /usr/local/www/kiddogate
cp -Rfv "${SCRIPT_DIR}/src/etc/"* /etc/
cp -Rfv "${SCRIPT_DIR}/src/etc/inc/"* /usr/local/etc/inc/
cp -Rfv "${SCRIPT_DIR}/src/opnsense/"* /usr/local/opnsense/
cp -Rfv "${SCRIPT_DIR}/src/www/kiddogate/"* /usr/local/opnsense/www/kiddogate/
cp -Rfv "${SCRIPT_DIR}/src/www/kiddogate/"* /usr/local/www/kiddogate/
cp -fv "${SCRIPT_DIR}/src/etc/rc.d/os-kiddogate" /usr/local/etc/rc.d/os-kiddogate

# Leave lightweight redirects at /famsense/ and /parental-app/ -> /kiddogate/ for existing phone bookmarks
mkdir -p /usr/local/opnsense/www/famsense /usr/local/www/famsense /usr/local/opnsense/www/parental-app /usr/local/www/parental-app
for pdir in /usr/local/opnsense/www/famsense /usr/local/www/famsense /usr/local/opnsense/www/parental-app /usr/local/www/parental-app; do
    cat <<'REOF' > "${pdir}/index.php"
<?php
header('Location: /kiddogate/index.php', true, 302);
exit;
REOF
done

echo "[*] Setting executable permissions..."
chmod +x /usr/local/etc/rc.d/os-kiddogate
chmod +x /usr/local/opnsense/scripts/OPNsense/KiddoGate/kiddogated.py

echo "[*] Ensuring Unbound include directory is configured..."
mkdir -p /var/unbound/etc

echo "[*] Restarting configd, clearing OPNsense MVC cache, and starting KiddoGate..."
service configd restart
rm -rf /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json /var/cache/opnsense/templates/*
configctl template reload OPNsense/KiddoGate
/usr/local/etc/rc.configure_plugins
configctl filter reload
configctl kiddogate restart || true
sleep 2

echo "[+] os-kiddogate installed! Open Services -> KiddoGate in OPNsense Web GUI or https://<router>/kiddogate/"
