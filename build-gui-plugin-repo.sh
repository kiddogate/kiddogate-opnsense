#!/bin/sh
# Builds os-kiddogate into a standard FreeBSD/OPNsense .pkg and registers
# a local package repository so it appears in System -> Firmware -> Plugins in the GUI.
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
STAGEDIR="$(mktemp -d /tmp/os-kiddogate-stage.XXXXXX)"
trap 'rm -rf "${STAGEDIR}"' EXIT
REPO_DIR="/var/db/kiddogate-repo"
REPO_CONF="/usr/local/etc/pkg/repos/LocalKiddoGate.conf"

PKG_NAME="os-kiddogate"
PKG_VERSION="3.2.2_1"
ARCH="$(pkg config ABI)"

echo "[*] Creating staging directory at ${STAGEDIR}..."
rm -rf "${STAGEDIR}"
mkdir -p "${STAGEDIR}/etc/inc/plugins.inc.d"
mkdir -p "${STAGEDIR}/usr/local/etc/inc/plugins.inc.d"
mkdir -p "${STAGEDIR}/usr/local/etc/rc.d"
mkdir -p "${STAGEDIR}/usr/local/opnsense"
mkdir -p "${STAGEDIR}/usr/local/opnsense/www/kiddogate"
mkdir -p "${STAGEDIR}/usr/local/www/kiddogate"

# Copy files into stage tree (OPNsense lighttpd serves /usr/local/opnsense/www/ as document root)
cp -Rf "${SCRIPT_DIR}/src/etc/inc/"* "${STAGEDIR}/etc/inc/"
cp -Rf "${SCRIPT_DIR}/src/etc/inc/"* "${STAGEDIR}/usr/local/etc/inc/"
cp -f "${SCRIPT_DIR}/src/etc/rc.d/os-kiddogate" "${STAGEDIR}/usr/local/etc/rc.d/os-kiddogate"
cp -Rf "${SCRIPT_DIR}/src/opnsense/"* "${STAGEDIR}/usr/local/opnsense/"
cp -Rf "${SCRIPT_DIR}/src/www/kiddogate/"* "${STAGEDIR}/usr/local/opnsense/www/kiddogate/"
cp -Rf "${SCRIPT_DIR}/src/www/kiddogate/"* "${STAGEDIR}/usr/local/www/kiddogate/"

chmod 755 "${STAGEDIR}/usr/local/etc/rc.d/os-kiddogate"
chmod 755 "${STAGEDIR}/usr/local/opnsense/scripts/OPNsense/KiddoGate/kiddogated.py"

# Generate pkg-plist automatically from staged files
PLIST="${STAGEDIR}/plist"
(cd "${STAGEDIR}" && find etc usr -type f) > "${PLIST}"

# Create +MANIFEST
cat <<EOF > "${STAGEDIR}/+MANIFEST"
name: "${PKG_NAME}"
version: "${PKG_VERSION}"
origin: "security/${PKG_NAME}"
comment: "KiddoGate — Advanced Parental Control (Profiles, Schedules, L7 App & DNS Filtering, Quotas)"
desc: "KiddoGate Parental Control plugin for OPNsense providing per-child profiles, time schedules, quick pause, daily & per-app screen-time quotas, Unbound DNS SafeSearch/Category filtering, Suricata L7 NGFW app blocking, Captive-Portal Block Page, and Mobile Companion App."
maintainer: "admin@opnsense.local"
www: "https://opnsense.org"
ABI: "${ARCH}"
arch: "${ARCH}"
prefix: "/"
categories: [ "security" ]
vital: false
scripts: {
  post-install: <<EOD
#!/bin/sh
mkdir -p /var/unbound/etc
rm -f /usr/local/etc/unbound.opnsense.d/kiddogate_dns.conf
service configd restart >/dev/null 2>&1 || true
rm -rf /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json /var/cache/opnsense/templates/*
/usr/local/sbin/configctl template reload OPNsense/KiddoGate >/dev/null 2>&1 || true
/usr/local/etc/rc.configure_plugins >/dev/null 2>&1 || true
/usr/local/sbin/configctl filter reload >/dev/null 2>&1 || true
/usr/local/sbin/configctl kiddogate restart >/dev/null 2>&1 || true
/usr/local/sbin/configctl kiddogate sync >/dev/null 2>&1 || true
EOD
  post-deinstall: <<EOD
#!/bin/sh
/usr/local/sbin/configctl kiddogate stop >/dev/null 2>&1 || true
rm -f /var/unbound/etc/kiddogate_dns.conf /usr/local/etc/unbound.opnsense.d/kiddogate_dns.conf
service configd restart >/dev/null 2>&1 || true
rm -rf /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json /var/cache/opnsense/templates/*
/usr/local/etc/rc.configure_plugins >/dev/null 2>&1 || true
/usr/local/sbin/configctl filter reload >/dev/null 2>&1 || true
EOD
}
EOF

echo "[*] Building FreeBSD package (${PKG_NAME}-${PKG_VERSION}.pkg)..."
rm -rf "${REPO_DIR}"
mkdir -p "${REPO_DIR}"
chmod 750 "${REPO_DIR}"
pkg create -m "${STAGEDIR}" -r "${STAGEDIR}" -p "${PLIST}" -o "${REPO_DIR}"

echo "[*] Indexing local OPNsense pkg repository at ${REPO_DIR}..."
pkg repo "${REPO_DIR}"

echo "[*] Registering local repository in ${REPO_CONF}..."
cat <<EOF > "${REPO_CONF}"
LocalKiddoGate: {
  url: "file://${REPO_DIR}",
  signature_type: "none",
  priority: 100,
  enabled: yes
}
EOF

echo "[*] Refreshing pkg catalog..."
pkg update -f

# If os-kiddogate is already installed, automatically reinstall/upgrade it from the updated local repo
if pkg info -e "${PKG_NAME}"; then
    echo "[*] Upgrading installed ${PKG_NAME} package to ${PKG_VERSION}..."
    pkg install -y -f -r LocalKiddoGate "${PKG_NAME}"
fi

rm -rf "${STAGEDIR}"

echo ""
echo "[+] Success! '${PKG_NAME}' is now registered in OPNsense's package catalog."
echo "    1. Open the OPNsense Web GUI"
echo "    2. Go to System -> Firmware -> Plugins"
echo "    3. Click 'Check for updates' (or refresh the page)"
echo "    4. Find 'os-kiddogate' in the list and click the '+' button to install it from the GUI!"
