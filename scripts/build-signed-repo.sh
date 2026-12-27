#!/bin/sh
# =============================================================================
# KiddoGate Signed Public FreeBSD/OPNsense Package Repository Builder
# Run this on OPNsense (or any FreeBSD 14 host) to produce a ready-to-publish
# static directory (`dist-pkg-repo/`) for https://pkg.kiddogate.com
#
# Output structure (ready for Cloudflare Pages or R2):
#   dist-pkg-repo/
#     index.html
#     opnsense.sh                      <- 1-line user bootstrap script
#     kiddogate.pub                    <- RSA-4096 public signing key
#     FreeBSD:14:amd64/                <- Signed pkg repo (x86_64)
#     FreeBSD:14:aarch64/              <- Signed pkg repo (ARM64)
# =============================================================================
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${1:-${REPO_ROOT}/dist-pkg-repo}"
KEY_DIR="${2:-/root/kiddogate-pkg-keys}"
PRIV_KEY="${KEY_DIR}/kiddogate.key"
PUB_KEY="${KEY_DIR}/kiddogate.pub"

PKG_NAME="os-kiddogate"
PKG_VERSION="${PKG_VERSION:-3.3.10}"
REPO_URL="${REPO_URL:-https://pkg.kiddogate.com}"

# 1. Ensure RSA-4096 signing keypair exists (NEVER commit or upload private key!)
mkdir -p "${KEY_DIR}"
chmod 700 "${KEY_DIR}"
if [ ! -f "${PRIV_KEY}" ]; then
    echo "[*] Generating new 4096-bit RSA pkg signing keypair in ${KEY_DIR}..."
    openssl genrsa -out "${PRIV_KEY}" 4096
    chmod 400 "${PRIV_KEY}"
    openssl rsa -in "${PRIV_KEY}" -out "${PUB_KEY}" -pubout
    chmod 644 "${PUB_KEY}"
    echo "[!] BACK UP ${PRIV_KEY} to your password manager — losing it requires users to re-trust a new key!"
fi

FINGERPRINT="$(sha256 -q "${PUB_KEY}")"
echo "[*] Using signing key fingerprint: ${FINGERPRINT}"

# 2. Stage plugin files
STAGEDIR="$(mktemp -d /tmp/os-kiddogate-pkg.XXXXXX)"
trap 'rm -rf "${STAGEDIR}"' EXIT

mkdir -p "${STAGEDIR}/etc/inc/plugins.inc.d"
mkdir -p "${STAGEDIR}/usr/local/etc/inc/plugins.inc.d"
mkdir -p "${STAGEDIR}/usr/local/etc/rc.d"
mkdir -p "${STAGEDIR}/usr/local/opnsense"
mkdir -p "${STAGEDIR}/usr/local/opnsense/www/kiddogate"
mkdir -p "${STAGEDIR}/usr/local/www/kiddogate"

cp -Rf "${REPO_ROOT}/src/etc/inc/"* "${STAGEDIR}/etc/inc/"
cp -Rf "${REPO_ROOT}/src/etc/inc/"* "${STAGEDIR}/usr/local/etc/inc/"
cp -f "${REPO_ROOT}/src/etc/rc.d/os-kiddogate" "${STAGEDIR}/usr/local/etc/rc.d/os-kiddogate"
cp -Rf "${REPO_ROOT}/src/opnsense/"* "${STAGEDIR}/usr/local/opnsense/"
cp -Rf "${REPO_ROOT}/src/www/kiddogate/"* "${STAGEDIR}/usr/local/opnsense/www/kiddogate/"
cp -Rf "${REPO_ROOT}/src/www/kiddogate/"* "${STAGEDIR}/usr/local/www/kiddogate/"

# Strip any Windows CRLF line endings from staged scripts/configs so FreeBSD shebangs never fail
find "${STAGEDIR}" -type f \( -name "*.py" -o -name "*.sh" -o -name "*.php" -o -name "*.conf" -o -name "*.xml" -o -name "*.volt" -o -name "os-kiddogate" -o -name "+TARGETS" -o -name "rc.conf.d" \) -exec sed -i '' 's/\r$//' {} +

chmod 755 "${STAGEDIR}/usr/local/etc/rc.d/os-kiddogate"
chmod 755 "${STAGEDIR}/usr/local/opnsense/scripts/OPNsense/KiddoGate/kiddogated.py"

PLIST="${STAGEDIR}/plist"
(cd "${STAGEDIR}" && find etc usr -type f | sort) > "${PLIST}"

cat <<EOF > "${STAGEDIR}/+MANIFEST"
name: "${PKG_NAME}"
version: "${PKG_VERSION}"
origin: "security/${PKG_NAME}"
comment: "KiddoGate — Parental Control (Profiles, Schedules, L7 App & DNS Filtering, Quotas)"
desc: "KiddoGate Parental Control plugin for OPNsense providing per-child profiles, time schedules, quick pause, daily & per-app screen-time quotas, Unbound DNS SafeSearch/Category filtering, Suricata L7 NGFW app blocking, Kids Request Portal, and encrypted iOS/Android Companion App."
maintainer: "support@kiddogate.com"
www: "https://kiddogate.com"
abi: "FreeBSD:14:*"
arch: "freebsd:14:*"
prefix: "/"
categories: [ "security" ]
vital: false
scripts: {
  post-install: <<EOD
#!/bin/sh
mkdir -p /var/unbound/etc
rm -f /usr/local/etc/unbound.opnsense.d/kiddogate_dns.conf
service configd restart >/dev/null 2>&1 || true
rm -rf /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json /var/cache/opnsense/templates/OPNsense/KiddoGate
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
rm -rf /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json /var/cache/opnsense/templates/OPNsense/KiddoGate
/usr/local/etc/rc.configure_plugins >/dev/null 2>&1 || true
/usr/local/sbin/configctl filter reload >/dev/null 2>&1 || true
EOD
}
EOF

# 3. Build signed FreeBSD pkg repos for FreeBSD 14 (OPNsense 24.7–26.1) and FreeBSD 15 (OPNsense 26.7+)
rm -rf "${OUT_DIR}"
for FBSD_VER in 14 15; do
  sed -e "s/^abi: .*/abi: \"FreeBSD:${FBSD_VER}:*\"/" \
      -e "s/^arch: .*/arch: \"freebsd:${FBSD_VER}:*\"/" \
      "${STAGEDIR}/+MANIFEST" > "${STAGEDIR}/+MANIFEST.tmp"
  mv -f "${STAGEDIR}/+MANIFEST.tmp" "${STAGEDIR}/+MANIFEST"

  mkdir -p "${OUT_DIR}/FreeBSD:${FBSD_VER}:amd64" "${OUT_DIR}/FreeBSD:${FBSD_VER}:aarch64"
  echo "[*] Creating architecture-independent package ${PKG_NAME}-${PKG_VERSION}.pkg (FreeBSD:${FBSD_VER}:*)..."
  pkg -o "ABI=FreeBSD:${FBSD_VER}:amd64" create -m "${STAGEDIR}" -r "${STAGEDIR}" -p "${PLIST}" -o "${OUT_DIR}/FreeBSD:${FBSD_VER}:amd64"
  cp -f "${OUT_DIR}/FreeBSD:${FBSD_VER}:amd64/"*.pkg "${OUT_DIR}/FreeBSD:${FBSD_VER}:aarch64/"

  echo "[*] Signing pkg repository catalogs for FreeBSD:${FBSD_VER}..."
  pkg -o "ABI=FreeBSD:${FBSD_VER}:amd64" repo "${OUT_DIR}/FreeBSD:${FBSD_VER}:amd64" "${PRIV_KEY}"
  pkg -o "ABI=FreeBSD:${FBSD_VER}:aarch64" repo "${OUT_DIR}/FreeBSD:${FBSD_VER}:aarch64" "${PRIV_KEY}"
done
echo "[*] Verifying embedded signature in FreeBSD:15:amd64/packagesite.pkg:"
tar -tf "${OUT_DIR}/FreeBSD:15:amd64/packagesite.pkg"

cp -f "${PUB_KEY}" "${OUT_DIR}/kiddogate.pub"
PUB_KEY_CONTENT="$(cat "${PUB_KEY}")"

# 4. Generate 1-line user bootstrap script (opnsense.sh) with pinned RSA-4096 public key
cat <<EOF > "${OUT_DIR}/opnsense.sh"
#!/bin/sh
# KiddoGate Signed OPNsense Repository Bootstrap
# Usage: fetch -o - ${REPO_URL}/opnsense.sh | sh   (or '| sudo sh' if non-root)
set -e

if [ "\$(id -u)" -ne 0 ]; then
  echo "[!] Please run as root, or pipe to sudo sh:"
  echo "    fetch -o - ${REPO_URL}/opnsense.sh | sudo sh"
  exit 1
fi

PUB_PATH="/usr/local/etc/pkg/kiddogate.pub"
REPO_CONF="/usr/local/etc/pkg/repos/KiddoGate.conf"

echo "[*] Registering signed KiddoGate OPNsense plugin repository..."
mkdir -p /usr/local/etc/pkg/repos

cat <<'PUBEOF' > "\${PUB_PATH}"
${PUB_KEY_CONTENT}
PUBEOF
chmod 644 "\${PUB_PATH}"

cat <<'REPOEOF' > "\${REPO_CONF}"
KiddoGate: {
  url: "${REPO_URL}/\${ABI}",
  signature_type: "pubkey",
  pubkey: "/usr/local/etc/pkg/kiddogate.pub",
  priority: 5,
  enabled: yes
}
REPOEOF

# Remove legacy local dev repo if present
rm -f /usr/local/etc/pkg/repos/LocalKiddoGate.conf

echo "[*] Updating OPNsense package catalog..."
pkg update -r KiddoGate

echo ""
echo "[+] KiddoGate repository is ready!"
echo "    1. Open OPNsense WebGUI -> System -> Firmware -> Plugins"
echo "    2. Click 'Check for updates' (or refresh the page)"
echo "    3. Search 'os-kiddogate' and click '+' to install from the GUI!"
echo ""
echo "    (Or install immediately via CLI: pkg install -y os-kiddogate)"
EOF
chmod 644 "${OUT_DIR}/opnsense.sh"

# 5. GitHub Pages CNAME + clean index.html
echo "pkg.kiddogate.com" > "${OUT_DIR}/CNAME"
cat <<HTMLEOF > "${OUT_DIR}/index.html"
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>KiddoGate Package Repository</title>
  <style>
    body{font-family:system-ui,sans-serif;background:#070d19;color:#f8fafc;max-width:680px;margin:60px auto;padding:0 20px;line-height:1.6}
    pre{background:#0f172a;border:1px solid #243247;padding:14px;border-radius:10px;overflow-x:auto;color:#5eead4}
    a{color:#38bdf8}
  </style>
</head>
<body>
  <h1>🛡️ KiddoGate Signed OPNsense Repository</h1>
  <p>Run this one-time command on your OPNsense router to enable 1-click GUI installation and automatic updates in <strong>System → Firmware → Plugins</strong>:</p>
  <pre><code>fetch -o - ${REPO_URL}/opnsense.sh | sh</code></pre>
  <p>Documentation: <a href="https://kiddogate.com/docs.html">kiddogate.com/docs.html</a></p>
</body>
</html>
HTMLEOF

echo ""
echo "================================================================"
echo "  Signed KiddoGate pkg repo built at: ${OUT_DIR}"
echo "  Repo URL   : ${REPO_URL}"
echo "  Package    : ${PKG_NAME}-${PKG_VERSION}.pkg"
echo "  Fingerprint: ${FINGERPRINT}"
echo "================================================================"
