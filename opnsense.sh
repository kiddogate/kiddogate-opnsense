#!/bin/sh
# KiddoGate Signed OPNsense Repository Bootstrap
# Usage: fetch -o - https://pkg.kiddogate.com/opnsense.sh | sh   (or '| sudo sh' if non-root)
set -e

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Please run as root, or pipe to sudo sh:"
  echo "    fetch -o - https://pkg.kiddogate.com/opnsense.sh | sudo sh"
  exit 1
fi

PUB_PATH="/usr/local/etc/pkg/kiddogate.pub"
REPO_CONF="/usr/local/etc/pkg/repos/KiddoGate.conf"

echo "[*] Registering signed KiddoGate OPNsense plugin repository..."
mkdir -p /usr/local/etc/pkg/repos

cat <<'PUBEOF' > "${PUB_PATH}"
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAnmdWIbLtgLje0cLaiMan
DGoRsgUgegP0cgkR4EmO2Bl2XpoNpDejuro32tEoZYC77b7lsIQpRN5q2Vr/JPtW
1i5+ixn2vDAZHIvIwRWpoJpKgG0pi9PWx7iaQHxKH6Oyo6JrvWwf+XydHwWtiOD6
VPA9vMToeQkFAp1IP4Dmx4v70zo2oFs/0Wa/0SuxI9TaYGTrG+rZyA3c8IzqktaO
6LUP4arP4N6GIvH+jdMFVzf5fo9Fr7Vf4355lcP0c3l9Kh41dqe/IT80WSV2jCza
eew14CI2Sbl+TIGTeUEzHdUqlRFCjBFFBgRJs/h4zaPjJKIOPtv0eGqcCe5Yshij
FZyLNPtGZc+ttrpYF7nl1KXZIZBCUXpxwapo7Mxb14pKr2yW58/jNeO/98/QTAJ0
uM9svY4Ls++LLjTORbPK61j3HURDOldjOBtP0vjzOqEwYqBK3KimZTEeGv5ZS4k+
SytyJJmdFBwFhRChK0YPfDeV3aOorkFz8867dwjwMsEKDPYXgQwmnOLZZbwKMdEt
EBw1HspAAulj3DZViPAYHU30MNQFWqQAudrVPX1SIO086nDK30MD0CERpbzWm132
ynaZEXXzVyp/cs+n0AjEVp/QgX1Yz05dzWSqUyzmWmT2aEj9ZE/Tk3p/aSIFwa2d
0t2+F8S7tKVOdgePHMHqmtkCAwEAAQ==
-----END PUBLIC KEY-----
PUBEOF
chmod 644 "${PUB_PATH}"

cat <<'REPOEOF' > "${REPO_CONF}"
KiddoGate: {
  url: "https://pkg.kiddogate.com/${ABI}",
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
