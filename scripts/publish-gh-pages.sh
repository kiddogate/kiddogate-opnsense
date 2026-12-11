#!/usr/bin/env bash
# Publishes dist-pkg-repo/ to the `gh-pages` branch of os-kiddogate for https://pkg.kiddogate.com
# Usage (from os-kiddogate repo root, after pulling dist-pkg-repo from OPNsense):
#   bash scripts/publish-gh-pages.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist-pkg-repo"

if [ ! -f "${DIST_DIR}/opnsense.sh" ]; then
  echo "Error: ${DIST_DIR}/opnsense.sh not found. Build dist-pkg-repo on OPNsense first."
  exit 1
fi

REMOTE_URL="$(git -C "${REPO_ROOT}" remote get-url origin)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cp -Rf "${DIST_DIR}/." "${TMP_DIR}/"
cd "${TMP_DIR}"
git init -b gh-pages
git add -A
git commit -m "Publish signed os-kiddogate pkg repository"
git remote add origin "${REMOTE_URL}"
git push --force origin gh-pages

echo "[+] Published signed pkg repo to ${REMOTE_URL} (branch: gh-pages)"
