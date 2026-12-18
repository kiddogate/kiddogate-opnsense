# Contributing to KiddoGate for OPNsense

Thank you for your interest in contributing to **KiddoGate (`os-kiddogate`)**!

## How to Contribute
1. **Bug reports & feature requests:** Open a [GitHub Issue](https://github.com/kiddogate/kiddogate-opnsense/issues) with your OPNsense version, FreeBSD ABI (`FreeBSD:14` or `FreeBSD:15`), and steps to reproduce.
2. **Pull requests:** Fork the repository, create a feature/fix branch from `main`, and open a Pull Request with a clear summary of your changes.
3. **Security vulnerabilities:** Please do **not** open public issues for security bugs — follow [SECURITY.md](SECURITY.md) for private disclosure.

## Requirements for Acceptable Contributions
- **Pass all automated checks before opening a PR:**
  ```sh
  python3 ./scripts/check-code.py
  python3 ./scripts/test-mac-rotation.py
  python3 ./scripts/test-relay-e2ee.py
  ```
- **Security & coding standards:**
  - Never use shell interpolation (`shell=True` or unescaped shell strings) for user-controlled inputs; use parameterized `subprocess` argument lists and OPNsense `configdpRun` arrays.
  - Validate all IP/MAC/hostname inputs before writing to `pf` tables, Unbound views, or UI state.
  - Escape untrusted data safely in PHP/JS (no dynamic inline `onclick` interpolation with untrusted values).
  - Keep changes focused, readable, and compatible with Python 3.11+ and PHP 8.3–8.5.
- **License:** Contributions are submitted under the repository's [LICENSE](LICENSE) (PolyForm Noncommercial 1.0.0).
