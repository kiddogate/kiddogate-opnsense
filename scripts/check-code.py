#!/usr/local/bin/python3
"""
Zero-Dependency Static Code Checker for os-kiddogate.
Checks:
  1. Python AST syntax + undefined global/function references (catches NameError before runtime!)
  2. XML well-formedness for all models, forms, ACLs, and menus
  3. PHP syntax check (`php -l`) for all .php and .inc files
  4. Shell script syntax check (`sh -n`) for all .sh scripts
  5. Common anti-patterns (e.g. JSON.stringify inside HTML onclick="...", non-deterministic hash())

Run on OPNsense:
    python3 /root/os-kiddogate/scripts/check-code.py
"""

import ast
import builtins
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FAILS = 0
PASSES = 0


def ok(msg):
    global PASSES
    PASSES += 1
    print(f"  [PASS] {msg}")


def fail(msg):
    global FAILS
    FAILS += 1
    print(f"  [FAIL] {msg}")


def check_python_file(path):
    rel = os.path.relpath(path, ROOT)
    try:
        with open(path, "r", encoding="utf-8") as f:
            src = f.read()
        tree = ast.parse(src, filename=rel)
    except SyntaxError as e:
        fail(f"Python syntax error in {rel}:{e.lineno}: {e.msg}")
        return

    # Collect top-level defined names & imports
    top_defs = set(dir(builtins)) | {"__file__", "__name__", "__package__", "__doc__"}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            top_defs.add(node.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                top_defs.add(a.asname or a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                top_defs.add(a.asname or a.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    top_defs.add(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            top_defs.add(node.target.id)

    # Check every top-level function for obvious undefined global calls (e.g. calling nested helpers out of scope)
    undef_hits = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        local_names = set(top_defs)
        for arg in node.args.args + node.args.kwonlyargs:
            local_names.add(arg.arg)
        if node.args.vararg:
            local_names.add(node.args.vararg.arg)
        if node.args.kwarg:
            local_names.add(node.args.kwarg.arg)
        for sub in ast.walk(node):
            if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                local_names.add(sub.name)
            elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                local_names.add(sub.id)
            elif isinstance(sub, ast.ExceptHandler) and sub.name:
                local_names.add(sub.name)
            elif isinstance(sub, ast.Import):
                for a in sub.names:
                    local_names.add(a.asname or a.name.split(".")[0])
            elif isinstance(sub, ast.ImportFrom):
                for a in sub.names:
                    local_names.add(a.asname or a.name)
            elif isinstance(sub, ast.comprehension):
                for t in ast.walk(sub.target):
                    if isinstance(t, ast.Name):
                        local_names.add(t.id)
            elif isinstance(sub, ast.Lambda):
                for a in sub.args.args:
                    local_names.add(a.arg)
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name):
                if sub.func.id not in local_names:
                    undef_hits.append(f"{node.name}() L{sub.lineno}: undefined call '{sub.func.id}'")

    if undef_hits:
        fail(f"{rel}: " + "; ".join(undef_hits[:5]))
    else:
        ok(f"Python AST & undefined-call check OK: {rel}")

    if os.path.basename(path) != "check-code.py" and ("str(" + "hash(") in src:
        fail(f"{rel}: non-deterministic str(hash(...)) found (use hashlib.sha256)")

    # Regression guard: in kiddogated.py, no direct save_state() calls outside state_transaction() / save_state()
    if os.path.basename(path) == "kiddogated.py":
        direct_saves = []
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name in ("state_transaction", "save_state"):
                continue
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "save_state":
                    direct_saves.append(f"{node.name}() L{sub.lineno}")
        if direct_saves:
            fail(f"{rel}: direct save_state() outside state_transaction(): " + ", ".join(direct_saves[:8]))
        else:
            ok(f"State transaction guard OK: {rel} (no direct save_state calls)")


def check_xml_file(path):
    rel = os.path.relpath(path, ROOT)
    try:
        ET.parse(path)
        ok(f"XML valid: {rel}")
    except ET.ParseError as e:
        fail(f"XML parse error in {rel}: {e}")


def check_php_file(path):
    rel = os.path.relpath(path, ROOT)
    try:
        res = subprocess.run(["php", "-l", path], capture_output=True, text=True, check=False)
        if res.returncode == 0:
            ok(f"PHP lint OK: {rel}")
        else:
            fail(f"PHP lint FAILED in {rel}: {res.stderr.strip() or res.stdout.strip()}")
    except FileNotFoundError:
        pass

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        src = f.read()

    # Regression guard: no synchronous configdRun('kiddogate sync') (blocks past mobile 6s LAN timeout)
    sync_hits = re.findall(r"configdRun\(\s*['\"]kiddogate sync['\"]\s*\)", src)
    if sync_hits:
        fail(f"{rel}: synchronous configdRun('kiddogate sync') found ({len(sync_hits)}x) — pass , true for async sync")

    # Regression guard: no associative-array json_decode(..., true) on kiddogate_state.json ({} -> [] corruption)
    if "kiddogate_state.json" in src:
        lines = src.splitlines()
        bad_decode = []
        for idx, line in enumerate(lines):
            if "kiddogate_state.json" in line:
                window = "\n".join(lines[idx:idx + 16])
                if re.search(r"json_decode\(\s*(?:\(string\)\s*)?\$raw\s*,\s*true\s*\)", window):
                    bad_decode.append(idx + 1)
        if bad_decode:
            fail(f"{rel}: json_decode($raw, true) near kiddogate_state.json (lines {bad_decode}) — decode as object (false) so {{}} stays {{}}")

    # Regression guard: no negative rule priorities in kiddogate.inc (breaks OPNsense 26.7 Firewall: Rules UI)
    if os.path.basename(path) == "kiddogate.inc":
        if re.search(r"register(?:Filter|Forward)Rule\(\s*-", src):
            fail(f"{rel}: negative priority in registerFilterRule/registerForwardRule — use positive 50000-50025 band")
        else:
            ok(f"OPNsense 26.7 rule-priority guard OK: {rel}")


def check_sh_file(path):
    rel = os.path.relpath(path, ROOT)
    try:
        res = subprocess.run(["sh", "-n", path], capture_output=True, text=True, check=False)
        if res.returncode == 0:
            ok(f"Shell syntax OK: {rel}")
        else:
            fail(f"Shell syntax FAILED in {rel}: {res.stderr.strip()}")
    except FileNotFoundError:
        pass


def check_ui_antipatterns(path):
    rel = os.path.relpath(path, ROOT)
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        src = f.read()
    if re.search(r'onclick="[^"]*JSON\.stringify', src):
        fail(f"{rel}: JSON.stringify() inside double-quoted onclick attribute!")
    else:
        ok(f"UI template check OK: {rel}")


def main():
    print("================================================================")
    print("  os-kiddogate — Static Code & Lint Checker")
    print("================================================================")
    for dirpath, _, filenames in os.walk(ROOT):
        if "/.git" in dirpath or "\\.git" in dirpath:
            continue
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            if fn.endswith(".py"):
                check_python_file(full)
            elif fn.endswith(".xml"):
                check_xml_file(full)
            elif fn.endswith((".php", ".inc")):
                check_php_file(full)
            elif fn.endswith(".sh"):
                check_sh_file(full)
            elif fn.endswith(".volt"):
                check_ui_antipatterns(full)
    print("================================================================")
    print(f"  Static Check Summary: PASS={PASSES}  FAIL={FAILS}")
    print("================================================================")
    sys.exit(0 if FAILS == 0 else 1)


if __name__ == "__main__":
    main()
