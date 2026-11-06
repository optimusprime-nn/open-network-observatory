#!/usr/bin/env python3
"""Write THIRD-PARTY-NOTICES.txt for the `ono` binary and check licenses.

Lists every crate compiled into `ono` for one target (normal dependencies
only: build scripts, proc-macros' own dependencies used only at build time
and dev-dependencies are not shipped) with its license expression and the
license/notice files the crate itself ships. Identical texts are printed
once with the crates they cover.

Fails (exit 1) when a crate's license expression cannot be satisfied with
the allowed licenses below, so a new copyleft or unknown dependency stops
the release instead of slipping in.

Usage:
  python3 packaging/third_party_notices.py [--target TRIPLE] [--out FILE]
  python3 packaging/third_party_notices.py --check   # policy only

Standard library only; needs `cargo` on PATH and the crates downloaded
(`cargo fetch --locked` or a prior build).
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT_PACKAGE = "ono"

# Licenses a shipped crate may use (an OR expression needs one of them, an
# AND expression all of them).
ALLOWED = {
    "0BSD",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "ISC",
    "MIT",
    "MIT-0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Unlicense",
    "Zlib",
}

LICENSE_FILE = re.compile(
    r"^(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|AUTHORS)([-._].*)?$",
    re.IGNORECASE,
)
MAX_TEXT = 256 * 1024


def tokens(expr):
    return re.findall(r"\(|\)|[^\s()]+", expr.replace("/", " OR "))


def allowed(expr):
    """Evaluate an SPDX expression against ALLOWED (OR binds loosest)."""
    toks = tokens(expr)
    pos = 0

    def primary():
        nonlocal pos
        if pos >= len(toks):
            raise ValueError("unexpected end")
        t = toks[pos]
        pos += 1
        if t == "(":
            v = disjunction()
            if pos >= len(toks) or toks[pos] != ")":
                raise ValueError("missing )")
            pos += 1
            return v
        if pos + 1 < len(toks) and toks[pos] == "WITH":
            t = f"{t} WITH {toks[pos + 1]}"
            pos += 2
        return t in ALLOWED

    def conjunction():
        nonlocal pos
        v = primary()
        while pos < len(toks) and toks[pos] == "AND":
            pos += 1
            v = primary() and v
        return v

    def disjunction():
        nonlocal pos
        v = conjunction()
        while pos < len(toks) and toks[pos] == "OR":
            pos += 1
            v = conjunction() or v
        return v

    try:
        v = disjunction()
        return v and pos == len(toks)
    except ValueError:
        return False


def metadata(target):
    cmd = ["cargo", "metadata", "--format-version", "1", "--locked"]
    if target:
        cmd += ["--filter-platform", target]
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=repo).stdout
    return json.loads(out)


def is_proc_macro(pkg):
    return any("proc-macro" in t["kind"] for t in pkg["targets"])


def dependency_packages(meta):
    """(shipped, build_time): packages reachable from ROOT_PACKAGE through
    normal dependencies. Proc-macro crates, and what only they use, run in
    the compiler and are not part of the binary."""
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = next(
        p["id"]
        for p in meta["packages"]
        if p["name"] == ROOT_PACKAGE and p["id"] in meta["workspace_members"]
    )

    def walk(through_macros):
        seen, todo = set(), [root]
        while todo:
            cur = todo.pop()
            if cur in seen:
                continue
            seen.add(cur)
            if not through_macros and cur != root and is_proc_macro(pkgs[cur]):
                continue
            for d in nodes[cur]["deps"]:
                if any(k["kind"] is None for k in d["dep_kinds"]):
                    todo.append(d["pkg"])
        return seen

    members = set(meta["workspace_members"])
    everything = walk(True) - members
    shipped = {i for i in walk(False) - members if not is_proc_macro(pkgs[i])}
    order = lambda p: (p["name"].lower(), p["version"])
    return (
        sorted((pkgs[i] for i in shipped), key=order),
        sorted((pkgs[i] for i in everything - shipped), key=order),
    )


def license_texts(pkg):
    base = os.path.dirname(pkg["manifest_path"])
    names = set()
    try:
        names.update(
            f for f in os.listdir(base) if LICENSE_FILE.match(f) and os.path.isfile(os.path.join(base, f))
        )
    except OSError:
        pass
    if pkg.get("license_file"):
        names.add(pkg["license_file"])
    texts = []
    for n in sorted(names):
        path = os.path.normpath(os.path.join(base, n))
        if not path.startswith(os.path.normpath(base)):
            continue
        try:
            with open(path, "rb") as f:
                data = f.read(MAX_TEXT + 1)[:MAX_TEXT]
        except OSError:
            continue
        text = data.decode("utf-8", "replace").replace("\r\n", "\n").strip()
        if text:
            texts.append((os.path.basename(n), text))
    return texts


def render(pkgs, target):
    out = []
    w = out.append
    w("THIRD-PARTY SOFTWARE NOTICES FOR OPEN NETWORK OBSERVATORY (ono)")
    w("")
    w("The ono program includes the open-source packages listed below, compiled")
    w(f"into the binary for {target or 'this build'}. Each keeps its own license;")
    w("their license and notice files follow the list. SQLite, included through")
    w("libsqlite3-sys, is in the public domain.")
    w("")
    w(f"{len(pkgs)} packages")
    w("=" * 72)
    by_text = {}
    missing = []
    for p in pkgs:
        lic = p.get("license") or ("see " + p["license_file"] if p.get("license_file") else "UNKNOWN")
        url = p.get("repository") or p.get("homepage") or ""
        w(f"{p['name']} {p['version']}  [{lic}]  {url}".rstrip())
        texts = license_texts(p)
        if not texts:
            missing.append(p)
        for name, text in texts:
            h = hashlib.sha256(text.encode()).hexdigest()
            by_text.setdefault(h, (name, text, []))[2].append(f"{p['name']} {p['version']}")
    w("")
    if missing:
        w("These packages ship no license file; their license is the standard")
        w("text of the identifier shown above (see the repository):")
        for p in missing:
            w(f"  {p['name']} {p['version']}  [{p.get('license') or 'UNKNOWN'}]")
        w("")
    for name, text, users in sorted(by_text.values(), key=lambda v: v[2][0].lower()):
        w("=" * 72)
        w(f"{name} for: {', '.join(users)}")
        w("-" * 72)
        w(text)
        w("")
    return "\n".join(out) + "\n", missing


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", help="target triple, e.g. x86_64-pc-windows-msvc")
    ap.add_argument("--out", default="THIRD-PARTY-NOTICES.txt")
    ap.add_argument("--check", action="store_true", help="only check the license policy")
    ap.add_argument("--self-test", action="store_true", help="test the SPDX evaluator")
    a = ap.parse_args()
    if a.self_test:
        cases = {
            "MIT": True,
            "MIT/Apache-2.0": True,
            "MIT OR GPL-3.0-only": True,
            "MIT AND GPL-3.0-only": False,
            "GPL-3.0-only": False,
            "LGPL-2.1-or-later": False,
            "(MIT OR Apache-2.0) AND Unicode-3.0": True,
            "Apache-2.0 AND ISC": True,
            "Apache-2.0 WITH LLVM-exception OR MIT": True,
            "GPL-2.0 WITH Classpath-exception-2.0": False,
            "(MIT": False,
            "MIT Apache-2.0": False,
            "": False,
        }
        wrong = [e for e, want in cases.items() if allowed(e) != want]
        print("self-test", "failed: " + ", ".join(map(repr, wrong)) if wrong else "ok")
        return 1 if wrong else 0

    pkgs, build_only = dependency_packages(metadata(a.target))
    # Build-time crates are not shipped, but are held to the same policy.
    bad = [p for p in pkgs + build_only if not allowed(p.get("license") or "")]
    for p in bad:
        print(
            f"license not allowed: {p['name']} {p['version']}: {p.get('license') or 'none declared'}",
            file=sys.stderr,
        )
    if not a.check:
        text, missing = render(pkgs, a.target)
        with open(a.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print(
            f"{a.out}: {len(pkgs)} packages, {len(missing)} without a license file"
            f" ({len(build_only)} build-time crates not listed)"
        )
    else:
        print(f"{len(pkgs)} shipped and {len(build_only)} build-time packages checked")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
