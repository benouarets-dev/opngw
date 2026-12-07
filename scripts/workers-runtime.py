#!/usr/bin/env python3
"""The Workers runtime catalog of the shipped workerd (ADR-0166 §2), generated deterministically.

  scripts/workers-runtime.py --generate   regenerate from workerd's source of WORKERD_VERSION
  scripts/workers-runtime.py --check      the gate: the files match the lock, the lock matches
                                          WORKERD_VERSION/WORKERD_DATE (and the agent's pinned
                                          workerd when ../opngw-agent is checked out), and, when
                                          the source tarball is cached, a regeneration is identical

Inputs: workerd's tag v<WORKERD_VERSION> from GitHub (cached in ~/.cache/opngw-workerd-src).
Outputs:
  crates/opngw-wrangler/src/flags.txt              `name -` or `name x` (experimental)
  crates/opngw-core/src/workers_runtime/modules.txt `cloudflare:<m>` / `node:<m>`, one per line
  crates/opngw-core/src/workers_runtime/workerd.lock version, date, SHA-256 of both files
"""
import hashlib
import io
import os
import re
import sys
import tarfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = os.path.join(ROOT, "crates/opngw-core/src/workers_runtime")
FLAGS = os.path.join(ROOT, "crates/opngw-wrangler/src/flags.txt")
MODULES = os.path.join(CORE, "modules.txt")
LOCK = os.path.join(CORE, "workerd.lock")
CONSTS = os.path.join(ROOT, "crates/opngw-core/src/workers_runtime.rs")
CACHE = os.path.expanduser("~/.cache/opngw-workerd-src")


def consts():
    text = open(CONSTS).read()
    version = re.search(r'pub const WORKERD_VERSION: &str = "([^"]+)"', text).group(1)
    date = re.search(r'pub const WORKERD_DATE: &str = "([^"]+)"', text).group(1)
    return version, date


def tarball(version, download):
    path = os.path.join(CACHE, f"v{version}.tar.gz")
    if not os.path.exists(path):
        if not download:
            return None
        os.makedirs(CACHE, exist_ok=True)
        url = f"https://codeload.github.com/cloudflare/workerd/tar.gz/refs/tags/v{version}"
        with urllib.request.urlopen(url, timeout=120) as r, open(path + ".part", "wb") as f:
            f.write(r.read())
        os.replace(path + ".part", path)
    return path


def generate(path):
    flags, modules = {}, set()
    with tarfile.open(path) as tar:
        for member in tar.getmembers():
            name = member.name.split("/", 1)[1] if "/" in member.name else ""
            if name == "src/workerd/io/compatibility-date.capnp":
                text = tar.extractfile(member).read().decode()
                body = text[text.index("struct CompatibilityFlags"):]
                for field in re.split(r";\s*\n", body):
                    names = re.findall(r'\$compat(?:Enable|Disable)Flag\("([^"]+)"\)', field)
                    experimental = "$experimental" in field
                    for flag in names:
                        flags[flag] = "x" if experimental else "-"
            m = re.fullmatch(r"src/(node|cloudflare)/(.+)\.(ts|js)", name)
            if m and member.isfile() and not m.group(2).startswith("internal/"):
                modules.add(f"{m.group(1)}:{m.group(2)}")
    flag_text = "".join(f"{k} {v}\n" for k, v in sorted(flags.items()))
    module_text = "".join(f"{m}\n" for m in sorted(modules))
    return flag_text, module_text


def lock_text(version, date, flag_text, module_text):
    sha = lambda t: hashlib.sha256(t.encode()).hexdigest()
    return (
        f"version={version}\ndate={date}\n"
        f"flags_sha256={sha(flag_text)}\nmodules_sha256={sha(module_text)}\n"
    )


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "--check"
    version, date = consts()
    if mode == "--generate":
        flag_text, module_text = generate(tarball(version, True))
        os.makedirs(CORE, exist_ok=True)
        open(FLAGS, "w").write(flag_text)
        open(MODULES, "w").write(module_text)
        open(LOCK, "w").write(lock_text(version, date, flag_text, module_text))
        print(f"workers runtime catalog of workerd {version}: {flag_text.count(chr(10))} flags, "
              f"{module_text.count(chr(10))} modules")
        return 0
    errors = []
    flag_text, module_text = open(FLAGS).read(), open(MODULES).read()
    if open(LOCK).read() != lock_text(version, date, flag_text, module_text):
        errors.append("flags.txt, modules.txt or workerd.lock do not match WORKERD_VERSION/"
                      "WORKERD_DATE; run scripts/workers-runtime.py --generate")
    agent = os.path.join(ROOT, "..", "opngw-agent", "Dockerfile")
    if os.path.exists(agent):
        m = re.search(r"ARG WORKERD_VERSION=(\S+)", open(agent).read())
        if m and m.group(1) != version:
            errors.append(f"opngw-agent ships workerd {m.group(1)}, the catalog is of {version}: "
                          "set WORKERD_VERSION and WORKERD_DATE in workers_runtime.rs, then "
                          "run scripts/workers-runtime.py --generate")
    path = tarball(version, False)
    if path and not errors and generate(path) != (flag_text, module_text):
        errors.append("a regeneration from workerd's source differs; run "
                      "scripts/workers-runtime.py --generate")
    for e in errors:
        print(f"workers runtime catalog: {e}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
