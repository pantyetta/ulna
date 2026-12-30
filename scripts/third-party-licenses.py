#!/usr/bin/env python3
"""Collects the licences of all that is linked into ulna, ulna-api and ulna-admin.

Usage: scripts/third-party-licenses.py [--check]

Writes THIRD-PARTY-LICENSES, or only checks that it is up to date.
The standard library is not in it: Rust brings share/doc/rust/COPYRIGHT-library.html.
Neither is what the pages contain: their build writes licenses.md next to them.
"""

import collections
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "THIRD-PARTY-LICENSES"
PROGRAMS = ["ulna-server", "ulna-api", "ulna-admin"]
TARGETS = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]
LICENSE_FILE = re.compile(r"(licen[cs]e|copying|notice|copyright|unlicense)", re.I)
NOT_TEXT = {".rs", ".py", ".go", ".c", ".h", ".toml", ".json", ".html"}
RULE = "=" * 78


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout


def linked_packages():
    """Without what only builds or tests need."""
    linked = set()
    for target in TARGETS:
        for program in PROGRAMS:
            tree = run(
                "cargo", "tree", "--locked", "-p", program, "--target", target,
                "-e", "normal,no-proc-macro", "--prefix", "none", "-f", "{p}",
            )  # fmt: skip
            # "name v1.2.3", and more after it for our own.
            linked.update(tuple(line.split()[:2]) for line in tree.splitlines() if line)
    metadata = json.loads(run("cargo", "metadata", "--format-version=1", "--locked"))
    found = [p for p in metadata["packages"] if p["source"] and (p["name"], f"v{p['version']}") in linked]
    return sorted(found, key=lambda package: (package["name"], package["version"]))


def texts_of(package):
    """Also of the code of others that a package brings along."""
    top = pathlib.Path(package["manifest_path"]).parent
    texts = []
    for directory, _, names in sorted(os.walk(top)):
        for name in sorted(names):
            path = pathlib.Path(directory, name)
            if LICENSE_FILE.match(name) and path.suffix not in NOT_TEXT:
                text = path.read_text(encoding="utf-8", errors="replace")
                texts.append("\n".join(line.rstrip() for line in text.splitlines()).strip("\n"))
    return texts


def collect():
    packages = linked_packages()
    texts = {package["id"]: texts_of(package) for package in packages}
    users = collections.defaultdict(list)
    for package in packages:
        label = f"{package['name']} {package['version']}"
        found = texts[package["id"]]
        if not found:
            # Some leave the file out. Another package of the same project has it.
            siblings = (p for p in packages if p["repository"] == package["repository"])
            found = next((texts[p["id"]] for p in siblings if texts[p["id"]]), None)
        # Its text is the same for all, and "OR" leaves the choice to us.
        if not found and "Apache-2.0" in re.split(r" OR |/", package["license"]):
            found = [(ROOT / "LICENSE").read_text(encoding="utf-8").strip("\n")]
        if not found:
            sys.exit(f"{label} ({package['license']}) has no licence text")
        for text in found:
            if label not in users[text]:
                users[text].append(label)

    parts = [
        "ulna, ulna-api and ulna-admin contain the work of others, under the licences below.\n"
        "Written by scripts/third-party-licenses.py; do not edit.",
        "\n".join(f"{p['name']} {p['version']}: {p['license']}" for p in packages),
    ]
    parts += ["Used by: " + ", ".join(labels) + "\n\n" + text for text, labels in users.items()]
    return f"\n\n{RULE}\n".join(parts) + "\n"


def main():
    text = collect()
    if sys.argv[1:] == ["--check"]:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != text:
            sys.exit("THIRD-PARTY-LICENSES is out of date: mise run licenses")
    elif sys.argv[1:]:
        sys.exit(__doc__)
    else:
        OUTPUT.write_text(text, encoding="utf-8")


main()
