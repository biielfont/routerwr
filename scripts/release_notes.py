#!/usr/bin/env python3
"""Build release notes for a RouterWR version from CHANGELOG.md.

Usage: release_notes.py <version>

The CHANGELOG entry must look like:

    ## RouterWR 0.12.0 build (2026-12-16)

    *) system - ...;
"""
import os
import re
import sys


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: release_notes.py <version>")
    version = sys.argv[1].lstrip("v")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "CHANGELOG.md"), encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"^## RouterWR %s build \(([^)]+)\)[ \t]*$(.*?)(?=^## |\Z)"
                  % re.escape(version), text, re.M | re.S)
    if not m:
        sys.exit("no CHANGELOG entry for RouterWR %s" % version)
    date = m.group(1).strip()
    items = [ln.strip() for ln in m.group(2).splitlines()
             if ln.strip().startswith("*)")]
    repo = os.environ.get("GITHUB_REPOSITORY", "biielfont/routerwr")
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run = os.environ.get("GITHUB_RUN_ID", "")
    if run:
        run_url = "%s/%s/actions/runs/%s" % (server, repo, run)
    else:
        run_url = "%s/%s/actions" % (server, repo)

    print("RouterWR %s build" % version)
    print()
    print("Architectures: mipsbe, x86_64, arm64, armhf, i686, riscv64, "
          "powerpc (all static).")
    print("Workflow run: %s" % run_url)
    print()
    print("What's new in %s (%s):" % (version, date))
    print()
    for item in items:
        print(item)


if __name__ == "__main__":
    main()
