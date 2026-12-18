#!/usr/bin/env python3
"""Tries the doors: does the network keep the promise of tailscale-policy.hujson? Run it on one of your own machines.

python3 check.py tag:web tag:db db.example.ts.net 198.51.100.10
                 who I am   who it is        its private address   its home address (may be left out)
"""
import concurrent.futures
import json
import pathlib
import re
import socket
import sys

# doors that are often open by accident: shells, file sharing, remote screens, databases, web consoles
COMMON = {21, 22, 23, 25, 53, 80, 111, 135, 139, 443, 445, 1433, 2049, 2375, 3000, 3306, 3389, 5432, 5900,
          5985, 6379, 8000, 8080, 8443, 9000, 9090, 9200, 27017}


def allowed(policy, me, other):
    """The ports that the policy opens from me to the other machine; {"*"} = all of them."""
    for junk in (r"//[^\n]*", r",(?=\s*[\]}])"):  # the file is JSON with comments and commas at the end
        policy = re.sub(r'("(?:[^"\\]|\\.)*")|' + junk, lambda m: m[1] or "", policy)
    ports = set()
    for rule in json.loads(policy)["acls"]:
        for target in rule["dst"] if me in rule["src"] else []:
            name, _, wanted = target.rpartition(":")
            if name == other:
                ports |= {"*"} if wanted == "*" else {int(p) for p in wanted.split(",")}
    return ports


def open_doors(address, ports, wait=3):
    def knock(port):
        try:
            socket.create_connection((address, port), wait).close()
            return port
        except OSError:
            return None
    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        return {p for p in pool.map(knock, sorted(ports)) if p}


def main(me, other, private, home=None):
    may = allowed((pathlib.Path(__file__).parent / "tailscale-policy.hujson").read_text(encoding="utf-8"), me, other)
    ports, wrong = COMMON | (may - {"*"}), 0
    for way, address, fine in (("private network", private, ports if "*" in may else may), ("home network", home, set())):
        if address:
            found = open_doors(address, ports)
            wrong += len(found - fine)
            print(f"{way}: {len(ports)} doors tried, {len(found & fine)} open as planned, not planned: {sorted(found - fine) or 'none'}")
    return wrong


if __name__ == "__main__":
    if not 4 <= len(sys.argv) <= 5:
        sys.exit(__doc__)
    sys.exit(1 if main(*sys.argv[1:]) else 0)
