#!/usr/bin/env python3
"""Expose the RouterWR lab web UI to the LAN on Windows.

The live QEMU (scripts/qemu-web-live.py) listens on 127.0.0.1:18080 inside
WSL, which Windows can reach through WSL localhost forwarding. WSL's mirrored
networking blocks LAN connections to WSL sockets unless a Hyper-V firewall
rule is added as administrator, so this tiny relay runs on Windows instead:
it listens on 0.0.0.0:<port> and forwards each connection to
127.0.0.1:<port> (where the QEMU forward is bound).

Usage (Windows):
    python scripts\\web-lan-relay.py            # listen 0.0.0.0:80 -> 127.0.0.1:18080
    python scripts\\web-lan-relay.py --stop     # stop a relay started this way

Open http://<windows-lan-ip>/ (or http://<windows-lan-ip>:<listen-port>/).
"""
import argparse
import os
import socket
import subprocess
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIDFILE = os.path.join(ROOT, "out", "web-lan-relay.pid")
LOG = os.path.join(ROOT, "out", "web-lan-relay.log")


def pipe(src, dst):
    try:
        while True:
            data = src.recv(4096)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client, target_host, target_port):
    try:
        upstream = socket.create_connection((target_host, target_port), timeout=5)
    except OSError:
        client.close()
        return
    threading.Thread(target=pipe, args=(client, upstream), daemon=True).start()
    pipe(upstream, client)


def serve(listen_host, listen_port, target_host, target_port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((listen_host, listen_port))
    srv.listen(64)
    print("relay listening on %s:%d -> %s:%d" %
          (listen_host, listen_port, target_host, target_port), flush=True)
    while True:
        try:
            client, _ = srv.accept()
        except OSError:
            break
        threading.Thread(target=handle, args=(client, target_host, target_port),
                         daemon=True).start()


def stop():
    if not os.path.exists(PIDFILE):
        print("no relay pid file")
        return 0
    try:
        pid = int(open(PIDFILE).read().strip())
        os.kill(pid, 15)
        print("stopped pid %d" % pid)
    except (ValueError, OSError) as exc:
        print("cannot stop relay: %s" % exc)
    try:
        os.remove(PIDFILE)
    except OSError:
        pass
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen-host", default="0.0.0.0")
    ap.add_argument("--listen-port", type=int, default=80)
    ap.add_argument("--target-host", default="127.0.0.1")
    ap.add_argument("--target-port", type=int, default=18080)
    ap.add_argument("--stop", action="store_true")
    args = ap.parse_args()
    if args.stop:
        return stop()
    os.makedirs(os.path.dirname(PIDFILE), exist_ok=True)
    with open(PIDFILE, "w") as f:
        f.write(str(os.getpid()))
    try:
        serve(args.listen_host, args.listen_port, args.target_host, args.target_port)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
