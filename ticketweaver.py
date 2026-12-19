#!/usr/bin/env python3
"""TICKETWEAVER - prepare ticket01 as the WS02 RDP forwarding pivot."""

import argparse
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

VERSION = "1.0.0"
PIDFILE = Path("/run/ticketweaver-socat.pid")
LOGFILE = Path("/tmp/ticketweaver-rdp.log")


def run(command, check=True, capture=False):
    return subprocess.run(command, check=check, text=True,
                          capture_output=capture)


def banner():
    print(r"""
 _____ ___ ____ _  _______ _______        _______    ___ __     _______ ____
|_   _|_ _/ ___| |/ / ____|_   _\ \      / / ____|  / \  \ \   / / ____|  _ \
  | |  | | |   | ' /|  _|   | |  \ \ /\ / /|  _|   / _ \  \ \ / /|  _| | |_) |
  | |  | | |___| . \| |___  | |   \ V  V / | |___ / ___ \  \ V / | |___|  _ <
  |_| |___\____|_|\_\_____| |_|    \_/\_/  |_____/_/   \_\  \_/  |_____|_| \_\
          TICKETWEAVER v%s · AraizCorp Security Research
""" % VERSION)


def require_root():
    if os.geteuid() != 0:
        raise SystemExit("[-] Run as root on ticket01")
    for binary in ("ip", "iptables", "socat"):
        if not shutil.which(binary):
            raise SystemExit(f"[-] Missing required command: {binary}")


def has_address(interface, address):
    output = run(["ip", "-o", "-4", "addr", "show", "dev", interface],
                 capture=True).stdout
    return any(part.split("/")[0] == address for part in output.split()
               if "." in part and "/" in part)


def remove_conflicting_dnat(port):
    rules = run(["iptables", "-t", "nat", "-S", "PREROUTING"],
                capture=True).stdout.splitlines()
    removed = 0
    for rule in rules:
        if f"--dport {port}" not in rule or "-j DNAT" not in rule:
            continue
        tokens = rule.split()
        tokens[0] = "-D"
        run(["iptables", "-t", "nat", *tokens])
        removed += 1
    print(f"[+] Removed {removed} conflicting DNAT rule(s)")


def ensure_accept_rule(interface, subnet, address, port):
    spec = ["-i", interface, "-s", subnet, "-d", address,
            "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"]
    exists = run(["iptables", "-C", "INPUT", *spec], check=False).returncode == 0
    if not exists:
        run(["iptables", "-I", "INPUT", "1", *spec])
    print("[+] Scoped INPUT acceptance is present")


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def current_pid():
    try:
        pid = int(PIDFILE.read_text().strip())
        return pid if pid_alive(pid) else None
    except (OSError, ValueError):
        return None


def start_socat(bind_ip, port, kali_ip):
    pid = current_pid()
    if pid:
        print(f"[+] Managed socat already running as PID {pid}")
        return
    listeners = run(["ss", "-H", "-lntp", f"sport = :{port}"],
                    check=False, capture=True).stdout
    if listeners.strip():
        print(f"[+] Existing listener reused on TCP/{port}:")
        print(listeners.strip())
        return
    command = ["socat", "-d", "-d", "-lf", str(LOGFILE),
               f"TCP4-LISTEN:{port},bind={bind_ip},reuseaddr,fork",
               f"TCP4:{kali_ip}:{port}"]
    with open(os.devnull, "rb") as source, open(os.devnull, "ab") as sink:
        process = subprocess.Popen(command, stdin=source, stdout=sink,
                                   stderr=sink, start_new_session=True)
    PIDFILE.write_text(str(process.pid))
    print(f"[+] socat started as PID {process.pid}")
    print(f"[+] Log: {LOGFILE}")


def setup(args):
    require_root()
    run(["sysctl", "-w", f"net.ipv4.conf.{args.interface}.arp_notify=1"])
    if not has_address(args.interface, args.ws02_ip):
        run(["ip", "addr", "add", f"{args.ws02_ip}/{args.prefix}",
             "dev", args.interface])
        print(f"[+] Added {args.ws02_ip}/{args.prefix} to {args.interface}")
    else:
        print("[+] WS02 address already assigned")
    remove_conflicting_dnat(args.port)
    ensure_accept_rule(args.interface, args.subnet, args.ws02_ip, args.port)
    start_socat(args.ws02_ip, args.port, args.kali_ip)


def status(args):
    pid = current_pid()
    print(f"[*] Managed socat PID: {pid or 'not running'}")
    run(["ip", "-br", "addr", "show", args.interface], check=False)
    run(["ss", "-lntp", f"sport = :{args.port}"], check=False)
    run(["iptables", "-nvL", "INPUT", "--line-numbers"], check=False)
    if LOGFILE.exists():
        print("\n[*] Recent relay log:")
        print("".join(LOGFILE.read_text(errors="replace").splitlines(True)[-20:]))


def cleanup(args):
    require_root()
    pid = current_pid()
    if pid:
        os.kill(pid, signal.SIGTERM)
        print(f"[+] Stopped managed socat PID {pid}")
    PIDFILE.unlink(missing_ok=True)
    spec = ["-i", args.interface, "-s", args.subnet, "-d", args.ws02_ip,
            "-p", "tcp", "--dport", str(args.port), "-j", "ACCEPT"]
    run(["iptables", "-D", "INPUT", *spec], check=False)
    if has_address(args.interface, args.ws02_ip):
        run(["ip", "addr", "del", f"{args.ws02_ip}/{args.prefix}",
             "dev", args.interface], check=False)
    print("[+] TICKETWEAVER configuration removed")


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("setup", "status", "cleanup"))
    parser.add_argument("--kali-ip", help="Required for setup")
    parser.add_argument("--interface", default="eth0")
    parser.add_argument("--ws02-ip", default="192.168.1.37")
    parser.add_argument("--subnet", default="192.168.1.0/24")
    parser.add_argument("--prefix", type=int, default=24)
    parser.add_argument("--port", type=int, default=3389)
    return parser.parse_args()


def main():
    args = parse_args()
    banner()
    if args.action == "setup":
        if not args.kali_ip:
            raise SystemExit("[-] setup requires --kali-ip")
        setup(args)
    elif args.action == "status":
        status(args)
    else:
        cleanup(args)


if __name__ == "__main__":
    main()
