#!/usr/bin/env python3
"""
MAC/IPv4/IPv6 Randomizer — changes all three every 2 seconds.
For authorised security testing and privacy assessments only.
Requires root (sudo).
"""

import re
import sys
import time
import random
import string
import subprocess
import argparse
#import netifaces  # pip install netifaces


def run_cmd(cmd: list[str], timeout: int = 10) -> tuple[str, str, int]:
    """Run a shell command and return (stdout, stderr, returncode)."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.stdout.strip(), proc.stderr.strip(), proc.returncode
    except subprocess.TimeoutExpired:
        return "", "Command timed out", -1
    except FileNotFoundError as e:
        return "", f"Command not found: {e}", -127


def random_mac() -> str:
    """Generate a fully random MAC address (unicast, locally-administered)."""
    # First byte: locally administered (bit 1 = 1) + unicast (bit 0 = 0) => 0x02–0x7E, 0x82–0xFE
    first = random.choice([0x02, 0x06, 0x0A, 0x0E, 0x12, 0x16, 0x1A, 0x1E,
                           0x22, 0x26, 0x2A, 0x2E, 0x32, 0x36, 0x3A, 0x3E,
                           0x42, 0x46, 0x4A, 0x4E, 0x52, 0x56, 0x5A, 0x5E,
                           0x62, 0x66, 0x6A, 0x6E, 0x72, 0x76, 0x7A, 0x7E])
    rest = [random.randint(0x00, 0xFF) for _ in range(5)]
    return ":".join(f"{b:02x}" for b in [first] + rest)


def random_ipv4() -> str:
    """Generate a plausible random IPv4 address (avoid reserved ranges)."""
    # Use 10.x.x.x or 172.16-31.x.x or 192.168.x.x
    choice = random.random()
    if choice < 0.5:
        return f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
    elif choice < 0.8:
        return f"172.{random.randint(16,31)}.{random.randint(0,255)}.{random.randint(1,254)}"
    else:
        return f"192.168.{random.randint(0,255)}.{random.randint(1,254)}"


def random_ipv6() -> str:
    """Generate a random link-local or unique-local IPv6 address."""
    prefix = "fd"  # Unique local unicast (ULA) – routable but not internet
    # Or use fe80:: for link-local; ULA is safer for testing
    groups = [f"{random.randint(0x00,0xFF):02x}{random.randint(0x00,0xFF):02x}" for _ in range(7)]
    return f"{prefix}{groups[0][2:]}::{groups[1]}:{groups[2]}:{groups[3]}:{groups[4]}:{groups[5]}:{groups[6]}"


def get_current_mac(iface: str) -> str | None:
    """Retrieve current MAC address of an interface."""
    out, _, rc = run_cmd(["ip", "link", "show", iface])
    if rc != 0:
        return None
    match = re.search(r"link/ether\s+([0-9a-f:]{17})", out.lower())
    return match.group(1) if match else None


def iface_exists(iface: str) -> bool:
    """Check if a network interface exists."""
    out, _, rc = run_cmd(["ip", "link", "show", iface])
    return rc == 0


def bring_down(iface: str) -> bool:
    _, _, rc = run_cmd(["ip", "link", "set", iface, "down"])
    return rc == 0


def bring_up(iface: str) -> bool:
    _, _, rc = run_cmd(["ip", "link", "set", iface, "up"])
    return rc == 0


def change_mac(iface: str, new_mac: str) -> bool:
    _, _, rc = run_cmd(["ip", "link", "set", iface, "address", new_mac])
    return rc == 0


def flush_ipv4(iface: str) -> bool:
    _, _, rc = run_cmd(["ip", "addr", "flush", iface, "scope", "global"])
    return rc == 0


def set_ipv4(iface: str, ip: str, prefix: int = 24) -> bool:
    _, _, rc = run_cmd(["ip", "addr", "add", f"{ip}/{prefix}", "dev", iface])
    return rc == 0


def flush_ipv6(iface: str) -> bool:
    _, _, rc = run_cmd(["ip", "-6", "addr", "flush", iface, "scope", "global"])
    return rc == 0


def set_ipv6(iface: str, ip: str, prefix: int = 64) -> bool:
    _, _, rc = run_cmd(["ip", "-6", "addr", "add", f"{ip}/{prefix}", "dev", iface])
    return rc == 0


def dhcp_release_renew(iface: str) -> tuple[bool, str]:
    """
    Attempt to get a new IPv4 via DHCP.
    Returns (success, message).
    """
    # Release
    _, stderr_rel, rc_rel = run_cmd(["dhclient", "-r", iface])
    if rc_rel != 0 and "not running" not in stderr_rel:
        pass  # non-fatal; might not have been running

    # Renew (background, give it time)
    _, stderr_new, rc_new = run_cmd(
        ["dhclient", "-v", iface],
        timeout=15
    )
    if rc_new == 0:
        return True, "DHCP lease obtained"
    else:
        return False, f"DHCP failed: {stderr_new}"


def randomize_interface(iface: str, use_dhcp: bool = False) -> dict:
    """
    Randomize MAC, IPv4, and IPv6 on the given interface.
    Returns status dict.
    """
    status = {"mac": False, "ipv4": False, "ipv6": False, "errors": []}

    new_mac = random_mac()
    new_ipv4 = random_ipv4()
    new_ipv6 = random_ipv6()

    # ---- Bring down ----
    if not bring_down(iface):
        status["errors"].append("Failed to bring interface down")
        return status

    # ---- Change MAC ----
    if change_mac(iface, new_mac):
        status["mac"] = True
    else:
        status["errors"].append(f"MAC change to {new_mac} failed")

    # ---- Bring up ----
    if not bring_up(iface):
        status["errors"].append("Failed to bring interface up")
        # Even if this fails, try to continue
    time.sleep(0.5)

    # ---- IPv4 ----
    if use_dhcp:
        ok, msg = dhcp_release_renew(iface)
        if ok:
            status["ipv4"] = True
        else:
            status["errors"].append(msg)
            # Fallback: set a static random IP
            flush_ipv4(iface)
            if set_ipv4(iface, new_ipv4):
                status["ipv4"] = True
    else:
        flush_ipv4(iface)
        if set_ipv4(iface, new_ipv4):
            status["ipv4"] = True
        else:
            status["errors"].append(f"IPv4 set to {new_ipv4} failed")

    # ---- IPv6 ----
    # First try to disable IPv6 privacy extensions briefly, then set a new address
    flush_ipv6(iface)
    # Give kernel a moment
    time.sleep(0.3)
    if set_ipv6(iface, new_ipv6):
        status["ipv6"] = True
    else:
        status["errors"].append(f"IPv6 set to {new_ipv6} failed")

    return status


def main():
    parser = argparse.ArgumentParser(
        description="MAC / IPv4 / IPv6 randomizer — changes every 2 seconds",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -i eth0                     # change every 2 seconds, static random IPs
  %(prog)s -i wlan0 --dhcp             # change MAC + DHCP renew for IPv4
  %(prog)s -i eth0 --count 10          # run 10 iterations only
  %(prog)s -i eth0 --interval 5        # change every 5 seconds
        """,
    )
    parser.add_argument("-i", "--interface", required=True, help="Network interface (e.g., eth0, wlan0)")
    parser.add_argument("--dhcp", action="store_true", help="Use DHCP instead of random static IPv4")
    parser.add_argument("--interval", type=int, default=2, help="Interval in seconds (default: 2)")
    parser.add_argument("--count", type=int, default=0, help="Number of iterations (0 = infinite)")
    parser.add_argument("--verbose", action="store_true", help="Print detailed status each cycle")
    args = parser.parse_args()

    iface = args.interface

    # ---- Prerequisites check ----
    if not iface_exists(iface):
        print(f"[!] Interface '{iface}' does not exist.")
        sys.exit(1)

    # Check root
    try:
        if os.geteuid() != 0:
            print("[!] This script must be run as root (sudo).")
            sys.exit(1)
    except AttributeError:
        pass  # Windows fallback – unlikely to be running this script there

    # Check dependencies
    for cmd in ["ip"]:
        out, _, rc = run_cmd(["which", cmd])
        if rc != 0:
            print(f"[!] Required command '{cmd}' not found. Install iproute2.")
            sys.exit(1)

    if args.dhcp:
        out, _, rc = run_cmd(["which", "dhclient"])
        if rc != 0:
            print("[!] --dhcp requires dhclient. Install isc-dhcp-client.")
            sys.exit(1)

    print(f"[*] Starting MAC/IP randomizer on {iface}")
    print(f"[*] Interval: {args.interval}s | DHCP: {args.dhcp}")
    print(f"[*] Press Ctrl+C to stop.\n")

    iteration = 0
    try:
        while True:
            iteration += 1
            old_mac = get_current_mac(iface)
            timestamp = time.strftime("%H:%M:%S")

            status = randomize_interface(iface, use_dhcp=args.dhcp)
            new_mac = get_current_mac(iface)

            if args.verbose:
                print(f"[{timestamp}] #{iteration:04d}  "
                      f"MAC: {old_mac or '?'} -> {new_mac or 'FAIL'}  "
                      f"IPv4: {'OK' if status['ipv4'] else 'FAIL'}  "
                      f"IPv6: {'OK' if status['ipv6'] else 'FAIL'}  "
                      f"{' | '.join(status['errors']) if status['errors'] else ''}")
            else:
                ok = sum([status["mac"], status["ipv4"], status["ipv6"]])
                print(f"[{timestamp}] #{iteration:04d}  {ok}/3 OK  {new_mac or '?'}")

            if args.count and iteration >= args.count:
                print(f"\n[*] Reached count limit ({args.count}). Exiting.")
                break

            time.sleep(args.interval)

    except KeyboardInterrupt:
        print("\n[*] Stopped by user.")


if __name__ == "__main__":
    import os  # imported here for clarity; style notwithstanding
    main()