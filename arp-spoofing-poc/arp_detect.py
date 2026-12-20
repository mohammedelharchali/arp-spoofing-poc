#!/usr/bin/env python3
"""
arp_detect.py - Passive ARP spoofing detector (defensive / blue-team PoC).

Security Protocols assignment - Topic: ARP Spoofing
Team 5: Yahia El Mehdi Mehzoum, Mohamed El Harchali

Idea
----
ARP has no authentication, but a *consistent* network has exactly one MAC per
IP. This sniffer watches ARP replies and learns an IP -> MAC table. When it
sees an ARP reply that maps a known IP to a DIFFERENT MAC, that is the tell-
tale sign of poisoning (two machines claiming the same IP, or the gateway IP
suddenly "moving" to the attacker's MAC). It then raises an alert.

To cut false positives (legitimate DHCP re-assignments, failover, laptops
roaming), the IP->MAC binding is additionally verified with an active ARP
request: we ask "who-has <IP>?" and compare the authoritative answer with the
suspicious reply.

Usage
-----
    sudo python3 arp_detect.py -i eth0

Requirements
------------
    - Python 3.8+
    - scapy  (pip install -r requirements.txt)
"""

import argparse
import os
import sys
import time
from datetime import datetime

try:
    from scapy.all import ARP, Ether, srp, sniff, conf
except ImportError:
    sys.exit("[!] scapy is not installed. Run: pip install -r requirements.txt")


# IP -> MAC bindings learned so far
_known = {}
# Throttle repeated alerts for the same (ip, mac) pair
_last_alert = {}


def authoritative_mac(ip: str, iface: str, timeout: int = 2):
    """Actively ask who-has <ip> and return the MAC that answers, or None."""
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
    answered, _ = srp(pkt, iface=iface, timeout=timeout, verbose=False, retry=1)
    for _, reply in answered:
        return reply.hwsrc
    return None


def alert(ip: str, old_mac: str, new_mac: str) -> None:
    key = (ip, new_mac)
    now = time.time()
    if now - _last_alert.get(key, 0) < 5:   # one alert / 5s / pair
        return
    _last_alert[key] = now
    ts = datetime.now().strftime("%H:%M:%S")
    print("\n" + "=" * 60)
    print(f"[!!] {ts}  POSSIBLE ARP SPOOFING DETECTED")
    print(f"     IP address      : {ip}")
    print(f"     Known MAC       : {old_mac}")
    print(f"     Conflicting MAC : {new_mac}")
    print("     -> An attacker may be impersonating this host.")
    print("=" * 60)


def process(pkt, iface: str) -> None:
    # op == 2 is an ARP reply ("is-at"); replies are what poisoners send.
    if not pkt.haslayer(ARP) or pkt[ARP].op != 2:
        return

    ip = pkt[ARP].psrc
    mac = pkt[ARP].hwsrc
    if ip in ("0.0.0.0", None) or mac in (None, "00:00:00:00:00:00"):
        return

    if ip not in _known:
        _known[ip] = mac
        print(f"[*] Learned {ip:<15} -> {mac}")
        return

    if _known[ip] != mac:
        # Conflict. Confirm with an authoritative active probe before crying wolf.
        real = authoritative_mac(ip, iface)
        if real and real == _known[ip]:
            alert(ip, _known[ip], mac)
        elif real and real != _known[ip]:
            # Binding legitimately changed (e.g. DHCP) - update quietly.
            print(f"[*] Binding for {ip} updated {_known[ip]} -> {real}")
            _known[ip] = real
        else:
            # No authoritative answer: still worth flagging.
            alert(ip, _known[ip], mac)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Passive ARP spoofing detector (isolated lab only).")
    parser.add_argument("-i", "--iface", default=conf.iface,
                        help="Interface to sniff (default: scapy default)")
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.exit("[!] Sniffing raw ARP needs root privileges. Use sudo.")

    print(f"[*] Monitoring ARP traffic on {args.iface}. Ctrl-C to stop.\n")
    try:
        sniff(iface=args.iface, filter="arp", store=False,
              prn=lambda p: process(p, args.iface))
    except KeyboardInterrupt:
        print("\n[*] Stopped.")


if __name__ == "__main__":
    main()
