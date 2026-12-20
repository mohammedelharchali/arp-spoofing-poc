# ARP Spoofing — Proof of Concept

**Security Protocols course — Assignment**
**Team 5:** Yahia El Mehdi Mehzoum · Mohamed El Harchali

A minimal, well-commented Proof of Concept that demonstrates an **ARP cache
poisoning / man-in-the-middle (MITM)** attack on a local network, together with
a **passive detector** that catches it. Everything is written in Python with
[Scapy](https://scapy.net/) so the mechanics stay readable instead of hidden
behind a prebuilt tool.

---

## ⚠️ Ethical and legal notice

This project is for **education only**. Run it **exclusively** inside an
**isolated lab of virtual machines you own** (host-only network). Never target
machines, users, or networks without **explicit written authorization**.
Unauthorized interception of traffic is illegal in most countries. The authors
take no responsibility for misuse.

---

## Contents

| File | Purpose |
|------|---------|
| `arp_spoof.py`  | Red-team: poisons the victim and gateway caches, enables IP forwarding, restores on exit. |
| `arp_detect.py` | Blue-team: sniffs ARP, learns IP→MAC bindings, alerts on conflicts (with an active cross-check). |
| `requirements.txt` | Python dependency (`scapy`). |
| `LICENSE` | MIT, education-only clause. |

---

## 1. Lab topology

Three VMs on the **same host-only / internal network** (no NAT to the outside):

```
            Host-only network  10.0.0.0/24
   ┌────────────────────┬────────────────────┬────────────────────┐
   │                    │                    │                    │
┌──┴───────┐      ┌─────┴──────┐      ┌──────┴─────┐
│ GATEWAY  │      │  VICTIM    │      │  ATTACKER  │
│ 10.0.0.1 │      │ 10.0.0.5   │      │ 10.0.0.9   │
│ (router  │      │ (Ubuntu/   │      │ (Kali/     │
│  or 2nd  │      │  any host) │      │  Ubuntu)   │
│  host)   │      │            │      │  Scapy     │
└──────────┘      └────────────┘      └────────────┘
```

> If you do not have a dedicated gateway VM, use any third host as the
> "gateway" peer — the attack is identical. A two-host lab (attacker + victim)
> also works; just poison in one direction.

**Recommended setup**

- Hypervisor: VirtualBox or VMware, network mode **Host-Only Adapter** (or an
  internal network). This guarantees the traffic never leaves your machine.
- Attacker: **Kali Linux** (Scapy preinstalled) or any Linux with Python 3.8+.
- Victim & gateway: any Linux (Ubuntu Server is light and quick).
- Give each VM a static IP in `10.0.0.0/24` or let an isolated DHCP assign them,
  then note the addresses with `ip a`.

---

## 2. Install

On the **attacker** VM:

```bash
git clone <your-repo-url> arp-spoofing-poc
cd arp-spoofing-poc
python3 -m venv venv && source venv/bin/activate   # optional
pip install -r requirements.txt
```

Find your interface name (`eth0`, `ens33`, …) with `ip a`.

---

## 3. Reproduce the attack

### Step 0 — Baseline (prove the cache is clean)

On the **victim**, look at the ARP cache *before* the attack:

```bash
ip neigh show          # or: arp -n
# 10.0.0.1  dev eth0 lladdr 52:54:00:aa:aa:01 REACHABLE   <-- real gateway MAC
```

Note the gateway's **real MAC**. Keep a `ping 10.0.0.1` running on the victim.

### Step 1 — Launch the MITM

On the **attacker**:

```bash
sudo python3 arp_spoof.py -t 10.0.0.5 -g 10.0.0.1 -i eth0
```

Expected output:

```
[*] Interface      : eth0
[*] Attacker MAC   : 52:54:00:cc:cc:09
[*] Resolving real MAC addresses of the two hosts...
[*] Victim  10.0.0.5        -> 52:54:00:bb:bb:05
[*] Gateway 10.0.0.1        -> 52:54:00:aa:aa:01
[*] IP forwarding enabled.
[*] Poisoning started. Press Ctrl-C to stop and restore.
[+] Forged ARP replies sent: 24
```

### Step 2 — Confirm the poisoning

On the **victim**, check the cache again:

```bash
ip neigh show
# 10.0.0.1  dev eth0 lladdr 52:54:00:cc:cc:09 REACHABLE   <-- now the ATTACKER's MAC!
```

The gateway IP now points at the **attacker's** MAC. Because IP forwarding is
on, `ping 10.0.0.1` keeps succeeding — the victim notices nothing.

### Step 3 — Observe intercepted traffic

On the **attacker**, open Wireshark (or `tcpdump`) on the same interface:

```bash
sudo tcpdump -i eth0 -n host 10.0.0.5 and not arp -w capture.pcap
```

Generate traffic on the victim (e.g. `curl http://10.0.0.1/` or a plaintext
login to a lab service). You will see the victim's packets arriving at the
attacker and being forwarded to the gateway — the signature of a MITM.
Save the `.pcap` as evidence.

### Step 4 — Stop and clean up

Press **Ctrl-C** on the attacker:

```
[*] Ctrl-C caught. Restoring ARP caches...
[*] IP forwarding disabled.
[*] Caches restored. Lab is clean. Bye.
```

Re-check `ip neigh show` on the victim: the gateway MAC is back to the real one.

### Optional — Denial of Service mode

Run with `--no-forward` to drop the victim's traffic instead of relaying it
(the victim loses connectivity):

```bash
sudo python3 arp_spoof.py -t 10.0.0.5 -g 10.0.0.1 -i eth0 --no-forward
```

---

## 4. Detect the attack (defensive demo)

On the **victim** (or a monitoring host), run the detector **before** starting
the attack:

```bash
sudo python3 arp_detect.py -i eth0
```

While idle it just learns bindings:

```
[*] Monitoring ARP traffic on eth0. Ctrl-C to stop.
[*] Learned 10.0.0.1       -> 52:54:00:aa:aa:01
[*] Learned 10.0.0.9       -> 52:54:00:cc:cc:09
```

The moment `arp_spoof.py` starts, it fires:

```
============================================================
[!!] 14:32:07  POSSIBLE ARP SPOOFING DETECTED
     IP address      : 10.0.0.1
     Known MAC       : 52:54:00:aa:aa:01
     Conflicting MAC : 52:54:00:cc:cc:09
     -> An attacker may be impersonating this host.
============================================================
```

The detector cross-checks each conflict with an active `who-has` probe, so a
genuine DHCP re-assignment is updated quietly instead of being flagged.

---

## 5. How it works (short version)

ARP (RFC 826) is **stateless and unauthenticated**: a host caches whatever
`is-at` reply it receives, even one it never asked for. `arp_spoof.py` abuses
this by sending forged replies that bind the gateway's IP to the attacker's
MAC (and vice-versa). `arp_detect.py` leans on the one invariant a healthy LAN
keeps — one IP maps to one MAC — and alarms when that breaks.

Real networks defend against this at the switch with **DHCP Snooping + Dynamic
ARP Inspection (DAI)**, plus **static ARP entries** for critical hosts and
encryption (HTTPS/SSH) so that even a successful MITM yields no cleartext. See
the accompanying essay for the full analysis.

---

## 6. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `Could not resolve MAC` | Host is down or on another interface; check `-i` and that all VMs ping each other. |
| Victim loses internet during MITM | IP forwarding not set; the script sets it, but verify `cat /proc/sys/net/ipv4/ip_forward` returns `1`. |
| `Operation not permitted` | Run with `sudo` (raw sockets need root). |
| No alert from detector | Start the detector **before** the attack so it learns the real bindings first. |

---

## 7. References

Full academic references are in the essay. Key ones:

- D. Plummer, *An Ethernet Address Resolution Protocol*, **RFC 826**, 1982.
- S. Cheshire, *IPv4 Address Conflict Detection*, **RFC 5227**, 2008.
- Cisco, *Configuring Dynamic ARP Inspection* (DAI) and DHCP Snooping.
- Scapy documentation — https://scapy.readthedocs.io/
