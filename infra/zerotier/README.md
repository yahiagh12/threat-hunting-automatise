# ZeroTier — inter-site lab network

Decided 2026-11-22. The lab is split across two PCs, joined by ZeroTier. This replaces both
the VMware LAN segment (`labnet`) and Tailscale as the lab's transport.

    Yahia's PC                              Yassine's PC
    ┌────────────────────────┐              ┌────────────────────────┐
    │  VM3 platform          │              │  VM2 ubuntu cible      │
    │  VM1 windows-ad        │              │  kali                  │
    └───────────┬────────────┘              └───────────┬────────────┘
                └──────────── ZeroTier ─────────────────┘
                     (one network, all four VMs are members)

Every VM joins the ZeroTier network directly and gets a managed IP. No subnet routers, no
bridging, no routing config — a flat L3 network across both machines. This is the whole reason
ZeroTier was chosen, and it is the simplest thing that works for a two-site lab.

## Use a NEW network, not an existing personal one

Yahia's PC is already a member of ZeroTier network `08752e18b1f97750` (10.226.116.194/24).
**Do not put the lab on it.** That network carries personal devices, and this lab deliberately
runs attacks against a domain controller. Create a dedicated network at my.zerotier.com
(free tier: 25 nodes) and use it for the lab only.

## Addressing

Set these as **managed IP assignments** in the ZeroTier console so they never move. Example
range `10.147.20.0/24` — substitute whatever your new network hands out.

| Node | ZeroTier IP | Host | Role |
|---|---|---|---|
| VM3 `vm3-platform` | 10.147.20.10 | Yahia | Loki 3100, Grafana 3000, IR engine |
| VM1 `windows-ad`   | 10.147.20.11 | Yahia | Windows AD target, Fluent Bit, WinRM 5985 |
| VM2 `vm2-linux`    | 10.147.20.12 | Yassine | Ubuntu target, Fluent Bit |
| `kali`             | 10.147.20.13 | Yassine | attacker |

The `.10/.11/.12/.13` scheme mirrors the old labnet so the docs stay readable.

## Joining

Linux (VM3, VM2, Kali):

    curl -s https://install.zerotier.com | sudo bash
    sudo zerotier-cli join <NETWORK_ID>
    sudo zerotier-cli listnetworks          # check: OK, and the assigned IP

Windows (VM1): install from zerotier.com, then `Join Network`, enter `<NETWORK_ID>`.

Authorise each node in the console (`my.zerotier.com` → your network → Members → tick Auth),
then assign the managed IP from the table above.

## VM3 firewall

The repo's `infra/scripts/vm3-setup.sh` writes ufw rules for `labnet` and `tailscale0`. With
this topology the interface is ZeroTier's (`zt+`) and the source is the ZT subnet. Replace the
labnet/tailnet block with:

    ufw allow in on zt+ from 10.147.20.0/24 to any port 3100 proto tcp comment 'Fluent Bit -> Loki'
    ufw allow in on zt+ from 10.147.20.0/24 to any port 3000 proto tcp comment 'Grafana'
    ufw allow in on zt+ from 10.147.20.0/24 to any port 22   proto tcp comment 'SSH (team)'

`zt+` matches ZeroTier's interface whatever its generated name. Keep `default deny incoming`.

## Code change required

`engine/ir/ir_auto.py` passes the lab host map to the response engine at **lines 322-333**.
The addresses there are the OLD lab's. Update them:

    "ad_ip":   "10.147.20.11",        # was 192.168.1.101
    "kali_ip": "10.147.20.13",        # was 192.168.1.65
    "whitelist_ips": ["10.147.20.10", "10.147.20.11", "10.147.20.12", "10.147.20.13",
                      "127.0.0.1", "::1"],

They are config values, not hard-coded constants — `threat_response.py` reads them through
`self.config.get(...)`, so this one block is the only place that needs editing. WinRM stays 5985.

Also update `LOKI` in the Fluent Bit configs on VM1 and VM2 to `10.147.20.10:3100`.
