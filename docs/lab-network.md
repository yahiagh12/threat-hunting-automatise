# Réseau du laboratoire

**Responsable :** Yassine · Exigences : R-12, BNF-06

## Schéma

```
                         Internet
                            │
                    (NAT VMware, adaptateur 2)
                            │
 ┌────────────── hôte de Yassine (VMware Workstation 17) ─────────┐
 │                          │                                     │
 │   ┌──────────────┐  ┌────┴─────────┐  ┌──────────────┐          │
 │   │ VM1 vm1-win  │  │ VM3 platform │  │ VM2 vm2-linux│          │
 │   │ 10.10.10.11  │  │ 10.10.10.10  │  │ 10.10.10.12  │          │
 │   └──────┬───────┘  └──┬────────┬──┘  └──────┬───────┘          │
 │          └─────────────┴─ labnet ┴───────────┘                  │
 │                 (LAN segment VMware, adaptateur 1)              │
 └─────────────────────────────┬──────────────────────────────────┘
                               │ Tailscale (VM3 uniquement, hostname vm3-lab)
                    Yahia ─────┴───── Youssef
```

| VM | Adaptateur 1 | Adaptateur 2 | IP | Internet |
|---|---|---|---|---|
| VM1 Windows | LAN segment `labnet` | **aucun** (R-12) | 10.10.10.11 | non |
| VM2 Ubuntu | LAN segment `labnet` | **aucun** | 10.10.10.12 | non |
| VM3 plateforme | LAN segment `labnet` | NAT (VMnet8) | 10.10.10.10 | oui (API d'enrichissement, Tailscale) |

Un LAN segment VMware est l'équivalent du « réseau interne » VirtualBox prévu au cahier des charges :
un commutateur entre VM uniquement, l'hôte n'y a aucune interface (contrairement à un réseau « host-only »).

Pas de passerelle sur `labnet` : VM1 et VM2 ne peuvent joindre que les autres VM du laboratoire.
Pas d'IP forwarding sur VM3 : elle ne route pas `labnet` vers Internet.

## Flux autorisés (pare-feu `ufw` de VM3)

| Depuis | Vers VM3 | Port | Usage |
|---|---|---|---|
| `labnet` (10.10.10.0/24) | interface labnet | 3100/tcp | Fluent Bit → Loki |
| `labnet` | interface labnet | 123/udp | NTP (chrony) — VM1/VM2 n'ont pas d'Internet |
| tailnet | `tailscale0` | 22/tcp | SSH (Yassine, Yahia, Youssef) |
| tailnet | `tailscale0` | 3000/tcp | Grafana (authentifié, BNF-06) |
| tailnet | `tailscale0` | 3100/tcp | API Loki (moteur de Yahia) |
| tout le reste | — | — | refusé |

Loki et Grafana tournent en `network_mode: host` : les ports publiés par Docker contournent `ufw`,
le mode hôte non. C'est donc `ufw` seul qui décide de l'exposition.

## Accès des coéquipiers

Tailscale (offre gratuite, maillage WireGuard, traverse le NAT sans redirection de port)
est installé **uniquement dans VM3** :

```bash
ssh <utilisateur>@vm3-lab            # SSH, clé uniquement
http://vm3-lab:3000                  # Grafana
http://vm3-lab:3100                  # API Loki (LOKI_URL du moteur quand il tourne hors VM3)
```

**Jamais** VM1 ni VM2 sur le tailnet, jamais d'adaptateur « accès par pont » (R-12).

## Mode approvisionnement (installation uniquement)

VM1 et VM2 n'ont pas d'Internet, mais leur installation doit télécharger Sysmon, Fluent Bit et
des paquets apt. Le script hôte `infra/scripts/lab-vmware.ps1` gère un mode temporaire :

```powershell
.\infra\scripts\lab-vmware.ps1 provision   # VM éteintes : + NAT sur l'adaptateur 2, + dossier partagé infra/ en lecture seule
# ... installation dans les VM ...
.\infra\scripts\lab-vmware.ps1 isolate     # VM éteintes : retire NAT et dossier partagé, puis vérifie
.\infra\scripts\lab-vmware.ps1 check       # contrôle R-12 à lancer avant CHAQUE campagne d'attaque
```

NAT (et non pont) : même en mode approvisionnement, la VM n'est pas joignable depuis le réseau
de l'établissement. Aucune simulation d'attaque tant que `check` n'affiche pas « R-12 check passed ».
