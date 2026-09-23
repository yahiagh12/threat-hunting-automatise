# L-03 — Installation du laboratoire et de la chaîne de collecte

**Responsable :** Yassine · **Validation (BNF-11) :** Yahia reconstruit de zéro · **Échéance :** S4
Exigences couvertes : BF-01 à BF-04, BNF-01, BNF-03, BNF-06, BNF-08, BNF-11, R-12.

Tout est versionné dans `infra/` (config-as-code) :

| Fichier | Rôle |
|---|---|
| `infra/scripts/lab-vmware.ps1` | Hôte : crée les 3 VM (VMware Workstation), mode approvisionnement / isolement, contrôle R-12 |
| `infra/scripts/vm3-setup.sh` | VM3 : Loki + Grafana (Docker Compose), ufw, chrony, Tailscale |
| `infra/scripts/vm2-setup.sh` | VM2 : auditd, Nginx, SSH, Fluent Bit |
| `infra/scripts/vm1-setup.ps1` | VM1 : politique d'audit, journalisation PowerShell, Sysmon, Fluent Bit |
| `infra/scripts/provision-dev-user.sh` | VM3 : compte de développement distant (Youssef) |
| `infra/scripts/check-collection.sh` | Recette BF-01 à BF-04 |
| `infra/scripts/latency-probe.{sh,ps1}` | Recette BNF-01 (latence p95) |
| `infra/scripts/measure-bnf03.sh` | Mesure BNF-03 à chaque sprint (OBJ-07) |
| `infra/docker-compose.yml`, `infra/loki/`, `infra/grafana/` | Plateforme VM3 |
| `infra/fluent-bit/{windows,linux}/` | Agents : entrées, normalisation (Lua), sortie Loki |
| `infra/sysmon/sysmonconfig.xml` | Configuration Sysmon (Olaf Hartong sysmon-modular, release `configs-082cba578667`) |
| `infra/vm2/audit.rules` | Règles auditd |

Versions figées : Loki 3.7.8 · Grafana OSS 12.4.3 · Fluent Bit 5.1.1 (Windows, SHA-256 vérifié) / 5.1.x (Ubuntu) ·
Sysmon dernière version signée Microsoft · Ubuntu Server 24.04 LTS · VMware Workstation Pro 17.6.

> **Écart au cahier des charges (à reporter dans l'amendement v1.1, §7 / §8.2)** : l'hôte de référence
> utilise **VMware Workstation Pro 17** au lieu de VirtualBox 7 — déjà installé sur la machine de Yassine,
> gratuit pour tout usage depuis novembre 2024 (BNF-15 respecté, licence propriétaire mais sans coût ni essai).
> Le « réseau interne » VirtualBox devient un **LAN segment** VMware (`labnet`) : même propriété, un commutateur
> entre VM uniquement, sans interface côté hôte ni routage.

## 0. Prérequis (une fois)

- VMware Workstation Pro 17 sur l'hôte, ~95 Go libres (50 + 15 + 30 Go dynamiques).
- ISO Ubuntu Server 24.04 LTS et ISO Windows 10/11 (licence éducation Tek-Up, R-02).
- Un compte Tailscale d'équipe (offre gratuite) — identifiants dans le coffre Bitwarden.
- `.env` rempli à partir de `.env.example` : **au minimum** `GRAFANA_ADMIN_USER` (pas `admin`)
  et `GRAFANA_ADMIN_PASSWORD` (≥ 12 caractères). Jamais commité.

## 1. Créer les VM — hôte (≈ 2 min)

```powershell
.\infra\scripts\lab-vmware.ps1 create -WindowsIso D:\iso\Win11_Edu.iso -UbuntuIso D:\iso\ubuntu-24.04-live-server-amd64.iso
# Windows 10 : -WindowsVersion 10      VM3 à 3 Go : -Vm3MemoryMb 3072 (voir « Mesure BNF-03 »)
```

Crée `vm1-win` (2 vCPU, 3 Go, 50 Go), `vm2-linux` (1 vCPU, 1 Go, 15 Go), `vm3-platform` (2 vCPU, 2 Go, 30 Go),
dans `Documents\Virtual Machines\threat-hunting-lab\` : adaptateur 1 sur le LAN segment `labnet`, NAT uniquement sur VM3,
pas d'USB ni de son, presse-papiers et glisser-déposer désactivés. Les ouvrir ensuite dans VMware (Fichier > Ouvrir > `.vmx`).

> Le script modifie les `.vmx` directement : **fermer l'onglet de la VM dans VMware** avant `provision` / `isolate`,
> sinon VMware réécrit l'ancienne configuration.

## 2. Installer les systèmes — console VMware (≈ 15 min en parallèle)

- **VM2 et VM3** : Ubuntu Server, installation minimale, **OpenSSH coché**, pas de snaps.
  Laisser l'adaptateur `labnet` non configuré à l'installation : les scripts lui donnent son IP fixe.
- **VM1** : Windows, compte local. La VM n'a pas de TPM et 3 Go de RAM : pour Windows 11, à l'écran de
  sélection de langue, `Maj+F10` puis :
  ```
  reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1
  reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1
  reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1
  ```
  puis fermer l'invite et continuer. Installer ensuite les **VMware Tools** (VM > Installer VMware Tools) :
  nécessaires au dossier partagé de l'étape 4.
- Ubuntu installe `open-vm-tools` automatiquement sous VMware.
- Retirer les ISO une fois installés.

## 3. VM3 — plateforme (≈ 5 min)

```bash
sudo apt-get install -y git
git clone <url-du-dépôt> ~/threat-hunting-automatise && cd ~/threat-hunting-automatise
cp .env.example .env && nano .env        # GRAFANA_ADMIN_USER / GRAFANA_ADMIN_PASSWORD
sudo infra/scripts/vm3-setup.sh           # affiche une URL Tailscale : l'ouvrir et se connecter
```

Résultat : Loki sur `:3100`, Grafana sur `:3000` (source de données Loki provisionnée, uid `loki-lab`),
`ufw` actif (voir [`lab-network.md`](lab-network.md)), chrony sert l'heure à `labnet`, redémarrage automatique
des conteneurs (`restart: unless-stopped`).

## 4. VM2 et VM1 — agents (≈ 5 min)

Sur l'hôte, **VM1 et VM2 éteintes** :

```powershell
.\infra\scripts\lab-vmware.ps1 provision   # NAT temporaire + dossier partagé infra/ en lecture seule
```

**VM2** :

```bash
sudo vmhgfs-fuse .host:/infra /mnt -o allow_other,ro
sudo bash /mnt/scripts/vm2-setup.sh
sudo poweroff
```

**VM1** (PowerShell en administrateur) :

```powershell
Set-ExecutionPolicy -Scope Process Bypass
& '\\vmware-host\Shared Folders\infra\scripts\vm1-setup.ps1'   # l'adaptateur labnet est détecté seul (-LabAdapter pour forcer)
Stop-Computer
```

> Sysmon est installé **avant** Fluent Bit : si le canal `Microsoft-Windows-Sysmon/Operational`
> n'existe pas, Fluent Bit refuse de démarrer (vérifié).

Puis sur l'hôte :

```powershell
.\infra\scripts\lab-vmware.ps1 isolate     # retire NAT + dossier partagé, puis contrôle R-12
```

Redémarrer les 3 VM. **Aucune simulation d'attaque tant que `lab-vmware.ps1 check` n'est pas vert.**

## 5. Compte distant de Youssef (≈ 3 min)

Youssef envoie sa **clé publique** (`ssh-keygen -t ed25519`, fichier `.pub`). Sur VM3 :

```bash
sudo infra/scripts/provision-dev-user.sh youssef /tmp/youssef_ed25519.pub
```

Crée le compte (sans sudo, sans mot de passe, SSH par clé uniquement), un venv Python 3.12 avec
WeasyPrint vérifié (génération d'un PDF de test), et plafonne ses processus (`MemoryMax=768M`,
`CPUQuota=50%`) pour qu'une session de développement ne puisse pas affamer Loki.
Reste à l'inviter sur le tailnet depuis la console d'administration Tailscale.

## 6. Recette

### Générer un événement de chaque type (VM1, PowerShell administrateur)

| Sysmon | Commande |
|---|---|
| 1 ProcessCreate | `whoami /all` |
| 3 NetworkConnect | `Invoke-WebRequest http://10.10.10.10:3100/ready -UseBasicParsing` |
| 7 ImageLoad | `Set-Content C:\Temp\t.vbs 'WScript.Echo 1'; cscript //nologo C:\Temp\t.vbs` (charge `vbscript.dll`) |
| 8 CreateRemoteThread | test Atomic Red Team `T1055` (campagnes : Yahia) |
| 10 ProcessAccess | accès LSASS — test Atomic `T1003.001` (valide aussi la requête de référence du contrat) |
| 11 FileCreate | `New-Item -ItemType Directory -Force C:\Temp; Set-Content C:\Temp\probe.ps1 'x'` |
| 13 RegistryEvent | `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v lab-probe /d calc.exe /f` puis `reg delete ... /v lab-probe /f` |
| 22 DnsQuery | `Resolve-DnsName example.com` (l'échec de résolution est journalisé aussi) |

VM2 : `ssh nobody@localhost` (échec → authlog), `curl localhost` (nginx), `sudo id` (auditd `exec`).

### Contrôles

```bash
# VM3 — BF-01 à BF-04 (labels, sources, 8 identifiants Sysmon, rétention, requête de référence)
infra/scripts/check-collection.sh

# VM2 — BNF-01
infra/scripts/latency-probe.sh 20
```

```powershell
# VM1 — BNF-01
C:\lab\latency-probe.ps1 -Samples 20     # copié sur VM1 pendant l'approvisionnement (VM1 est isolée ensuite)
```

### BNF-08 — aucune perte si Loki est arrêté ≤ 10 min

```bash
# VM3
docker stop loki; date
# VM2 : générer 100 lignes marquées pendant la coupure
for i in $(seq 1 100); do logger -t bnf08 "bnf08-test-$i"; sleep 5; done   # ~8 min
# VM3, après les 8-10 min
docker start loki
# 1-2 min plus tard, doit renvoyer 100 :
curl -sG http://127.0.0.1:3100/loki/api/v1/query --data-urlencode \
  'query=sum(count_over_time({host="vm2-linux",source="syslog"} |= "bnf08-test-" [30m]))' | jq -r '.data.result[0].value[1]'
```

Même chose côté Windows avec `1..100 | % { powershell -c "'bnf08-test-$_'" ; sleep 5 }` et
`{host="vm1-win",source="powershell"}`. Fluent Bit met les blocs en tampon sur disque
(`storage.type: filesystem`, `retry_limit: no_limits`) et les renvoie au retour de Loki.

### BF-04 — purge automatique

`check-collection.sh` vérifie `retention_period` et `retention_enabled`. La purge effective se
constate sur la durée du projet : le compacteur (toutes les 10 min) supprime les blocs de plus de
`LOKI_RETENTION_DAYS` jours ; `docker exec loki ls /loki/chunks` et
`du -sh /var/lib/docker/volumes/*loki-data*` doivent se stabiliser après 30 jours.
Pour une démonstration rapide : `LOKI_RETENTION_DAYS=1` dans `.env`, `docker compose ... up -d`,
et constater 26 h plus tard que les données de J-2 ne sont plus interrogeables (remettre 30 ensuite).

## Mesure BNF-03 (≤ 2 Go, CPU moyen < 50 % sur 2 vCPU)

Youssef développe sur VM3 : sa session pèserait dans la mesure. **Décision à valider en équipe
(critère d'acceptation) :**

- **Option retenue par défaut** — VM3 reste à 2 Go, la mesure OBJ-07 se fait **sessions de
  développement fermées** (`measure-bnf03.sh` avertit s'il reste des sessions ouvertes).
  Le plafond `MemoryMax=768M` du compte de Youssef protège Loki le reste du temps.
- Alternative — VM3 à 3 Go (`-Vm3MemoryMb 3072`, 10 Go sur 16 pour l'hôte) et on ne retient que la
  colonne « Services » (Loki + Grafana + moteur).

```bash
sudo infra/scripts/measure-bnf03.sh 10
```

### Suivi BNF-03 (une ligne par sprint)

| Date | Fenêtre | RAM VM3 moy. / pic | Loki pic | Grafana pic | Services | CPU moy. (2 vCPU) | BNF-03 |
|---|---|---|---|---|---|---|---|
| | | | | | | | |

### Suivi BNF-01 (une ligne par sprint)

| Date | VM | n | p95 | max | Résultat |
|---|---|---|---|---|---|
| | | | | | |

## Chronométrage BNF-11 (reconstruction par Yahia)

| Étape | Durée cible | Mesurée |
|---|---|---|
| 1. Création des VM | 2 min | |
| 2. Installation des OS | 15 min | |
| 3. VM3 | 5 min | |
| 4. VM1 + VM2 | 5 min | |
| **Total** | **≤ 30 min** | |

## Dépannage

| Symptôme | Cause probable |
|---|---|
| Fluent Bit Windows s'arrête aussitôt | Sysmon absent → relancer `vm1-setup.ps1` |
| Rien dans Loki depuis VM1/VM2 | `Test-NetConnection 10.10.10.10 -Port 3100` ; `sudo ufw status` sur VM3 |
| Entrées rejetées « too far behind/ahead » | horloge : `w32tm /query /status` (VM1), `chronyc sources` (VM2) |
| Libellé `service_name` apparu | `discover_service_name: []` retiré de `loki-config.yaml` |
| `cannot tell which interface is labnet` | `ip -br link`, puis `sudo LAB_IF=<nom> infra/scripts/vm3-setup.sh` |
| `provision` sans effet | l'onglet de la VM était ouvert dans VMware : le fermer, relancer |
| `/mnt` vide sur VM2 | `open-vm-tools` absent : `sudo apt install open-vm-tools` (pendant l'approvisionnement) |
