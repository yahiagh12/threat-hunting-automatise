# infra/ — couches 1-2 : sources, collecte, stockage

**Responsable :** Yassine. Procédure complète : [`docs/lab-install.md`](../docs/lab-install.md) ·
réseau : [`docs/lab-network.md`](../docs/lab-network.md) · labels : [`docs/contracts/loki-labels.md`](../docs/contracts/loki-labels.md).

```
infra/
├── docker-compose.yml          VM3 : Loki 3.7.8 + Grafana OSS 12.4.3 (network_mode host, ufw)
├── loki/loki-config.yaml       filesystem/tsdb, rétention ${LOKI_RETENTION_DAYS}d, WAL
├── grafana/provisioning/       source de données Loki (uid loki-lab)
├── fluent-bit/
│   ├── windows/                VM1 : winevtlog Sysmon + Security + PowerShell → winevt.lua → Loki
│   └── linux/                  VM2 : tail auth/syslog/audit/nginx → parseurs + linux.lua → Loki
├── sysmon/sysmonconfig.xml     Olaf Hartong sysmon-modular (IDs 1,3,7,8,10,11,13,22 couverts)
├── vm2/audit.rules             règles auditd (exec, comptes, persistance, modules)
└── scripts/
    ├── lab-vmware.ps1          hôte : create | provision | isolate | check (R-12)
    ├── vm3-setup.sh            VM3 : plateforme, ufw, chrony, Tailscale
    ├── vm2-setup.sh            VM2 : sources Linux + Fluent Bit
    ├── vm1-setup.ps1           VM1 : audit, PowerShell logging, Sysmon, Fluent Bit (service)
    ├── provision-dev-user.sh   VM3 : compte distant (Youssef) + WeasyPrint
    ├── check-collection.sh     recette BF-01..04
    ├── latency-probe.sh|.ps1   recette BNF-01 (p95)
    └── measure-bnf03.sh        mesure BNF-03 par sprint
```

## Ce qui a été vérifié hors laboratoire

Sur un poste Windows, avec les binaires officiels **Loki 3.7.8** (même `loki-config.yaml`, seul le
chemin de données change) et **Fluent Bit 5.1.1** :

- Loki accepte la configuration (`-verify-config`) : `retention_period: 30d`, `retention_enabled: true`,
  aucun libellé `service_name` ; `/loki/api/v1/labels` renvoie exactement `event_id host source system`.
- Les deux pipelines poussent dans Loki sans erreur ; `check-collection.sh` passe tout ce qui ne dépend
  pas de Sysmon réel (rétention, schéma de labels, 100 % des flux labellisés, 7 sources présentes).
- Requêtes de chasse sur le JSON : `ssh_event=~"failed.*"`, `key="exec" | User!=""`, `path=~".*<script>.*"`,
  `ScriptBlockId!=""` ; la requête de référence du contrat est acceptée par Loki. Aucun `*_extracted`.
- Débit mesuré en rattrapage d'historique : ~75 événements/s par agent (~95/s avec `workers: 2`,
  gain jugé insuffisant). Le régime normal du laboratoire est de quelques événements/s.

Et, avec un faux point d'entrée Loki qui enregistre les requêtes :

- `winevt.lua` sur de vrais événements (PowerShell 4104, System, Application) : champs `EventData`
  aplatis (`ScriptBlockText`, `Path`…), `event_id`, `Channel`, `Computer`, entités XML décodées.
- Configuration Windows complète : labels poussés exactement `host`, `system`, `source`, `event_id` ;
  `source`/`event_id` retirés du JSON (pas de collision `_extracted` avec `| json`).
- Configuration Linux complète sur des lignes d'exemple : sshd (échec, utilisateur invalide, accepté),
  sudo, syslog RFC 3339 et RFC 3164, auditd (SYSCALL enrichi, USER_AUTH), nginx access + error.
- `lab-vmware.ps1` : création des `.vmx`/`.vmdk`, provision → `check` échoue, isolate → `check` passe.

**Pas encore vérifié** (nécessite les VM) : Sysmon réel, installation Linux (`vm2/vm3-setup.sh`,
règles auditd, `vmhgfs-fuse`), démarrage des VM générées, pare-feu, latence réelle, BNF-03.
