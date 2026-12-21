# Labo CyberSentinel (J8–J9)

| Machine | IP | Rôle |
| --- | --- | --- |
| Portable | 192.168.56.1 | SOC : Elasticsearch, PostgreSQL, Ollama, produit |
| VM Ubuntu `victim-linux` | 192.168.56.104 | sshd, Filebeat, host agent (mode real) |
| VM Kali | 192.168.56.103 | attaquant (hydra), cible uniquement 192.168.56.0/24 |

## Préparation (une fois)

Portable : `docker context use default`, `make up`, `make ingest`, `make pipeline`.

VM victime :
- sshd avec mot de passe, utilisateur `labuser`, nom de machine `victim-linux` ;
- `PerSourcePenalties no` dans `/etc/ssh/sshd_config.d/90-lab.conf` (sinon sshd bloque lui-même l'attaquant et on ne voit pas l'effet de notre blocage) ;
- Filebeat avec `lab/filebeat/filebeat.yml` ;
- host agent : depuis le portable `scp -r host-agent lab vboxuser@192.168.56.104:~/cybersentinel/`,
  puis sur la VM `cd ~/cybersentinel && sudo bash lab/host-agent/install_agent.sh`.

Portable : `hosts.yml` avec `responder_url: http://192.168.56.104:8700` (copier `hosts.example.yml`).

## Démo de bout en bout

1. Kali : `hydra -I -l labuser -P /usr/share/wordlists/metasploit/unix_passwords.txt -t 4 ssh://192.168.56.104`
2. Portable, dans les 5 minutes : `make run` puis répondre `oui`.
3. Vérifier le blocage :
   - VM : `sudo iptables -L INPUT -n | grep 192.168.56.103` → une règle DROP ;
   - Kali : `ssh -o ConnectTimeout=5 labuser@192.168.56.104` → délai dépassé.
4. Rapport : `reports/INC-….md` avec `"mode": "real"`.

Pour recommencer : sur la VM, `sudo iptables -D INPUT -s 192.168.56.103 -j DROP`.

## Dépannage

- `ordre expiré` : l'horloge de la VM est décalée de plus de 60 s → `timedatectl` (NTP actif).
- `host agent injoignable` : `sudo systemctl status cybersentinel-agent` sur la VM.
- Journal du host agent : `sudo journalctl -u cybersentinel-agent -n 20`.
- Mémoire : le portable (15 Go) suffit si Firefox et Docker Desktop sont fermés ; VMs à 2 Go (victime) et 1,5 Go (Kali). Sinon le swap ralentit fortement le LLM.
- `Réponse du LLM coupée` : le modèle a atteint `LLM_MAX_TOKENS` ; relancer, ou augmenter `LLM_MAX_TOKENS` dans `.env`.
