---
name: remote-ssh
description: Exécuter des commandes de terminal sur des serveurs distants via des tunnels SSH chiffrés.
---

# Compétence Connecteur SSH

Utilisez `ssh_exec` pour déployer des applications, redémarrer des services ou inspecter les logs système d'un serveur distant.

## Accès par machine

Chaque machine est visible (nom, description) mais fermée tant que la personne
ne l'a pas cochée dans le panneau du morph. `ssh_exec`, `ssh_upload` et
`probe_server` refusent une machine fermée.

1. `list_servers` : repérez la machine ; `agent_access` dit si elle est ouverte.
2. Fermée ? Appelez `request_access` avec un motif clair, dites-le à la
   personne, puis attendez sa réponse. N'insistez pas.
3. `ssh_upload` envoie un fichier local (une archive `.zip`, une sauvegarde)
   vers la machine ; il refuse d'écraser sans `overwrite`. Ouvrez-le ensuite
   avec `ssh_exec` (`unzip`, `tar`…).
