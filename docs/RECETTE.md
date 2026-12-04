# Recette Brouette (2 VM Windows Server 2019/2022 dans un domaine de test, snapshots)

| # | Cas | Attendu |
|---|---|---|
| 1 | `inventaire \\SRV-OLD` : NetShareEnum niveau 502 | partages hors C$/ADMIN$/IPC$, SDDL des partages lu |
| 2 | ACL : dossier à héritage rompu, refus explicite, Tout le monde en modification, compte supprimé | 4 anomalies, SID orphelin résolu à faux, `anomalies.csv` |
| 3 | Chemin de 250 caractères sous la source | signalé « > 260 » avec la racine de destination |
| 4 | `plan` puis `copie --apply` | robocopy codes 1/3 OK, journal `robocopy-*.log`, ACL et propriétaire conservés (`icacls`) |
| 5 | Relancer `copie` | code robocopy 0, rien recopié |
| 6 | `compare` après copie | 0 écart (dates à 2 s près) ; supprimer un fichier côté destination → code 2 |
| 7 | `bascule --apply` | partage créé avec le SDDL d'origine (NetShareAdd 502) ; partage déjà existant → échec, rien écrasé |
| 8 | `--source-readonly` | NetShareSetInfo 1501 sur le serveur distant ; écriture refusée côté client |
| 9 | `undo` | partage retiré (fichiers intacts), droits source rétablis |
| 10 | Fichiers verrouillés, ouverts par un utilisateur | listés dans le journal robocopy, code 8 → constat élevé |
