# Brouette

**Migration de serveur de fichiers — suite [Établi](https://github.com/maxb1906/etabli) (intervention).**

Nom provisoire (autres propositions : Diable, Charrette). Cadrage : `docs/cadrages/brouette.md` de l'espace des pistes.

| Étape | Commande | Écrit ? |
|---|---|---|
| Inventaire de la source (volumétrie, ACL à risque, SID orphelins, chemins > 260, noms réservés, partages ouverts à Tout le monde) | `brouette inventaire \\SRV-OLD` | non |
| Plan éditable (partages → destination) | `brouette plan \\SRV-OLD D:\Partages` → `artefacts\plan.yaml` | non |
| Copie avec ACL, propriétaire et horodatages (robocopy `/E /COPY:DATSOU /B /XJ`, **jamais `/MIR` ni `/PURGE`**, relançable) | `brouette copie --plan plan.yaml --apply` | destination |
| Comparaison (manquants, tailles, dates, ACL, en trop) | `brouette compare --plan plan.yaml` | non |
| Bascule : création des partages sur ce serveur (SDDL d'origine), option source en lecture seule | `brouette bascule --plan plan.yaml [--source-readonly] --apply` | oui |
| Annulation de la bascule | `brouette undo <dossier de la bascule> --apply` | oui |

Toute écriture passe par le garde-fou commun (simulation sans `--apply`, journal). Rien n'est jamais supprimé côté fichiers ;
l'annulation retire seulement les partages créés et rétablit les droits des partages source.
Hors outil : lecteurs mappés, GPO, alias DNS, DFS (listés dans le récapitulatif de bascule).

À lancer **sur le serveur de destination**, en administrateur (privilège de sauvegarde pour `/B`).
Codes : 0, 1 (anomalies d'inventaire), 2 (écarts ou échec), 3, 5 (interrompu). Profil console : `inventaire`. Licence GPL-3.0.
