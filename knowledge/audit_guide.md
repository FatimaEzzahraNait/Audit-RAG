# Guide méthodologique d'audit DevSecOps

## 1. Objectif

Ce document fournit des recommandations pour auditer
une chaîne CI/CD.

Il constitue une référence méthodologique et ne prouve
pas que les contrôles sont réellement implémentés.

## 2. Gestion du code source

Contrôles à examiner :

- Protection des branches principales.
- Utilisation des pull requests.
- Revue de code avant fusion.
- Permissions des utilisateurs.
- Gestion des secrets et des credentials.

Preuves possibles :

- Paramètres de protection des branches.
- Configuration des rulesets GitHub.
- Historique des pull requests.
- Paramètres des permissions GitHub Actions.

## 3. Intégration continue

Contrôles à examiner :

- Exécution des tests automatisés.
- Analyse de qualité du code.
- Analyse statique de sécurité (SAST).
- Analyse des dépendances (SCA).
- Déclenchement des workflows.

Preuves possibles :

- Fichiers YAML des workflows.
- Scripts du fichier package.json.
- Journaux d'exécution GitHub Actions.
- Rapports de tests et de scans.

## 4. Sécurité des dépendances

Contrôles à examiner :

- Analyse des dépendances vulnérables.
- Utilisation d'un fichier de verrouillage.
- Mise à jour des bibliothèques.
- Traitement des vulnérabilités détectées.

Une dépendance présente dans un fichier
package.json ne prouve pas qu'elle est vulnérable.

## 5. Analyse dynamique de sécurité

Contrôles à examiner :

- Présence éventuelle d'un scanner DAST.
- Configuration du scanner.
- Périmètre analysé.
- Traitement des résultats.

La présence d'un workflow de scan ne prouve
pas qu'un scan a été exécuté avec succès.

## 6. Gestion des secrets

Contrôles à examiner :

- Absence de secrets codés en dur.
- Utilisation de mécanismes de gestion des secrets.
- Permissions minimales des workflows.
- Contrôle des accès aux credentials.

## 7. Vérification des résultats

Un auditeur doit distinguer :

- Contrôle observé dans la configuration.
- Contrôle exécuté avec preuve disponible.
- Contrôle absent des éléments analysés.
- Contrôle non vérifiable avec les preuves disponibles.

L'absence d'un contrôle dans un document
ne signifie pas nécessairement que le contrôle
n'existe pas dans l'environnement réel.

## 8. Recommandations

Les recommandations doivent préciser :

- L'observation.
- La preuve consultée.
- Le risque potentiel.
- L'amélioration proposée.
- Les vérifications complémentaires nécessaires.

Aucun verdict de conformité globale ne doit être
prononcé uniquement à partir de fichiers YAML.