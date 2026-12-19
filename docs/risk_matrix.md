# Matrice d'analyse et de traitement des risques

## 1. Objectif

Cette matrice a pour objectif d'identifier, d'évaluer et de traiter les principaux risques liés à la chaîne d'approvisionnement logicielle (*Software Supply Chain*) dans le cadre du projet **Supplychain-Guard**.

Le projet vise à détecter les paquets Python potentiellement malveillants ou vulnérables avant leur installation, en combinant :

- Un scanner statique basé sur l'analyse AST du code Python.
- La détection des comportements suspects dans les scripts d'installation.
- La détection des attaques par typosquatting.
- L'analyse des dépendances et la génération d'un SBOM.
- L'identification des vulnérabilités connues à l'aide de pip-audit.
- Une politique de validation des dépendances.
- Un environnement isolé pour les tests et les démonstrations.

L'analyse porte sur les risques techniques, organisationnels et opérationnels associés à l'utilisation de dépendances tierces.

## 2. Méthode d'évaluation

Chaque risque est évalué selon deux critères :

**Probabilité (P)** : vraisemblance que le risque se produise.

| Note | Niveau | Description |
|---|---|---|
| 1 | Très faible | Situation exceptionnelle |
| 2 | Faible | Situation peu probable |
| 3 | Moyenne | Situation possible |
| 4 | Élevée | Situation probable |
| 5 | Très élevée | Situation fréquente ou facilement réalisable |

**Impact (I)** : gravité des conséquences sur le système, les données ou l'organisation.

| Note | Niveau | Description |
|---|---|---|
| 1 | Très faible | Conséquences négligeables |
| 2 | Faible | Perturbation limitée |
| 3 | Moyen | Dégradation notable du service |
| 4 | Élevé | Compromission importante ou perte de données |
| 5 | Critique | Compromission majeure du système ou fuite de données sensibles |

La criticité est calculée selon la formule :

**Criticité = Probabilité × Impact**

| Score | Niveau de risque | Traitement |
|---|---|---|
| 1 à 4 | Faible | Acceptation et surveillance |
| 5 à 9 | Modéré | Mesures de réduction |
| 10 à 16 | Élevé | Traitement prioritaire |
| 17 à 25 | Critique | Traitement immédiat |

Les évaluations représentent une estimation qualitative du risque dans le contexte du projet. Elles ne constituent pas des statistiques d'incidents réels.

## 3. Identification et évaluation des risques

| ID | Risque | Scénario de menace | P | I | Criticité | Niveau |
|---|---|---|---:|---:|---:|---|
| R01 | Typosquatting | Un développeur installe un paquet dont le nom ressemble à celui d'une bibliothèque légitime, mais qui contient du code malveillant. | 4 | 5 | 20 | Critique |
| R02 | Dependency confusion | Un attaquant publie un paquet portant le même nom qu'une dépendance interne sur un dépôt public, provoquant la récupération du mauvais paquet. | 3 | 5 | 15 | Élevé |
| R03 | Compromission d'un mainteneur | Le compte d'un mainteneur légitime est compromis et une version malveillante est publiée sur le dépôt officiel. | 3 | 5 | 15 | Élevé |
| R04 | Exécution malveillante à l'installation | Un script setup.py ou un mécanisme équivalent exécute des commandes non autorisées pendant l'installation d'une dépendance. | 4 | 5 | 20 | Critique |
| R05 | Exfiltration de données sensibles | Un paquet malveillant accède aux variables d'environnement, aux fichiers de configuration ou aux secrets et les transmet à un serveur externe. | 3 | 5 | 15 | Élevé |
| R06 | Dépendance vulnérable | Une bibliothèque utilisée par le projet contient une vulnérabilité connue qui peut être exploitée dans certaines conditions. | 4 | 4 | 16 | Élevé |
| R07 | Vulnérabilité transitive | Une dépendance indirecte introduit une vulnérabilité sans être directement identifiée par le développeur. | 4 | 4 | 16 | Élevé |
| R08 | Absence de traçabilité | L'organisation ne dispose pas d'un inventaire fiable des dépendances, de leurs versions et de leurs empreintes cryptographiques. | 3 | 4 | 12 | Élevé |
| R09 | Paquet abandonné ou non maintenu | Une dépendance n'est plus maintenue et ses vulnérabilités ne sont plus corrigées. | 3 | 3 | 9 | Modéré |
| R10 | Contournement du scanner statique | Un attaquant utilise l'obfuscation, le téléchargement de code à l'exécution ou des techniques non couvertes par les règles du scanner. | 4 | 4 | 16 | Élevé |
| R11 | Faux négatif ou faux positif | Le scanner ne détecte pas un comportement malveillant ou signale à tort un paquet légitime, entraînant une mauvaise décision de validation. | 3 | 4 | 12 | Élevé |
| R12 | Compromission de l'environnement de test | Un paquet malveillant compromet l'environnement utilisé pour les démonstrations ou les tests faute d'isolation suffisante. | 2 | 5 | 10 | Élevé |

## 4. Mesures de traitement et risques résiduels

| ID | Mesures de traitement | Type de contrôle | Risque résiduel estimé |
|---|---|---|---|
| R01 | Détection des noms proches avec SC-009, comparaison avec une liste de paquets populaires et revue des noms suspects. | Préventif / Détectif | Faible à modéré |
| R02 | Utilisation d'un registre privé autorisé, configuration explicite des sources et interdiction des dépôts non approuvés. | Préventif | Modéré |
| R03 | Vérification de l'origine des paquets, contrôle des versions, empreintes SHA-256 et surveillance des nouvelles publications. | Préventif / Détectif | Modéré |
| R04 | Analyse statique des scripts d'installation, détection de cmdclass et des écritures suspectes, blocage des paquets classés HIGH. | Préventif / Détectif | Modéré |
| R05 | Détection des accès suspects aux variables d'environnement et aux chemins sensibles, exécution des tests dans un environnement isolé et sans secrets. | Préventif / Détectif | Modéré à élevé |
| R06 | Analyse régulière des dépendances avec pip-audit, mise à jour des versions vulnérables et suivi des avis de sécurité. | Détectif / Correctif | Faible à modéré |
| R07 | Génération d'un SBOM au format CycloneDX et analyse des dépendances directes et transitives. | Détectif | Modéré |
| R08 | Conservation du SBOM, des versions, des empreintes SHA-256 et des décisions dans un journal d'audit. | Détectif | Faible |
| R09 | Vérification de l'activité de maintenance, de la disponibilité des mises à jour et remplacement des dépendances abandonnées. | Préventif | Modéré |
| R10 | Combinaison de plusieurs règles statiques, revue manuelle des alertes MEDIUM et recours complémentaire à une analyse dynamique en bac à sable. | Détectif | Élevé |
| R11 | Tests de faux positifs et de vrais positifs, calibrage des seuils, tests de régression et revue humaine des cas MEDIUM. | Détectif / Correctif | Modéré |
| R12 | **Mesures prévues à vérifier avec la responsable Cloud :** conteneurisation, réseau isolé, exécution sans privilèges, système de fichiers en lecture seule, suppression des capacités Linux et interdiction des privilèges supplémentaires. | Préventif | À réévaluer après mise en œuvre et tests |

**Remarque sur les risques résiduels :** les niveaux indiqués sont des estimations après application des mesures envisagées. Ils ne représentent pas des résultats de tests déjà réalisés. Ils devront être réévalués lorsque les contrôles correspondants auront été effectivement configurés et vérifiés.

## 5. Correspondance avec les référentiels de cybersécurité

Les risques identifiés peuvent être rapprochés des référentiels suivants.

### 5.1. ISO/IEC 27001:2022 – Annexe A

| Contrôle | Intitulé officiel | Application dans le projet | Risques concernés |
|---|---|---|---|
| A.5.19 | Information security in supplier relationships | Définition de règles de sécurité pour l'utilisation des composants et services fournis par des tiers. | R02, R03, R09 |
| A.5.20 | Addressing information security within supplier agreements | Définition des exigences de sécurité applicables aux relations avec les fournisseurs. | R02, R03 |
| A.5.21 | Managing information security in the ICT supply chain | Gestion des risques associés à la chaîne d'approvisionnement des produits et services TIC. | R01 à R12 |

Ces contrôles sont utilisés comme références pour structurer l'analyse des risques. Leur mention ne signifie pas que le projet est certifié ISO/IEC 27001:2022 ni qu'il satisfait à l'ensemble des exigences de cette norme.

### 5.2. NIST Secure Software Development Framework (SSDF)

Référence : **NIST SP 800-218, SSDF Version 1.1, février 2022**.

| Pratique | Intitulé officiel | Application dans le projet | Risques concernés |
|---|---|---|---|
| PO.3 | Implement Supporting Toolchains | Intégration d'outils automatisés de sécurité, notamment le scanner, pip-audit et les mécanismes de génération de rapports. | R06, R08, R10, R11 |
| PS.2 | Provide a Mechanism for Verifying Software Release Integrity | Vérification de l'intégrité des composants acquis à l'aide d'informations de provenance et d'empreintes cryptographiques. | R03, R08 |
| PW