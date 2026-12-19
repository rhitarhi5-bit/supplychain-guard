# Politique de validation des dépendances logicielles

## 1. Objectif

Cette politique définit les règles de sélection, d'analyse et de validation des dépendances Python utilisées dans le cadre du projet Supplychain-Guard.

Son objectif est de réduire les risques liés à la chaîne d'approvisionnement logicielle, notamment :
- L'introduction de paquets malveillants.
- Les attaques par typosquatting et dependency confusion.
- L'exécution de scripts d'installation suspects.
- L'utilisation de dépendances vulnérables ou obsolètes.
- Le manque de traçabilité des composants logiciels.

Cette politique s'appuie sur une approche basée sur le risque : chaque dépendance est analysée avant son installation et reçoit une décision selon les résultats du scanner et les contrôles complémentaires.

## 2. Périmètre

Cette politique concerne :
- Les paquets Python directs et indirects.
- Les archives sources (sdist) et les distributions binaires (wheel).
- Les dépendances provenant de registres publics ou privés.
- Les nouvelles versions et les mises à jour de dépendances.
- Les environnements de développement, de test et de démonstration du projet.

Les paquets utilisés pour les tests de sécurité doivent être analysés dans un environnement isolé et ne doivent pas être installés sur une machine personnelle ou un environnement de production.

## 3. Responsabilités

| Rôle | Responsabilités |
|---|---|
| Responsable GRC | Définir les critères de validation, analyser les risques, examiner les alertes et documenter les décisions. |
| Responsable Cloud | Configurer le registre privé, l'environnement isolé, les restrictions réseau et les mécanismes de déploiement. |
| Équipe projet | Respecter la politique, utiliser les sources autorisées et signaler toute dépendance suspecte. |

Toute décision exceptionnelle doit être documentée et justifiée.

## 4. Procédure de validation

Chaque dépendance doit suivre les étapes suivantes :

1. Identification du paquet, de sa version et de sa source.
2. Téléchargement de l'archive sans exécuter son code.
3. Analyse statique par Supplychain-Guard.
4. Vérification des vulnérabilités connues à l'aide de pip-audit.
5. Vérification de l'origine et de l'intégrité du paquet.
6. Attribution d'une décision : ACCEPT, REVIEW ou REJECT.
7. Enregistrement de la décision dans le journal d'audit.

Aucun paquet classé HIGH ne doit être installé dans l'environnement cible.

## 5. Critères de décision

### 5.1. Acceptation (LOW)

Un paquet peut être accepté lorsque :
- Son score est inférieur à 30.
- Aucun comportement critique n'a été identifié.
- Sa source est autorisée.
- Sa version est explicitement définie.
- Son empreinte SHA-256 est vérifiée lorsque cette mesure est disponible.
- Aucune vulnérabilité non traitée ne compromet son utilisation.

La décision est enregistrée avec les informations du paquet et les résultats de l'analyse.

### 5.2. Revue manuelle (MEDIUM)

Un paquet est placé en revue manuelle lorsque :
- Son score est compris entre 30 et 59.
- Son nom ou ses métadonnées présentent des éléments inhabituels.
- Certains comportements détectés peuvent être légitimes, mais nécessitent une justification.
- Son mainteneur ou son origine ne sont pas suffisamment documentés.

La revue doit examiner :
- Les règles ayant déclenché les alertes.
- Les fichiers concernés.
- La légitimité des comportements détectés.
- La réputation et la provenance du paquet.
- Les vulnérabilités connues.

Le paquet ne peut être accepté qu'après justification documentée et approbation d'une personne autorisée.

### 5.3. Rejet (HIGH)

Un paquet est rejeté lorsque :
- Son score est supérieur ou égal à 60.
- Il présente des comportements d'installation fortement suspects.
- Il correspond à un cas de typosquatting confirmé.
- Sa provenance est interdite ou ne respecte pas les exigences de sécurité.

Un paquet rejeté ne doit pas être installé dans l'environnement cible.

Une nouvelle analyse est nécessaire après toute modification ou nouvelle version du paquet.

## 6. Gestion des vulnérabilités

Les dépendances doivent faire l'objet d'une analyse régulière avec pip-audit.

Les vulnérabilités identifiées doivent être évaluées selon :
- Leur identifiant CVE ou PYSEC.
- La version affectée.
- La sévérité et les conditions d'exploitation.
- La disponibilité d'une version corrigée.
- L'exposition réelle du projet à la vulnérabilité.

Une dépendance présentant une vulnérabilité critique ou exploitable ne doit pas être acceptée sans décision de risque formellement justifiée.

Les mises à jour doivent être suivies afin de réduire l'exposition aux vulnérabilités connues.

## 7. Contrôle de l'origine et de l'intégrité

Les dépendances doivent provenir de sources explicitement autorisées.

Le registre privé du projet constitue la source de référence pour les tests et les démonstrations.

Les mesures suivantes sont recommandées :
- Utilisation d'un registre privé authentifié.
- Versions de dépendances explicitement fixées.
- Vérification des empreintes SHA-256.
- Utilisation de fichiers de verrouillage lorsque cela est possible.
- Installation avec vérification des hashes, notamment via `pip install --require-hashes`, lorsque toutes les dépendances et leurs hashes sont disponibles.

Les sources non autorisées ou inconnues doivent entraîner un rejet ou une revue préalable selon la politique de l'organisation.

## 8. Gestion des exceptions

Une exception peut être accordée uniquement lorsqu'une dépendance est nécessaire au fonctionnement du projet et qu'aucune alternative raisonnable n'est disponible.

Toute exception doit contenir :
- Le nom et la version du paquet.
- La justification de son utilisation.
- Les risques identifiés.
- Les mesures compensatoires.
- La personne ayant autorisé l'exception.
- Une date de réévaluation.

Une exception ne doit jamais permettre l'installation automatique d'un paquet présentant un comportement malveillant confirmé.

## 9. Traçabilité et conservation des preuves

Chaque analyse doit produire des informations permettant de reconstituer la décision.

Le journal d'audit doit contenir, lorsque les informations sont disponibles :
- La date de l'analyse.
- Le nom et la version du paquet.
- L'empreinte SHA-256.
- Le score et le verdict.
- Les règles déclenchées.
- La décision finale : ACCEPT, REVIEW ou REJECT.

Les rapports JSON et Markdown doivent être conservés afin de faciliter les audits, les investigations et les comparaisons entre différentes versions.

## 10. Réévaluation de la politique

Cette politique doit être réévaluée :
- Lorsqu'une nouvelle règle de détection est ajoutée.
- Lorsque les seuils du scoring sont modifiés.
- Lorsqu'une vulnérabilité importante est découverte.
- Lorsqu'une nouvelle source de dépendances est introduite.
- Après un incident ou un contournement détecté.

Les résultats des tests de faux positifs et de vrais positifs doivent également être pris en compte pour améliorer les règles de validation.

## 11. Conclusion

La politique de validation de Supplychain-Guard vise à garantir que les dépendances utilisées dans le projet font l'objet d'un contrôle préalable, proportionné aux risques qu'elles représentent.

En associant analyse statique, vérification des vulnérabilités, contrôle de provenance et traçabilité des décisions, le projet met en place un processus structuré de gestion des risques liés à la chaîne d'approvisionnement logicielle.