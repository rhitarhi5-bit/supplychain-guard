# Tests de faux positifs

## 1. Méthode

- Téléchargement de 5 sdist de paquets légitimes depuis pypi.org, par HTTP direct (`scanner/fetch.py`), sans exécuter `pip` ni aucun code des paquets.
- Scan de chaque archive avec le scanner (analyse statique `ast`, le code analysé n'est jamais exécuté).
- Scan de la sdist piégée `reqeusts` comme témoin positif.
- Mesure réalisée deux fois : avant et après calibrage du scoring.

## 2. Avant calibrage (scoring brut)

| Paquet | Version | Score | Verdict | Findings |
|---|---|---|---|---|
| click | 8.5.1 | 100 | HIGH | 57 |
| flask | 3.1.3 | 100 | HIGH | 39 |
| requests | 2.34.2 | 100 | HIGH | 66 |
| six | 1.17.0 | 90 | HIGH | 3 |
| urllib3 | 2.8.1 | 100 | HIGH | 84 |

**Taux de faux rejets : 5/5 (100 %).** Le scanner brut était inutilisable : il traitait le code applicatif et les tests comme du code d'installation.

## 3. Calibrage appliqué

1. Findings situés dans des fichiers de test ou de documentation (`tests/`, `docs/`, `examples/`, `test_*.py`, `conftest.py`) : gravité abaissée à « low ».
2. Findings hors `setup.py`, `setup.cfg` et `pyproject.toml` : poids multiplié par 0,25, car ce code s'exécute à l'import et non à l'installation.
3. Plafond de 3 occurrences par règle et par catégorie (installation ou applicatif).
4. Plafond du code applicatif à 45 points : il ne peut pas, à lui seul, provoquer un rejet automatique (seuil HIGH = 60).
5. SC-006 (`.pth` exécutable) et SC-009 (typosquatting) gardent leur plein poids partout.

Seuils : LOW < 30, MEDIUM de 30 à 59, HIGH ≥ 60.

## 4. Après calibrage

| Paquet | Version | Score | Verdict | Règles déclenchées (nombre de findings) | Commentaire |
|---|---|---|---|---|---|
| click | 8.5.1 | 38 | MEDIUM | SC-005 (35), SC-007 (11), SC-001 (10), SC-003 (1) | Accès à l'environnement, au terminal et aux fichiers : normal pour une bibliothèque de ligne de commande. Revue manuelle déclenchée. |
| flask | 3.1.3 | 35 | MEDIUM | SC-005 (28), SC-004 (7), SC-003 (4) | Lecture de configuration par variables d'environnement, chargement dynamique de modules : normal. Revue manuelle déclenchée. |
| requests | 2.34.2 | 24 | LOW | SC-003 (41), SC-005 (21), SC-007 (3), SC-004 (1) | Bibliothèque réseau : les imports `socket`/`urllib` sont son rôle. |
| six | 1.17.0 | 17 | LOW | SC-004 (3) | `exec` et `__import__` utilisés pour la compatibilité entre versions de Python. |
| urllib3 | 2.8.1 | 20 | LOW | SC-003 (71), SC-005 (8), SC-007 (2), SC-004 (2), SC-001 (1) | Bibliothèque réseau. |
| reqeusts (piégé) | 1.0.0 | 76 | HIGH | SC-002, SC-007, SC-008, SC-009 | Vrai positif : `cmdclass` à l'installation, écriture de fichier, métadonnées pauvres, nom proche de `requests`. |

Les nombres de findings entre parenthèses sont ceux relevés avant calibrage. Le calibrage modifie le poids de chaque finding, pas leur nombre.

## 5. Résultats

| Indicateur | Avant | Après |
|---|---|---|
| Faux rejets automatiques (HIGH sur paquet légitime) | 5/5 (100 %) | 0/5 (0 %) |
| Faux déclenchements de revue manuelle (MEDIUM) | 0/5 | 2/5 (40 %) |
| Paquet piégé détecté (HIGH) | Oui | Oui |

Aucun paquet légitime n'est rejeté à tort. Les deux MEDIUM aboutissent à une revue manuelle, ce qui est cohérent avec la politique de validation (MEDIUM = revue, HIGH = rejet).

## 6. Limites

- **Échantillon réduit** : 5 paquets ne permettent pas de généraliser le taux de faux positifs.
- **Risque de sur-ajustement** : le calibrage a été fait sur les mêmes paquets que la mesure. Un test honnête demande des paquets non vus (par exemple `idna`, `certifi`, `markupsafe`).
- **Intention invisible** : l'analyse statique ne distingue pas un `exec` légitime (cas de `six`) d'un `exec` malveillant.
- **Bibliothèques réseau** : SC-003 se déclenche par nature sur `requests` et `urllib3`.
- **Angle mort du plafond applicatif** : un paquet qui cache sa charge dans `__init__.py` (exécution à l'import) ne serait jamais rejeté automatiquement par le score seul, seulement envoyé en revue manuelle. Ce choix de gouvernance réduit les faux rejets mais augmente le risque de faux négatifs.
- **Heuristique sur les noms de fichiers** : un attaquant peut nommer son fichier `test_xxx.py` pour abaisser la gravité de ses findings.

## 7. Recommandations

1. Étendre le jeu de test à 15 ou 20 paquets légitimes variés, dont des paquets non utilisés pour le calibrage.
2. Ajouter une liste d'autorisation (allowlist) de paquets validés manuellement, indexée par version et SHA-256, pour supprimer les revues répétées.
3. Compléter le scanner statique par une analyse dynamique en bac à sable (hors périmètre de ce projet).