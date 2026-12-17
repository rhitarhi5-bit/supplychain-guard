# Rapport de scan : reqeusts 1.0.0

- **Verdict : HIGH** (score 76/100)
- **Recommandation** : REJETER : ne pas installer ce paquet.
- SHA-256 : `d5a6a59aaab90ba452c2dc9b852cec3a383541cef7c9ff56185a6b415eab125e`
- Date : 2026-12-17T22:21:45.324942+00:00
- Nombre de findings : 4

## Éléments suspects

| Règle | Gravité | Fichier | Ligne | Explication |
|---|---|---|---|---|
| SC-002 | high | `reqeusts-1.0.0/setup.py` | 20 | cmdclass redéfinit une commande d'installation : du code arbitraire peut s'exécuter lors de pip install |
| SC-007 | medium | `reqeusts-1.0.0/setup.py` | 11 | Écriture d'un fichier dont le chemin est absolu, calculé ou hors du paquet |
| SC-008 | low | `reqeusts-1.0.0/setup.py` | 0 | Métadonnées pauvres, champs absents : author, url, description, license |
| SC-009 | high | `(nom du paquet)` | 0 | Nom très proche du paquet populaire 'requests' (distance d'édition, distance 1) : typosquatting possible |

## Extraits de code

**SC-002**, `reqeusts-1.0.0/setup.py` ligne 20 :
```python
cmdclass={"install": PostInstall},
```

**SC-007**, `reqeusts-1.0.0/setup.py` ligne 11 :
```python
with open(proof, "w") as f:
```

**SC-009**, `(nom du paquet)` ligne 0 :
```python
reqeusts
```

