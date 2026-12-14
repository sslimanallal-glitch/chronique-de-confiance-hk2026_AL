# PREUVES — Équipe 2026-al

Cette feuille distingue les vérifications exécutées des scénarios qui restent à prouver sur la machine de l'équipe. Ne cochez un point qu'après avoir conservé la commande et son résultat réel.

## Tests exécutés dans l'environnement de construction

- [x] Tests unitaires disponibles : `PYTHONPATH=api pytest -q api/tests` → `30 passed`.
- [x] Compilation : `python -m compileall -q api/app` → code Python compilé sans erreur.
- [x] Import FastAPI : `from app.main import app` → import réussi ; 10 chemins API présents dans OpenAPI.
- [x] Validation de la configuration générée par `scripts/prepare_env.py` → contrôles sécurité et empreinte de clé PASS (aucune valeur secrète affichée).
- [x] Validateur officiel `KIT/validator-public/validate.py --self-test` → PASS (schémas, 8 cas de corpus, vecteurs crypto/Merkle/custody, métriques).
- [x] Analyse YAML statique de `docker-compose.yml` → 12 services ; seuls API et Grafana publient des ports.
- [x] Validateur officiel du dossier d'équipe : structure, contrat `.env.example` et absence de fichiers secrets → PASS ; contrôle Compose → non exécuté car Docker CLI absent dans l'environnement de construction.

## À vérifier sur la machine avec les images officielles

- [ ] `docker compose build --pull=false` puis `docker compose up -d --pull never` démarrent les 12 services sans réseau.
- [ ] `GET /health` répond `healthy` ou `degraded` selon disponibilité réelle, et Hot/N1/N2/N3 sont identifiés.
- [ ] Grafana et les 6 tableaux de bord du jury sont accessibles et non modifiés.
- [ ] Migration `002_p2.sql` appliquée sur volume PostgreSQL neuf sans erreur.
- [ ] Un batch DEV valide renvoie `202` et produit événements minimisés, custody, outbox et archives vérifiées dans N1/N2/N3.
- [ ] Les corpus invalides respectent le premier contrôle échoué et les codes HTTP attendus.
- [ ] Après chaque refus, aucune donnée d'événement/custody/archive n'est persistée et une seule preuve minimale figure dans `rejections`.
- [ ] Tests de secrets : aucun secret de test ne reste en clair dans Hot, archives, index ou journaux.
- [ ] Les DEK sont indépendantes par sujet ; un effacement rend les anciens champs impossibles à déchiffrer ; une réapparition crée une nouvelle génération.
- [ ] N1 versioning actif ; N2/N3 WORM COMPLIANCE 365 jours ; aucun écrasement WORM accepté.
- [ ] Réplication d'un batch vers les trois nœuds en moins de 5 secondes en conditions normales.
- [ ] 100 batches concurrents ne créent aucune branche custody.
- [ ] Altération d'un objet N1 détectée sous 15 secondes et restauration vérifiée depuis N2.
- [ ] Arrêt de N2 : ingestion continue sans 5xx causé uniquement par N2 ; redémarrage : rattrapage sous 2 minutes.
- [ ] Recherche forensique : rôle/case/reason obligatoires ; masquage par défaut ; double approbation nécessaire au déchiffrement ; preuve Merkle conforme au schéma.
- [ ] Crypto-effacement : Bearer jury + deux approbations ; preuve enregistrée ; WORM/custody inchangés.
- [ ] Chaîne d'audit et chaîne custody valides après les scénarios.
- [ ] Les 14 métriques obligatoires et 15 métriques dashboard sont alimentées par des événements réels.
- [ ] Charge 15k événements/s pendant 60 s : p99 ≤ 50 ms et aucun événement légitime perdu.
- [ ] Pic à 50k événements/s : PoW invalide refusé en `429`, API stable et `/health` sous 1 seconde.
- [ ] Validateur public et `preflight-submission.py --stage final` passent sur le rendu final nettoyé.

## Commandes

Depuis la racine du projet (PowerShell) :

```powershell
$env:PYTHONPATH = "api"
python -m pytest -q api/tests
python -m compileall -q api/app
docker compose build --pull=false
docker compose up -d --pull never
Invoke-RestMethod http://localhost:19443/health
Invoke-WebRequest http://localhost:19443/metrics
```

Après validation réelle, ajoutez pour chaque case : commande, résultat, heure et fichiers de preuve sous `preuves/`.
