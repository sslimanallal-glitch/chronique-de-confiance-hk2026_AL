# PROJECT_STATE — HK2026 / 2026-al

Dernière mise à jour : 2026-12-14

## État livré

- Copie de travail issue du socle officiel via `creer-equipe.py --team 2026-al`.
- API intégrée P1 + P2 avec les 8 routes métier définies par le sujet, plus `/health` et `/metrics`.
- Validation de batch avec les sept contrôles dans l'ordre officiel.
- Package P2 : privacy, cryptographie par sujet, archives/manifeste, persistance transactionnelle, outbox, réplication, intégrité/restauration, audit et état stockage.
- Configuration de sécurité vérifiée au démarrage : secrets non par défaut, clé publique/fingerprint cohérente, paramètres minimums WORM et intervalle d'intégrité.
- Migration `002_p2.sql` ; migration officielle `001_socle.sql` conservée.
- Tests unitaires de hklib et P2 ajoutés.
- Documentation : README, preuves, architecture, interfaces P1/P2.

## Vérifications réellement exécutées dans l'environnement de construction

- `PYTHONPATH=api pytest -q api/tests` : 30 passed.
- `python -m compileall -q api/app` : succès.
- `from app.main import app` : import réussi ; 10 chemins API dans OpenAPI.
- Validateur officiel `--self-test` : PASS pour les 5 schémas, 8 batches du corpus, vecteurs canonicalisation/PoW/Merkle/custody et contrats 14 + 15 métriques.
- Analyse YAML de Compose : 12 services, seuls API et Grafana exposent des ports.
- Validateur du rendu : structure, variables `.env.example` et absence de fichiers secrets PASS ; test Docker Compose non exécuté, car la commande `docker` n'est pas installée dans l'environnement de construction.

## Non vérifié ici

- Docker Compose et les 12 services (Docker indisponible dans l'environnement de construction).
- Exécution réelle des migrations sur TimescaleDB.
- Object Lock COMPLIANCE et versioning sur MinIO réel.
- Exécution de `002_p2.sql` sur TimescaleDB réel.
- Tests de bout en bout avec le générateur et le corpus officiel.
- Tests de corruption/restauration, résilience réelle et resynchronisation.
- Benchmark 15k/50k événements/s, p99 et limites mémoire.
- Validation finale de soumission sur machine jury.

## Risques / prochaines actions

1. Exécuter `docker compose build --pull=false` puis `docker compose up -d --pull never` sur la machine locale avec les images du kit.
2. Vérifier `GET /health`, le statut MinIO et la migration `002_p2.sql`.
3. Envoyer un batch valide du générateur DEV, vérifier DB et trois MinIO.
4. Jouer les corpus invalides dans l'ordre, puis les scénarios WORM/corruption/N2 down/crypto-effacement.
5. Exécuter le validateur public et le préflight final, conserver les preuves réelles.
6. Faire une revue croisée P1/P2 avec le vrai code du coéquipier avant la remise.

## Règle d'honnêteté

Aucune case d'épreuve non exécutée n'est cochée et aucun objectif de performance n'est présenté comme atteint sans mesure reproductible.
