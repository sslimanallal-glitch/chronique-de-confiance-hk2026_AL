# P2_IMPLEMENTATION — Storage & Cryptography

La responsabilité P2 est implémentée dans `api/app/p2/` et `db/migrations/002_p2.sql`.

| Fonction | Implémentation |
|---|---|
| Minimisation / pseudonymes | `privacy.py` |
| Détection et masquage des secrets | `privacy.py` |
| DEK AES-GCM par sujet et KEK | `crypto.py` |
| Archive canonique et manifeste | `archive.py` |
| Transaction Hot + custody + outbox | `services.py` |
| Réplication N1/N2/N3 et retries | `replication.py` |
| Audit chainé | `audit.py` |
| Vérification, incidents et restauration | `integrity.py` |
| État réel des nœuds | `storage_status.py` |

Les fonctions qui dépendent de MinIO/PostgreSQL sont intégrées à l'application mais n'ont pas été testées contre des services réels dans l'environnement de génération. Les tests unitaires purs passent ; voir `PREUVES.md` et `PROJECT_STATE.md`.
