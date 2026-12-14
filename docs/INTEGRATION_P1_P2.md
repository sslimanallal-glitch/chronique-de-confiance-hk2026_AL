# Interfaces P1 / P2

Cette version contient une API intégrée pour permettre le démarrage du rendu. Les responsabilités doivent rester séparables si les branches des deux membres sont fusionnées ensuite.

## Répartition fonctionnelle

### P1 — Backend & Security

- reçoit le JSON et valide le contrat strict du batch ;
- calcule la difficulté PoW côté serveur et applique les sept contrôles dans l'ordre officiel ;
- gère les autorisations HTTP et les deux approbations ;
- expose les routes FastAPI et enregistre les refus d'ingestion minimaux.

### P2 — Storage & Cryptography

- `persist_accepted_batch(app, batch, required_pow_difficulty)` : appelé exclusivement après les sept contrôles P1 ; répète le contrôle anti-rejeu sous verrou transactionnel ;
- `get_storage_status(app)` : snapshot MinIO N1/N2/N3 ;
- `run_integrity_check(app)` : vérification à partir du manifeste N2 (N3 en secours) et restauration de N1 depuis la copie froide vérifiée ;
- `get_active_subject_key(conn, master_secret, subject_pseudo, key_ref)` : récupération contrôlée de la DEK active ;
- `audit_append(conn, ...)` : fonction actuelle intégrée qui ajoute un audit chainé. Si P1 conserve son propre audit service, injecter un callback équivalent dans P2 et garder un seul format canonique ;
- `replication_worker(app)` et `integrity_worker(app)` : tâches de fond démarrées par le lifespan.

## Contrat d'appel de la persistance

P1 appelle `persist_accepted_batch` uniquement après les contrôles suivants, dans l'ordre :

1. structure ;
2. PoW sur le `payload_hash` annoncé ;
3. hash réel des logs canoniques ;
4. empreinte de la clé publique autorisée ;
5. signature ECDSA P-256/SHA-256 sur la liste `logs` canonique ;
6. fraîcheur de `created_at` ;
7. anti-rejeu.

La fonction P2 reçoit le batch original validé et la difficulté calculée côté serveur. Elle retourne `batch_id`, `event_count`, `merkle_root`, `custody_hash`, `archive_sha256` et les compteurs de masquage. Une valeur `replication: queued` signifie que les octets sont durablement dans l'outbox PostgreSQL, pas que les trois copies MinIO sont déjà terminées.

## Règles de sécurité partagées

- P2 ne doit jamais accepter un appel d'ingestion non validé par P1.
- P1 ne doit jamais persister le batch original ou le corps rejeté en clair.
- Les approbations et le Bearer jury token sont contrôlés par la route P1 avant l'appel au crypto-effacement P2.
- P2 ne réactive jamais une DEK détruite. Une réapparition du même sujet entraîne une nouvelle génération `key_ref` ; les archives liées à l'ancien `key_ref` restent indéchiffrables.
- Une seule implémentation de chaîne d'audit doit être utilisée après intégration, avec un ordre transactionnel cohérent.

## Fusion Git proposée

- `main` : version intégrée et testée ;
- `feature/backend-security` : changements P1 ;
- `feature/storage-cryptography` : changements P2 ;
- fusionner les changements dans une branche d'intégration, résoudre `main.py` et vérifier les migrations, puis fusionner sur `main` après les tests du KIT.

Le code de cette archive est une base d'intégration et ne remplace pas la revue du code P1 réel du coéquipier.
