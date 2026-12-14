# Architecture technique

## Flux d'ingestion

```text
Client générateur
   │ POST /ingest/batch
   ▼
P1 — structure → PoW → hash → fingerprint → signature → fraîcheur → anti-rejeu
   │ batch validé
   ▼
P2 — HMAC/pseudonymisation + redaction + AES-GCM par sujet
   │ transaction PostgreSQL unique
   ├── events (hot, 24 h)
   ├── archive_event_index (pseudonymisé, rétention archive)
   ├── custody (maillon séquentiel)
   └── archive_outbox (objet + manifeste chiffrés)
            │
            ▼ worker asynchrone
       N1 / N2 / N3 (MinIO)
            │ read-after-write SHA-256
            ▼
   vérificateur d'intégrité périodique
      ├── manifeste N2 ancré en custody (N3 en secours)
      ├── audit + integrity_incidents
      └── restauration depuis la copie froide vérifiée → nouvelle version N1
```

## Responsabilités

| Module | Responsabilité |
|---|---|
| `api/app/main.py` | API FastAPI, P1 validation/authentification, intégration P2, endpoints et métriques |
| `api/app/p2/privacy.py` | minimisation, pseudonymes HMAC, masquage des secrets |
| `api/app/p2/crypto.py` | DEK AES-GCM par sujet, enveloppement KEK, cycle de vie et déchiffrement |
| `api/app/p2/archive.py` | archive canonique et manifeste SHA-256/Merkle |
| `api/app/p2/services.py` | transaction d'acceptation, événements, custody et outbox |
| `api/app/p2/replication.py` | worker outbox, réplication, vérification après écriture et reprise |
| `api/app/p2/integrity.py` | vérification indépendante, incidents, réparation et validité des chaînes |
| `api/app/p2/audit.py` | chaîne d'audit append-only et vérification |
| `api/app/p2/storage_status.py` | état réel des buckets / objets / versions / WORM |
| `db/migrations/002_p2.sql` | outbox, index pseudonymisé, références de clés, preuves d'effacement |

## Décisions d'intégrité

- `custody.previous_hash` est unique et les ajouts sont sérialisés par `pg_advisory_xact_lock`.
- Le manifeste de chaque archive est répliqué avec l'objet, puis lu et vérifié comme les octets de l'objet.
- N2/N3 ne sont jamais remplacés par une version divergente par le worker : un conflit d'empreinte produit une erreur et une nouvelle tentative, pas un contournement WORM.
- Les données d'outbox ne sont effacées qu'après la confirmation des trois copies et de leurs manifestes.
- L'intégrité compare N1 à une référence froide N2 en priorité, puis N3 si nécessaire. Les hashes du manifeste et de l'objet sont ancrés dans les métadonnées `custody` enregistrées après lecture-vérification.
- Une indisponibilité simultanée des deux références froides est un état différé, jamais une preuve que N1 est intègre.

## Points à mesurer

La transaction d'acceptation sérialise actuellement la tête custody. La taille des lots, le débit, la pression CPU, la latence p99, le temps de réplication et les performances du vérificateur doivent être mesurés sur les limites 4 vCPU / 6 Gio. Aucun résultat de benchmark n'est revendiqué par cette archive.
