# Chronique de confiance — Équipe 2026-al

Implémentation candidate HK 2026 construite sur le socle officiel fourni par l'organisation. Le projet conserve la séparation logique **P1 (Backend & Security)** / **P2 (Storage & Cryptography)** tout en livrant une API intégrée pour les scénarios du sujet.

> **État de validation :** les tests unitaires disponibles et la compilation Python passent dans l'environnement de construction. Les scénarios réels Docker, TimescaleDB, MinIO/WORM, charge et validation jury doivent encore être exécutés sur la machine de l'équipe. Ne présentez pas ces scénarios comme validés avant de les avoir lancés.

## 1. Prérequis

- Docker Engine avec Docker Compose v2 ;
- images hors-ligne fournies par l'organisation, chargées avant de couper le réseau ;
- Python 3.12 pour les tests locaux (les wheels applicatives fournies sont prévues pour Python 3.12 / Linux x86_64) ;
- 4 vCPU et 6 Gio de RAM disponibles au maximum, conformément au règlement.

Les images Docker elles-mêmes ne sont pas incluses dans ce dossier. Elles doivent être obtenues par le canal officiel de l'organisation et préchargées localement. Le build et le démarrage du rendu n'effectuent aucun téléchargement (`--pull=false` / `--pull never`).

## 2. Préparer les variables locales

Le fichier `.env` ne doit jamais être partagé ni commité. À la première extraction :

```powershell
python scripts/prepare_env.py
```

Le script crée `.env` à partir de `.env.example` et génère localement des secrets aléatoires pour le jury, les approbations, HMAC, chiffrement maître, base de données, MinIO et Grafana. Il refuse d'écraser un `.env` déjà présent.

La clé publique DEV et son empreinte dans `.env.example` servent uniquement aux essais locaux. Le jury fournit sa propre clé publique et ses propres variables `HK_*`; le code lit les variables à l'exécution.

## 3. Démarrer / arrêter

Depuis la racine du dossier :

```powershell
docker compose build --pull=false
docker compose up -d --pull never
docker compose ps
```

Adresses par défaut :

- API : `http://localhost:19443`
- Santé : `http://localhost:19443/health`
- Métriques : `http://localhost:19443/metrics`
- Grafana : `http://localhost:19300`

Arrêt sans suppression des données :

```powershell
docker compose down
```

Réinitialisation complète (supprime les volumes et toutes les données locales) :

```powershell
docker compose down -v
```

Ne lancez la réinitialisation qu'après avoir sauvegardé ce qui doit être conservé. Les migrations SQL sont appliquées automatiquement au premier démarrage sur un volume PostgreSQL vide. Après une modification des migrations, il faut repartir d'un volume vide en environnement de développement.

## 4. Tests locaux

Les tests applicatifs n'ont pas besoin de Docker ni de réseau. Dans l'environnement de construction, 30 tests unitaires passent. Avec Python 3.12 et `pytest` déjà disponible :

```powershell
$env:PYTHONPATH = "api"
python -m pytest -q api/tests
python -m compileall -q api/app
```

Pour installer les dépendances de l'API sans réseau dans un environnement compatible avec les wheels fournies :

```powershell
python -m pip install --no-index --find-links vendor/wheels -r api/requirements.txt
```

`pytest` est un outil de développement et n'est pas une dépendance runtime de l'API ; il n'est donc pas installé dans l'image du concours.

## 5. API implémentée

| Méthode | Route | Fonction |
|---|---|---|
| GET | `/health` | État de l'API, PostgreSQL et des trois nœuds MinIO |
| GET | `/metrics` | Métriques Prometheus |
| POST | `/ingest/batch` | Validation séquentielle du batch puis persistance durable |
| GET | `/storage/status` | État de N1/N2/N3 selon le contrat officiel |
| GET | `/integrity/status` | État des incidents et validité des chaînes |
| POST | `/integrity/verify` | Vérification manuelle avec Bearer jury token |
| GET | `/forensics/search` | Recherche investigateur avec dossier, justification et preuve Merkle |
| POST | `/privacy/erase/{subject_id}` | Crypto-effacement avec Bearer + deux approbations |
| GET | `/privacy/status/{subject_id}` | Statut pseudonymisé de la clé et de l'effacement |
| GET | `/audit/access` | Journal d'audit paginé, rôle investigator requis |

## 6. Architecture

1. P1 valide le schéma, le PoW annoncé, le hash réel, l'empreinte de la clé, la signature ECDSA P-256 et la fraîcheur temporelle, dans cet ordre.
2. Le contrôle anti-rejeu est répété sous verrou transactionnel avant toute écriture acceptée.
3. P2 nettoie les événements, pseudonymise les identifiants avec HMAC, masque les secrets et chiffre les champs personnels avec une DEK AES-GCM par sujet.
4. Une transaction PostgreSQL écrit les lignes Hot minimisées, la chaîne custody, un index de recherche pseudonymisé et une outbox durable contenant l'archive chiffrée et son manifeste.
5. Un worker réplique l'archive et le manifeste vers N1, N2 et N3 ; chaque copie est relue et son SHA-256 recalculé avant d'être déclarée réussie.
6. N1 utilise le versioning ; N2 et N3 conservent Object Lock COMPLIANCE configuré par le service officiel `storage-init`.
7. Le vérificateur périodique compare N1 à une référence froide indépendante : manifeste N2 en priorité, N3 en secours si N2 est indisponible. Le SHA-256 du manifeste et de l'objet est également ancré dans les métadonnées de custody. Si N1 diffère, il est restauré depuis la copie froide vérifiée.
8. Les accès forensiques, refus, déchiffrements, effacements, incidents et restaurations sont enregistrés dans un audit chainé.
9. Au démarrage, l'API refuse les secrets par défaut, les clés HMAC/maître trop courtes, une clé publique/fingerprint incohérente, une rétention WORM inférieure à 365 jours ou un intervalle d'intégrité supérieur à 10 secondes.

Voir [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) et [`docs/INTEGRATION_P1_P2.md`](docs/INTEGRATION_P1_P2.md).

## 7. Vie privée et cryptographie

- `src_ip`, `dst_ip`, `subject_id` et `actor` ne sont pas stockés en clair dans les tables Hot ou l'index d'archive : ils deviennent des pseudonymes HMAC-SHA-256.
- Les secrets reconnus dans `free_text` (Bearer tokens, mots de passe, cookies, clés API et blocs de clés privées courants) sont remplacés avant persistance par `[SECRET:kind]`.
- Les champs personnels nécessaires à l'investigation sont chiffrés dans l'archive avec AES-256-GCM et une DEK propre au sujet ; la DEK est enveloppée avec la KEK dérivée de `HK_MASTER_KEY`.
- Le crypto-effacement supprime la DEK enveloppée de la base et conserve une preuve pseudonymisée. Les objets WORM et les hashes historiques ne sont pas modifiés.
- Si un sujet effacé réapparaît, une nouvelle génération de DEK est créée. L'ancienne clé n'est jamais réactivée ; les anciennes archives restent indéchiffrables.
- L'API forensique renvoie par défaut le contenu masqué. Le déchiffrement exige simultanément les deux approbations. La recherche est limitée à une page de 100 éléments maximum par contrat d'usage ; l'endpoint actuel renvoie un élément de preuve par requête et plafonne les offsets.

Les regex de masquage ne constituent pas un détecteur universel de secrets. Le champ `free_text` peut également contenir des informations sensibles non reconnues par les motifs connus ; ce point est une limite à tester avec le corpus du jury.

## 8. Choix techniques

- **Outbox transactionnelle :** l'acceptation durable n'attend pas la disponibilité de N2/N3. Les événements, custody et éléments d'archive à répliquer sont enregistrés dans une même transaction PostgreSQL ; les workers réessaient ensuite.
- **Verrou advisory pour la custody :** un lot est ajouté à la tête de chaîne à la fois afin d'éviter les branches concurrentes. Cela favorise l'intégrité, mais peut limiter le débit sous forte concurrence ; une mesure de charge est indispensable.
- **Sérialisation canonique et manifestes :** l'enveloppe JSON est sérialisée canoniquement ; les nonces AES-GCM restent aléatoires. Le hash de l'objet est calculé sur les octets exacts écrits. Le manifeste contient les références Merkle et le hash archive ; la vérification ne prend jamais N1 comme sa propre référence.

## 9. Dépendances et assistance

L'API utilise les dépendances épinglées dans `api/requirements.txt` et les wheels fournies dans `vendor/wheels/` : FastAPI, Uvicorn, psycopg / psycopg-pool, MinIO, cryptography et prometheus-client. Aucune dépendance runtime ne doit être téléchargée au démarrage.

Le socle Docker Compose, les contrats, les migrations initiales, `hklib.py`, `init_storage.py` et les vecteurs de test sont issus du KIT officiel. Une assistance IA (ChatGPT / OpenAI) a été utilisée pour analyser le KIT, proposer et produire des changements de code, tests et documentation. L'équipe reste responsable de la revue, de l'exécution, de la conformité et de chaque ligne remise. Les changements sont identifiés dans `api/app/main.py`, `api/app/p2/` et `db/migrations/002_p2.sql`.

## 10. Limites et statut de validation

Les 30 tests unitaires locaux, la compilation Python, l'auto-test du validateur public et l'analyse YAML statique de Compose sont vérifiés. Les points suivants ne sont pas validés dans l'environnement qui a produit cette archive :

- build et démarrage des 12 services Docker sur la machine de concours ;
- exécution réelle de `002_p2.sql` dans TimescaleDB ;
- Object Lock COMPLIANCE, versioning et réplication réelle MinIO ;
- tests de panne N2/N1, corruption d'objet, restauration et resynchronisation ;
- validation complète du générateur officiel, corpus adverse et validateur jury ;
- tests de charge 15k / 50k événements par seconde et p99 de 50 ms.

Ces vérifications doivent être exécutées avant la remise finale. Voir [`PREUVES.md`](PREUVES.md).
