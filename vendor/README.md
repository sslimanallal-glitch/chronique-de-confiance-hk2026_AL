# Dépendances hors ligne

Les fichiers `wheels/` sont le dépôt local de dépendances Python préchargées fourni avec le socle HK 2026. L'image API installe uniquement les dépendances listées dans `api/requirements.txt` via `pip --no-index`; aucun accès réseau ni téléchargement n'est requis au build.

Compatibilité attendue : Python 3.12, Linux x86_64, conformément au Dockerfile fourni. Ne supprimez pas les wheels et n'ajoutez pas de dépendance runtime sans vérifier qu'une wheel compatible est disponible dans ce dossier.
