#!/usr/bin/env python3
"""Create a private local .env from .env.example without overwriting secrets."""
from __future__ import annotations

import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / ".env.example"
TARGET = ROOT / ".env"
SECRET_KEYS = {
    "HK_GRAFANA_ADMIN_PASSWORD",
    "HK_JURY_TOKEN",
    "HK_APPROVAL_A",
    "HK_APPROVAL_B",
    "HK_HMAC_KEY",
    "HK_MASTER_KEY",
    "HK_DB_PASSWORD",
    "HK_MINIO_ROOT_PASSWORD",
}


def main() -> int:
    if TARGET.exists():
        print("Refus : .env existe déjà. Sauvegardez-le ou supprimez-le explicitement avant de le recréer.", file=sys.stderr)
        return 2
    if not SOURCE.is_file():
        print("Erreur : .env.example introuvable.", file=sys.stderr)
        return 2

    lines: list[str] = []
    found: set[str] = set()
    for line in SOURCE.read_text(encoding="utf-8").splitlines():
        if not line or line.lstrip().startswith("#") or "=" not in line:
            lines.append(line)
            continue
        key, value = line.split("=", 1)
        if key in SECRET_KEYS:
            if value.startswith("change-me") or not value:
                value = secrets.token_urlsafe(48)
            found.add(key)
        lines.append(f"{key}={value}")

    missing = SECRET_KEYS - found
    if missing:
        print(f"Erreur : variables secrètes absentes de .env.example : {', '.join(sorted(missing))}", file=sys.stderr)
        return 2

    TARGET.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    try:
        TARGET.chmod(0o600)
    except OSError:
        pass  # Windows ACLs, rather than POSIX mode bits, control access there.
    print(".env créé avec des secrets aléatoires. Ne le partagez pas et ne le commitez jamais.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
