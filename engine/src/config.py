"""Configuration — lue depuis .env (BNF-06 : aucun secret dans le code)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(REPO_ROOT / ".env")


@dataclass(frozen=True)
class Config:
    loki_url: str
    db_path: Path
    sigma_dir: Path
    hunts_dir: Path
    enrich_min_score: int
    notify_min_score: int

    @classmethod
    def load(cls) -> Config:
        return cls(
            loki_url=os.getenv("LOKI_URL", "http://10.10.10.10:3100"),
            db_path=REPO_ROOT / os.getenv("ENGINE_DB_PATH", "engine/state/hunting.db"),
            sigma_dir=REPO_ROOT / "engine" / "sigma",
            hunts_dir=REPO_ROOT / "engine" / "hunts",
            enrich_min_score=int(os.getenv("ENRICH_MIN_SCORE", "40")),
            notify_min_score=int(os.getenv("NOTIFY_MIN_SCORE", "70")),
        )
