from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database_url_ro: str
    database_url_rw: str
    clips_dir: Path
    ollama_base_url: str
    vlm_model: str
    vlm_api_key: str
    log_level: str
    pool_min_size: int = 1
    pool_max_size: int = 5

    @classmethod
    def from_env(cls) -> "Settings":
        repo_root = Path(__file__).resolve().parents[2]
        ro_url = os.getenv("DATABASE_URL_RO", "").strip()
        rw_url = os.getenv("DATABASE_URL_RW", "").strip()
        if not ro_url or not rw_url:
            raise RuntimeError("DATABASE_URL_RO and DATABASE_URL_RW must be set in the environment.")
        return cls(
            database_url_ro=ro_url,
            database_url_rw=rw_url,
            clips_dir=Path(os.getenv("VISION_CLIPS_DIR", repo_root / "data" / "clips")).resolve(),
            ollama_base_url=os.getenv("OLLAMA_OPENAI_BASE_URL", "http://127.0.0.1:11434/v1").rstrip("/"),
            vlm_model=os.getenv("VISION_VLM_MODEL", "qwen2.5vl:7b"),
            vlm_api_key=os.getenv("VISION_VLM_API_KEY", "ollama"),
            log_level=os.getenv("VISION_LOG_LEVEL", "WARNING"),
        )