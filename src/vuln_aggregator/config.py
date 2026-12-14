from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import os


@dataclass(frozen=True)
class Settings:
    database_path: Path = Path("data/vulns.db")
    raw_root: Path = Path("raw")
    request_timeout: float = 30.0
    max_retries: int = 3
    github_token: str | None = None
    nvd_api_key: str | None = None
    cnnvd_xml_path: Path | None = None

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_path=Path(os.getenv("VULN_DB", "data/vulns.db")),
            raw_root=Path(os.getenv("VULN_RAW_ROOT", "raw")),
            request_timeout=float(os.getenv("VULN_REQUEST_TIMEOUT", "30")),
            max_retries=int(os.getenv("VULN_MAX_RETRIES", "3")),
            github_token=os.getenv("GITHUB_TOKEN"),
            nvd_api_key=os.getenv("NVD_API_KEY"),
            cnnvd_xml_path=Path(os.environ["CNNVD_XML_PATH"]) if os.getenv("CNNVD_XML_PATH") else None,
        )

