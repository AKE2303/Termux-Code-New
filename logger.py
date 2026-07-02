import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

LOG_DIR = Path("logs")
LOG_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOG_DIR / f"{datetime.now().strftime('%Y-%m-%d')}.log"

logger = logging.getLogger("ake_security_toolkit")
logger.setLevel(logging.INFO)

if not logger.handlers:
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)


def log_event(module: str, target: str, result: str, error: Optional[str] = None) -> None:
    """Write a structured event record to the application log."""

    message = f"Module={module} | Target={target} | Result={result}"
    if error:
        message += f" | Error={error}"
    logger.info(message)
