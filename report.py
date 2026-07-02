import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Tuple

REPORT_DIR = Path("reports")
JSON_DIR = REPORT_DIR / "json"
TXT_DIR = REPORT_DIR / "txt"
JSON_DIR.mkdir(parents=True, exist_ok=True)
TXT_DIR.mkdir(parents=True, exist_ok=True)


def _sanitize_filename(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", value.strip())
    return cleaned or "report"


def save_report(module: str, target: str, data: Dict[str, Any]) -> Tuple[Path, Path]:
    """Save a JSON and TXT report for a completed scan.

    Args:
        module: Name of the module generating the report.
        target: Target identifier, such as an IP, domain, or host.
        data: Structured data to serialize into the report.

    Returns:
        A tuple containing the JSON and TXT report paths.
    """

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_module = _sanitize_filename(module.lower().replace(" ", "_"))
    safe_target = _sanitize_filename(target)
    filename = f"{safe_module}_{safe_target}_{timestamp}"

    json_path = JSON_DIR / f"{filename}.json"
    txt_path = TXT_DIR / f"{filename}.txt"

    json_path.parent.mkdir(parents=True, exist_ok=True)
    txt_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        with json_path.open("w", encoding="utf-8") as json_file:
            json.dump(data, json_file, ensure_ascii=False, indent=2, default=str)
    except OSError as exc:
        raise RuntimeError(f"Unable to write JSON report: {exc}") from exc

    try:
        with txt_path.open("w", encoding="utf-8") as txt_file:
            txt_file.write(f"{module} Report\n")
            txt_file.write(f"Target: {target}\n")
            txt_file.write(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            txt_file.write("\n")

            def _render(value: Any, indent: int = 0) -> None:
                prefix = "  " * indent
                if isinstance(value, dict):
                    for key, item in value.items():
                        txt_file.write(f"{prefix}{key}:\n")
                        _render(item, indent + 1)
                elif isinstance(value, list):
                    if not value:
                        txt_file.write(f"{prefix}- []\n")
                        return
                    for item in value:
                        if isinstance(item, (dict, list)):
                            txt_file.write(f"{prefix}-\n")
                            _render(item, indent + 1)
                        else:
                            txt_file.write(f"{prefix}- {item}\n")
                else:
                    txt_file.write(f"{prefix}{value}\n")

            _render(data)
    except OSError as exc:
        raise RuntimeError(f"Unable to write TXT report: {exc}") from exc

    return json_path, txt_path
