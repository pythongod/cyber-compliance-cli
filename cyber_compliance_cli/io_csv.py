from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any, Dict, List

from .assessment_schema import ALLOWED_FRAMEWORKS, ALLOWED_STATUS
from .mcp_client import SUPPORTED_FRAMEWORKS, load_assessment, save_assessment
from .safe_io import atomic_write_text, csv_neutralize, csv_unescape


class CsvImportError(ValueError):
    """Raised when CSV import input is invalid."""


def _normalize_header(name: Any) -> str:
    return str(name or "").replace("\ufeff", "").strip().lower()


def _normalized_row(row: Dict[Any, Any]) -> Dict[str, str]:
    normalized: Dict[str, str] = {}
    for key, value in row.items():
        header = _normalize_header(key)
        if not header:
            continue
        normalized[header] = "" if value is None else str(value)
    return normalized


def export_assessment_csv(assessment_file: str, output_csv: str) -> Path:
    assessment = load_assessment(assessment_file)
    rows = []
    for framework in SUPPORTED_FRAMEWORKS:
        statuses = assessment.get("frameworks", {}).get(framework, {}).get("statuses", {})
        for control, status in statuses.items():
            rows.append(
                {
                    "framework": csv_neutralize(str(framework)),
                    "control": csv_neutralize(str(control)),
                    "status": csv_neutralize(str(status)),
                }
            )

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["framework", "control", "status"])
    writer.writeheader()
    for row in rows:
        writer.writerow(row)

    out = Path(output_csv)
    atomic_write_text(out, buf.getvalue())
    return out


def import_assessment_csv(input_csv: str, assessment_file: str) -> Dict[str, Any]:
    assessment = load_assessment(assessment_file)
    frameworks = assessment.setdefault("frameworks", {})
    errors: List[str] = []

    path = Path(input_csv)
    if not path.exists():
        raise CsvImportError(f"CSV file not found: {input_csv}")

    with path.open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        headers = {_normalize_header(h) for h in (reader.fieldnames or []) if h is not None}
        if not {"framework", "control", "status"}.issubset(headers):
            raise CsvImportError("CSV must include headers: framework, control, status")

        for line_no, raw_row in enumerate(reader, start=2):
            row = _normalized_row(raw_row)
            framework = csv_unescape(row.get("framework", "").strip())
            control = csv_unescape(row.get("control", "").strip())
            status = csv_unescape(row.get("status", "missing").strip()).lower()

            if not framework or not control:
                continue
            if framework not in ALLOWED_FRAMEWORKS:
                errors.append(f"line {line_no}: unsupported framework '{framework}'")
                continue
            if status not in ALLOWED_STATUS:
                errors.append(
                    f"line {line_no}: invalid status '{status}' for {framework}/{control}"
                )
                continue

            fw = frameworks.setdefault(framework, {})
            statuses = fw.setdefault("statuses", {})
            statuses[control] = status

    if errors:
        preview = "; ".join(errors[:5])
        more = f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""
        raise CsvImportError(f"CSV import rejected: {preview}{more}")

    save_assessment(assessment_file, assessment)
    return assessment
