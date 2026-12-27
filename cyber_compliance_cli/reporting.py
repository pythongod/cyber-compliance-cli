from __future__ import annotations

import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .safe_io import atomic_write_text


def _label(framework: str) -> str:
    return {
        "nist_csf": "NIST CSF",
        "iso27001": "ISO 27001",
        "soc2": "SOC 2",
        "cis_v8": "CIS v8",
    }.get(framework, framework)


def render_markdown_report(data: Dict[str, Any]) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    frameworks: List[Dict[str, Any]] = data.get("frameworks", [])
    actions: List[str] = data.get("priority_actions", [])

    lines: List[str] = ["# Cyber Compliance Report", "", f"Generated: {ts}", "", "## Executive Summary", ""]

    for row in frameworks:
        lines.append(
            f"- **{_label(row.get('framework',''))}**: "
            f"Risk **{str(row.get('risk_level','unknown')).upper()}** "
            f"({row.get('risk_score','?')}%), "
            f"Implemented {row.get('implemented',0)}, "
            f"Partial {row.get('partial',0)}, "
            f"Missing {row.get('missing',0)}"
        )

    lines.extend(["", "## Priority Actions", ""])
    if actions:
        for i, action in enumerate(actions, start=1):
            lines.append(f"{i}. {action}")
    else:
        lines.append("- No prioritized actions generated.")

    lines.extend(["", "## Framework Details", ""])
    for row in frameworks:
        fw = row.get("framework", "")
        lines.extend(
            [
                f"### {_label(fw)}",
                "",
                "| Metric | Value |",
                "|---|---|",
                f"| Risk score | {row.get('risk_score','?')}% |",
                f"| Risk level | {str(row.get('risk_level','unknown')).upper()} |",
                f"| Implemented | {row.get('implemented',0)} |",
                f"| Partial | {row.get('partial',0)} |",
                f"| Missing | {row.get('missing',0)} |",
                "",
            ]
        )

    return "\n".join(lines) + "\n"


def write_markdown_report(path: str | Path, data: Dict[str, Any]) -> Path:
    out = Path(path)
    atomic_write_text(out, render_markdown_report(data))
    return out


def write_pdf_report(path: str | Path, data: Dict[str, Any]) -> Path:
    """Write paginated PDF report. Requires reportlab; otherwise raises RuntimeError."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    except Exception as exc:  # pragma: no cover
        raise RuntimeError("PDF export requires optional dependency: reportlab") from exc

    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    md = render_markdown_report(data)
    doc = SimpleDocTemplate(str(out), pagesize=A4)
    styles = getSampleStyleSheet()
    normal = styles["BodyText"]
    heading = styles["Heading3"]

    story = []
    for raw in md.splitlines():
        line = raw.strip()
        if not line:
            story.append(Spacer(1, 6))
            continue
        if line.startswith("#"):
            txt = line.lstrip("#").strip()
            story.append(Paragraph(txt, heading))
            story.append(Spacer(1, 6))
            continue

        wrapped = textwrap.wrap(line, width=110) or [line]
        for w in wrapped:
            story.append(Paragraph(w.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), normal))

    doc.build(story)
    return out
