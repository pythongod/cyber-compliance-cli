from __future__ import annotations

from typing import Any, Dict, List, Optional

from textual.app import App, ComposeResult
from textual.containers import Vertical
from textual.widgets import Footer, Header, Static

from .mcp_client import AssessmentLoadError, MCPUnavailableError, summarize_all


def _badge(risk_level: str) -> str:
    level = (risk_level or "").lower()
    if level == "low":
        return "[green]LOW[/green]"
    if level == "medium":
        return "[yellow]MEDIUM[/yellow]"
    if level == "high":
        return "[orange3]HIGH[/orange3]"
    return "[red]CRITICAL[/red]"


def _framework_label(framework_key: str) -> str:
    labels = {
        "nist_csf": "NIST CSF",
        "iso27001": "ISO 27001",
        "soc2": "SOC 2",
        "cis_v8": "CIS v8",
    }
    return labels.get(framework_key, framework_key)


class CyberComplianceApp(App):
    CSS = """
    Screen {
        background: #0b1020;
        color: #e2e8f0;
    }

    Header {
        background: #1d4ed8;
        color: white;
    }

    Footer {
        background: #111827;
        color: #93c5fd;
    }

    #layout {
        height: 1fr;
        padding: 1 2;
    }

    .card {
        border: round #334155;
        background: #111827;
        padding: 1 2;
        margin: 1 1;
        width: 1fr;
        height: auto;
    }
    """

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("r", "refresh", "Refresh"),
    ]

    def __init__(
        self,
        data: Dict[str, Any],
        assessment_file: Optional[str] = None,
        org_type: str = "saas",
        transport: str = "python",
        server_command: str = "cyber-compliance-mcp",
        *args: Any,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.data = data
        self.assessment_file = assessment_file if assessment_file is not None else data.get("assessment_path")
        self.org_type = org_type
        self.transport = transport
        self.server_command = server_command

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Vertical(id="layout"):
            yield Static("", id="hero", classes="card")
            yield Static("", id="frameworks", classes="card")
            yield Static("", id="actions", classes="card")
        yield Footer()

    def on_mount(self) -> None:
        self._render_dashboard()

    def _render_dashboard(self) -> None:
        frameworks: List[Dict[str, Any]] = self.data.get("frameworks", [])
        actions: List[str] = self.data.get("priority_actions", [])
        source = self.data.get("assessment_path") or "(default: missing controls unless in assessment file)"

        self.query_one("#hero", Static).update(
            "[b cyan]Cyber Security Compliance Dashboard[/b cyan]\n"
            f"Data source: {source}"
        )

        blocks: List[str] = []
        for item in frameworks:
            label = _framework_label(item.get("framework", ""))
            risk = item.get("risk_score", "?")
            level = _badge(str(item.get("risk_level", "unknown")))
            blocks.append(
                f"[b]{label}[/b]\n"
                f"Score: {risk}%  Risk: {level}\n"
                f"Implemented: {item.get('implemented', 0)}  "
                f"Partial: {item.get('partial', 0)}  "
                f"Missing: {item.get('missing', 0)}"
            )
        self.query_one("#frameworks", Static).update(
            "\n\n".join(blocks) if blocks else "No framework summaries available."
        )

        if actions:
            action_lines = "\n".join(f"{idx+1}) {action}" for idx, action in enumerate(actions[:6]))
        else:
            action_lines = "No prioritized actions generated."
        self.query_one("#actions", Static).update(f"[b]Priority Actions[/b]\n{action_lines}")

    def action_refresh(self) -> None:
        try:
            self.data = summarize_all(
                self.assessment_file,
                org_type=self.org_type,
                transport=self.transport,
                server_command=self.server_command,
            )
            self._render_dashboard()
            self.notify("Dashboard refreshed", timeout=1.5)
        except (MCPUnavailableError, AssessmentLoadError) as exc:
            self.notify(f"Refresh failed: {exc}", severity="error", timeout=3)
