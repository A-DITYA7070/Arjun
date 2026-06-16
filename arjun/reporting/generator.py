"""Report generator — HTML/JSON output."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from arjun.core.config import ArjunConfig
from arjun.core.engine import ScanResult, Severity, SEVERITY_COLORS


REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ARJUN Scan Report — {{ target }}</title>
    <style>
        :root { --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #c9d1d9;
                --accent: #58a6ff; --red: #f85149; --orange: #d29922; --green: #3fb950;
                --blue: #58a6ff; --dim: #8b949e; }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg);
               color: var(--text); padding: 2rem; }
        h1 { color: var(--accent); margin-bottom: 0.5rem; }
        .meta { color: var(--dim); margin-bottom: 2rem; }
        .stats { display: flex; gap: 1rem; margin-bottom: 2rem; flex-wrap: wrap; }
        .stat { background: var(--card); border: 1px solid var(--border);
                border-radius: 8px; padding: 1rem 1.5rem; min-width: 150px; }
        .stat-value { font-size: 2rem; font-weight: bold; }
        .stat-label { color: var(--dim); font-size: 0.85rem; }
        .severity-critical { color: #ff4444; }
        .severity-high { color: var(--red); }
        .severity-medium { color: var(--orange); }
        .severity-low { color: var(--blue); }
        .severity-info { color: var(--dim); }
        table { width: 100%; border-collapse: collapse; margin-bottom: 2rem; }
        th, td { padding: 0.75rem 1rem; text-align: left; border-bottom: 1px solid var(--border); }
        th { background: var(--card); color: var(--accent); }
        tr:hover { background: var(--card); }
        .finding-detail { background: var(--card); border: 1px solid var(--border);
                         border-radius: 8px; padding: 1.5rem; margin-bottom: 1rem; }
        .finding-detail h3 { margin-bottom: 0.5rem; }
        .badge { padding: 2px 8px; border-radius: 12px; font-size: 0.75rem;
                 font-weight: bold; display: inline-block; }
        .badge-critical { background: #ff4444; color: white; }
        .badge-high { background: var(--red); color: white; }
        .badge-medium { background: var(--orange); color: black; }
        .badge-low { background: var(--blue); color: white; }
        .badge-info { background: var(--dim); color: white; }
        .nuclei-badge { background: var(--green); color: black; padding: 2px 6px;
                       border-radius: 4px; font-size: 0.7rem; }
        code { background: #1a1f2b; padding: 2px 6px; border-radius: 4px; font-size: 0.9em; }
        .evidence { background: #1a1f2b; padding: 1rem; border-radius: 4px;
                    font-family: monospace; margin: 0.5rem 0; white-space: pre-wrap;
                    font-size: 0.85rem; overflow-x: auto; }
        .section { margin-bottom: 2rem; }
        .manual-test { background: var(--card); border-left: 3px solid var(--orange);
                      padding: 1rem; margin-bottom: 0.5rem; border-radius: 0 8px 8px 0; }
        footer { color: var(--dim); margin-top: 3rem; padding-top: 1rem;
                border-top: 1px solid var(--border); font-size: 0.85rem; }
    </style>
</head>
<body>
    <h1>ARJUN Scan Report</h1>
    <div class="meta">
        Target: <strong>{{ target }}</strong> |
        Date: {{ scan_date }} |
        Duration: {{ duration }}s
    </div>

    <div class="stats">
        <div class="stat">
            <div class="stat-value">{{ total_findings }}</div>
            <div class="stat-label">Total Findings</div>
        </div>
        <div class="stat">
            <div class="stat-value severity-critical">{{ critical_count }}</div>
            <div class="stat-label">Critical</div>
        </div>
        <div class="stat">
            <div class="stat-value severity-high">{{ high_count }}</div>
            <div class="stat-label">High</div>
        </div>
        <div class="stat">
            <div class="stat-value severity-medium">{{ medium_count }}</div>
            <div class="stat-label">Medium</div>
        </div>
        <div class="stat">
            <div class="stat-value severity-low">{{ low_count }}</div>
            <div class="stat-label">Low</div>
        </div>
        <div class="stat">
            <div class="stat-value severity-info">{{ info_count }}</div>
            <div class="stat-label">Info</div>
        </div>
        <div class="stat">
            <div class="stat-value">{{ endpoints_count }}</div>
            <div class="stat-label">Endpoints</div>
        </div>
    </div>

    <div class="section">
        <h2>Findings Summary</h2>
        <table>
            <thead>
                <tr>
                    <th>#</th><th>Severity</th><th>Confidence</th>
                    <th>Title</th><th>URL</th><th>Nuclei</th>
                </tr>
            </thead>
            <tbody>
            {% for f in findings %}
                <tr>
                    <td>{{ loop.index }}</td>
                    <td><span class="badge badge-{{ f.severity }}">{{ f.severity | upper }}</span></td>
                    <td>{{ f.confidence }}/100</td>
                    <td><a href="#finding-{{ loop.index }}">{{ f.title }}</a></td>
                    <td><code>{{ f.url }}</code></td>
                    <td>{% if f.nuclei_validated %}<span class="nuclei-badge">✓</span>{% else %}—{% endif %}</td>
                </tr>
            {% endfor %}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>Finding Details</h2>
        {% for f in findings %}
        <div class="finding-detail" id="finding-{{ loop.index }}">
            <h3>
                <span class="badge badge-{{ f.severity }}">{{ f.severity | upper }}</span>
                {{ f.title }}
                {% if f.nuclei_validated %}<span class="nuclei-badge">Nuclei ✓</span>{% endif %}
            </h3>
            <p><strong>URL:</strong> <code>{{ f.url }}</code></p>
            <p><strong>Confidence:</strong> {{ f.confidence }}/100</p>
            <p><strong>Check ID:</strong> {{ f.check_id }}</p>
            {% if f.description %}<p><strong>Description:</strong> {{ f.description }}</p>{% endif %}
            {% if f.evidence %}
            <p><strong>Evidence:</strong></p>
            <div class="evidence">{{ f.evidence }}</div>
            {% endif %}
            {% if f.remediation %}<p><strong>Remediation:</strong> {{ f.remediation }}</p>{% endif %}
        </div>
        {% endfor %}
    </div>

    {% if manual_tests %}
    <div class="section">
        <h2>Manual Tests Required</h2>
        {% for mt in manual_tests %}
        <div class="manual-test">
            <strong>{{ mt.title }}</strong>
            {% if mt.category %} <span class="badge badge-info">{{ mt.category }}</span>{% endif %}
            {% if mt.steps %}<pre>{{ mt.steps }}</pre>{% endif %}
        </div>
        {% endfor %}
    </div>
    {% endif %}

    <footer>
        Generated by ARJUN Scanner v0.1.0 | {{ scan_date }}
    </footer>
</body>
</html>"""


class ReportGenerator:
    """Generates scan reports in HTML and JSON formats."""

    def __init__(self, config: ArjunConfig):
        self.config = config
        self.output_dir = Path(config.reporting.output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, result: ScanResult) -> str:
        """Generate report and return the file path."""
        fmt = self.config.reporting.format.lower()
        if fmt == "json":
            return self._generate_json(result)
        return self._generate_html(result)

    def _generate_html(self, result: ScanResult) -> str:
        by_sev = result.findings_by_severity()
        env = Environment(autoescape=True)
        template = env.from_string(REPORT_TEMPLATE)

        findings_data = []
        for f in sorted(result.findings, key=lambda x: list(Severity).index(x.severity)):
            findings_data.append({
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence,
                "url": f.url,
                "check_id": f.check_id,
                "description": f.description,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "nuclei_validated": f.nuclei_validated,
            })

        html = template.render(
            target=result.target,
            scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=f"{result.duration_seconds:.1f}",
            total_findings=len(result.findings),
            critical_count=len(by_sev.get(Severity.CRITICAL, [])),
            high_count=len(by_sev.get(Severity.HIGH, [])),
            medium_count=len(by_sev.get(Severity.MEDIUM, [])),
            low_count=len(by_sev.get(Severity.LOW, [])),
            info_count=len(by_sev.get(Severity.INFO, [])),
            endpoints_count=len(result.endpoints_discovered),
            findings=findings_data,
            manual_tests=result.manual_tests,
        )

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"arjun_report_{timestamp}.html"
        filepath = self.output_dir / filename
        filepath.write_text(html, encoding="utf-8")
        return str(filepath)

    def _generate_json(self, result: ScanResult) -> str:
        data = {
            "target": result.target,
            "scan_date": datetime.now().isoformat(),
            "duration_seconds": result.duration_seconds,
            "endpoints_discovered": result.endpoints_discovered,
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "confidence": f.confidence,
                    "url": f.url,
                    "check_id": f.check_id,
                    "description": f.description,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "references": f.references,
                    "nuclei_validated": f.nuclei_validated,
                    "nuclei_template_id": f.nuclei_template_id,
                }
                for f in result.findings
            ],
            "manual_tests": result.manual_tests,
            "errors": result.errors,
        }

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"arjun_report_{timestamp}.json"
        filepath = self.output_dir / filename
        filepath.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return str(filepath)
