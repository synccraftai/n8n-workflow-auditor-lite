"""8-rule static security and reliability auditor for exported n8n workflows."""

from __future__ import annotations

import json
import math
import re
from collections import Counter, deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

RULES: dict[str, dict[str, Any]] = {
    "R01": {"severity": "CRITICAL", "weight": 18, "title": "Hardcoded secret or auth header literal"},
    "R02": {"severity": "CRITICAL", "weight": 16, "title": "Unauthenticated webhook trigger"},
    "R03": {"severity": "HIGH", "weight": 14, "title": "Dynamic code evaluation (eval / new Function)"},
    "R04": {"severity": "HIGH", "weight": 14, "title": "Interpolated expression inside SQL or shell command"},
    "R05": {"severity": "MEDIUM", "weight": 10, "title": "HTTP Request node missing retryOnFail"},
    "R06": {"severity": "MEDIUM", "weight": 10, "title": "HTTP Request node missing or excessive timeout"},
    "R07": {"severity": "MEDIUM", "weight": 10, "title": "Workflow missing settings.errorWorkflow"},
    "R08": {"severity": "LOW", "weight": 8, "title": "Unreachable orphan node or unguarded cyclic loop"},
}

SECRET_KEY_RE = re.compile(r"(?:authorization|api[-_]?key|x[-_]?api[-_]?key|bearer|token|secret|password)", re.I)
EXPR_RE = re.compile(r"^\s*=?\s*\{\{.*\}\}\s*$")
INTERP_RE = re.compile(r"\{\{[^}]*\$json|\$\(['\"]")
EVAL_RE = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")
KNOWN_TOKEN_RE = re.compile(r"\b(?:sk-(?:proj-)?[A-Za-z0-9_\-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{20,})")
SQL_KW_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b", re.I)
TRIGGER_HINTS = ("trigger", "webhook", "cron", "schedule", "poller", "errorTrigger")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    node_name: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_expression_or_placeholder(val: str) -> bool:
    v = val.strip()
    if not v or EXPR_RE.match(v):
        return True
    if v.startswith("$env.") or "={{ $env" in v:
        return True
    if v.startswith("<") and v.endswith(">"):
        return True
    if v.startswith("REDACTED") or v.upper().startswith("REPLACE_WITH"):
        return True
    return False


def _looks_like_secret_literal(val: str) -> bool:
    v = val.strip()
    if len(v) < 12 or _is_expression_or_placeholder(v):
        return False
    if KNOWN_TOKEN_RE.search(v):
        return True
    # Only evaluate entropy on single opaque token-like values (no whitespace)
    if (
        not any(c.isspace() for c in v)
        and len(v) >= 24
        and _shannon_entropy(v) >= 4.0
        and any(c.isalpha() for c in v)
        and any(c.isdigit() for c in v)
    ):
        return True
    return False


def _walk_params(obj: Any, path: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_params(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _walk_params(item, f"{path}[{idx}]")
    elif isinstance(obj, str):
        yield path, obj


def _is_trigger(node: dict[str, Any]) -> bool:
    ntype = str(node.get("type", "")).lower()
    return any(h.lower() in ntype for h in TRIGGER_HINTS)


def _has_cycle(adj: dict[str, list[str]]) -> bool:
    # 0=unvisited, 1=visiting, 2=done
    state: dict[str, int] = {}

    def dfs(u: str) -> bool:
        state[u] = 1
        for v in adj.get(u, []):
            st = state.get(v, 0)
            if st == 1:
                return True
            if st == 0 and dfs(v):
                return True
        state[u] = 2
        return False

    return any(state.get(k, 0) == 0 and dfs(k) for k in list(adj.keys()))


def audit_workflow(workflow: dict[str, Any], source_label: str = "workflow.json") -> dict[str, Any]:
    nodes: list[dict[str, Any]] = [n for n in workflow.get("nodes", []) if isinstance(n, dict)]
    connections: dict[str, Any] = workflow.get("connections", {}) if isinstance(workflow.get("connections"), dict) else {}
    settings: dict[str, Any] = workflow.get("settings", {}) if isinstance(workflow.get("settings"), dict) else {}
    findings: list[Finding] = []

    node_names = {str(n.get("name", f"node_{i}")) for i, n in enumerate(nodes)}
    adj: dict[str, list[str]] = {name: [] for name in node_names}
    for src, conn_map in connections.items():
        if not isinstance(conn_map, dict):
            continue
        for edges in conn_map.get("main", []) or []:
            if not isinstance(edges, list):
                continue
            for edge in edges:
                if isinstance(edge, dict) and edge.get("node"):
                    tgt = str(edge["node"])
                    adj.setdefault(src, []).append(tgt)

    # R07: missing or self-referential errorWorkflow
    wf_id = str(workflow.get("id", "")).strip()
    err_wf = str(settings.get("errorWorkflow", "")).strip()
    if not err_wf or (wf_id and err_wf == wf_id):
        findings.append(Finding(
            "R07", "MEDIUM", "<workflow>",
            "Missing or self-referential settings.errorWorkflow.",
            "Point settings.errorWorkflow to a dedicated DLQ / alerting workflow ID.",
        ))

    for i, node in enumerate(nodes):
        name = str(node.get("name", f"node_{i}"))
        ntype = str(node.get("type", "")).lower()
        params = node.get("parameters", {}) if isinstance(node.get("parameters"), dict) else {}
        creds = node.get("credentials", {}) if isinstance(node.get("credentials"), dict) else {}

        # R01: hardcoded secrets or auth headers
        r01_hit = False
        for key_path, val in _walk_params(params):
            if _looks_like_secret_literal(val):
                r01_hit = True
            elif SECRET_KEY_RE.search(key_path) and not _is_expression_or_placeholder(val) and len(val.strip()) >= 8:
                r01_hit = True
            if r01_hit:
                break
        if r01_hit:
            findings.append(Finding(
                "R01", "CRITICAL", name,
                "Possible hardcoded credential, auth header, or high-entropy secret literal.",
                "Move secrets into n8n Credentials or environment variables; never store raw literals in JSON exports.",
            ))

        # Check key/value header pairs in HTTP Request nodes (headerParameters.parameters)
        if not r01_hit:
            hp = params.get("headerParameters", {})
            if isinstance(hp, dict):
                for entry in hp.get("parameters", []) or []:
                    if isinstance(entry, dict) and SECRET_KEY_RE.search(str(entry.get("name", ""))):
                        hval = str(entry.get("value", ""))
                        if hval.strip() and not _is_expression_or_placeholder(hval):
                            findings.append(Finding(
                                "R01", "CRITICAL", name,
                                "Hardcoded authentication header value in HTTP parameters.",
                                "Use n8n Header Auth credentials instead of literal header values.",
                            ))
                            break

        # R02: unauthenticated webhook trigger
        if "webhook" in ntype and "respond" not in ntype:
            auth_mode = str(params.get("authentication", "none")).strip().lower()
            has_cred = bool(creds)
            if auth_mode in ("", "none") or not has_cred:
                findings.append(Finding(
                    "R02", "CRITICAL", name,
                    f"Webhook lacks verified authentication (authentication='{auth_mode or 'none'}', credentials={has_cred}).",
                    "Configure authentication (e.g., headerAuth or HMAC verification node) and bind an n8n credential.",
                ))

        # R03: dynamic eval / new Function in Code or Function nodes
        if any(k in ntype for k in ("code", "function")):
            code_txt = "\n".join(val for _, val in _walk_params(params))
            if EVAL_RE.search(code_txt):
                findings.append(Finding(
                    "R03", "HIGH", name,
                    "Dynamic evaluation (eval or new Function) detected in script node.",
                    "Replace dynamic code execution with explicit JSON parsing and allowlisted transforms.",
                ))

        # R04: interpolated expression inside SQL or shell command
        if any(k in ntype for k in ("postgres", "mysql", "mssql", "sqlite", "executecommand", "ssh")):
            for key_path, val in _walk_params(params):
                if "executecommand" in ntype or "ssh" in ntype or ("query" in key_path.lower() and SQL_KW_RE.search(val)):
                    if INTERP_RE.search(val):
                        findings.append(Finding(
                            "R04", "HIGH", name,
                            f"Untrusted expression interpolated directly inside command/query field '{key_path}'.",
                            "Use parameterized SQL placeholders ($1, $2) or strict allowlists instead of string interpolation.",
                        ))
                        break

        # R05 & R06: HTTP Request retry and timeout settings
        if "httprequest" in ntype:
            if not bool(node.get("retryOnFail", False)):
                findings.append(Finding(
                    "R05", "MEDIUM", name,
                    "HTTP Request node has retryOnFail disabled.",
                    "Enable retryOnFail only after verifying idempotency on writes, and add Retry-After backoff for 429s.",
                ))
            opts = params.get("options", {}) if isinstance(params.get("options"), dict) else {}
            timeout = opts.get("timeout")
            if not isinstance(timeout, (int, float)) or timeout <= 0 or timeout > 120000:
                findings.append(Finding(
                    "R06", "MEDIUM", name,
                    f"HTTP Request timeout missing or outside safe range (1..120000 ms): {timeout!r}.",
                    "Set options.timeout explicitly between 1000 and 120000 milliseconds.",
                ))

    # R08: orphan unreachable nodes or cyclic loop
    triggers = [str(n.get("name", "")) for n in nodes if _is_trigger(n) and not n.get("disabled", False)]
    reachable: set[str] = set()
    q = deque(triggers)
    while q:
        curr = q.popleft()
        if curr in reachable:
            continue
        reachable.add(curr)
        for nxt in adj.get(curr, []):
            if nxt not in reachable:
                q.append(nxt)

    orphans = sorted(node_names - reachable) if triggers else []
    has_loop = _has_cycle(adj)
    if orphans:
        findings.append(Finding(
            "R08", "LOW", ", ".join(orphans[:3]),
            f"{len(orphans)} node(s) unreachable from any enabled trigger.",
            "Remove dead nodes or connect them explicitly to an active trigger branch.",
        ))
    elif has_loop:
        findings.append(Finding(
            "R08", "LOW", "<graph>",
            "Cyclic edge detected in main workflow connections (ensure explicit exit guard).",
            "Confirm bounded iteration count and exit condition to prevent infinite execution loops.",
        ))

    triggered = {f.rule_id for f in findings}
    score = max(0, 100 - sum(RULES[r]["weight"] for r in triggered))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {
        "source": source_label,
        "workflow_name": str(workflow.get("name", "Untitled Workflow")),
        "node_count": len(nodes),
        "active": bool(workflow.get("active", False)),
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "triggered_rules": sorted(triggered),
        "findings": [f.to_dict() for f in findings],
    }


def audit_file(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return [audit_workflow(wf, f"{path.name}[{i}]") for i, wf in enumerate(data) if isinstance(wf, dict)]
    if isinstance(data, dict):
        return [audit_workflow(data, path.name)]
    raise ValueError(f"Unsupported JSON root type in {path.name}")


def render_markdown(reports: list[dict[str, Any]]) -> str:
    lines = ["# n8n Workflow Audit Report (Lite — 8 Rules)", ""]
    for rep in reports:
        lines.append(f"## {rep['workflow_name']} (`{rep['source']}`)")
        lines.append(f"- **Score**: {rep['score']}/100 (Grade **{rep['grade']}**) · **Nodes**: {rep['node_count']} · **Findings**: {rep['finding_count']}")
        lines.append("")
        if not rep["findings"]:
            lines.append("No configured issues detected.")
        else:
            lines.append("| Rule | Severity | Node | Issue | Remediation |")
            lines.append("|---|---|---|---|---|")
            for f in rep["findings"]:
                lines.append(f"| `{f['rule_id']}` | {f['severity']} | `{f['node_name']}` | {f['message']} | {f['remediation']} |")
        lines.append("")
    return "\n".join(lines)
