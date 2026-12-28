"""Pre-flight checks for Flask routes exposed through FlaskMCP.

Inspect the app after registering its routes. The report describes discovery
settings, not the result of running policies, hooks or application code.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterable
from typing import Any, TypedDict

from flask import Flask

from .extension import FlaskMCP

__all__ = ["audit_app", "generate_authorize", "render_audit"]

# Matches the route identity used by FlaskMCP._register_route_tool.
RouteKey = tuple[str, str, str]


class RouteAudit(TypedDict):
    endpoint: str
    method: str
    rule: str
    selected: bool
    findings: list[str]


class AuditReport(TypedDict):
    routes: list[RouteAudit]
    findings: list[str]


def _hook_findings(mcp: FlaskMCP, method: str) -> list[str]:
    issues = []
    if mcp._authorize is None:
        issues.append("No MCP authorize hook configured.")
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        if mcp._confirm_mutations is None:
            if mcp._require_mutation_confirmation:
                issues.append("Mutation blocked until a confirmation hook is set.")
            else:
                issues.append("Mutation has no confirmation hook.")
    elif method != "GET":
        issues.append("Method is outside the mutation confirmation gate.")
    return issues


def audit_app(app: Flask) -> AuditReport:
    """Inventory routes without discovering tools or executing any view or hook.

    With no bound FlaskMCP instance the inventory is still available for
    review, but no routes are marked as selected for discovery.
    """
    mcp = app.extensions.get("flask_mcp_native")
    if not isinstance(mcp, FlaskMCP) or mcp.app is not app:
        mcp = None

    findings: list[str] = []
    if mcp is None:
        findings.append("FlaskMCP is not bound to this app.")
    elif mcp._include is None:
        if mcp._expose_all:
            findings.append(
                "expose_all=True selects all eligible routes except exclusions."
            )
        else:
            findings.append(
                "Discovery needs an explicit include list or expose_all=True."
            )

    if mcp is not None:
        for name, hook in (
            ("authorize", mcp._authorize),
            ("rate_limiter", mcp._rate_limiter),
            ("confirm_mutations", mcp._confirm_mutations),
        ):
            if hook is not None and (
                not callable(hook)
                or inspect.iscoroutinefunction(hook)
                or inspect.isasyncgenfunction(hook)
                or inspect.isgeneratorfunction(hook)
            ):
                findings.append(
                    f"{name} must be a synchronous callable returning bool."
                )

    routes: list[RouteAudit] = []
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static" or app.view_functions.get(rule.endpoint) is None:
            continue
        allowed = mcp is not None and mcp._route_allowed(rule)
        for method in sorted((rule.methods or set()) - {"HEAD", "OPTIONS"}):
            selected = False
            issues = []
            if mcp is not None and allowed and (not mcp._read_only or method == "GET"):
                selected = True
                issues = _hook_findings(mcp, method)
            routes.append(
                {
                    "endpoint": rule.endpoint,
                    "method": method,
                    "rule": rule.rule,
                    "selected": selected,
                    "findings": issues,
                }
            )

    routes.sort(key=lambda r: (r["rule"], r["method"], r["endpoint"]))
    return {"routes": routes, "findings": findings}


def render_audit(report: AuditReport) -> str:
    """Return a plain-text report without writing to stdout."""
    routes = report["routes"]
    count = sum(r["selected"] for r in routes)
    lines = [f"FlaskMCP pre-flight: {count} of {len(routes)} route methods selected"]
    lines.extend(report["findings"])
    for route in routes:
        status = "selected" if route["selected"] else "skipped"
        lines.append(
            f"[{status}] {route['method']} {route['rule']} ({route['endpoint']})"
        )
        lines.extend(f"  - {issue}" for issue in route["findings"])
    return "\n".join(lines)


def generate_authorize(
    report: AuditReport, *, allow: Iterable[RouteKey] = ()
) -> Callable[[dict[str, Any]], bool]:
    """Build a deny-by-default route filter for FlaskMCP(authorize=...).

    Each approval is an exact (endpoint, method, rule) from the inventory.
    This can be prepared before binding FlaskMCP. It does not change discovery,
    authenticate callers, or replace application-specific permission checks.
    """
    known = {(r["endpoint"], r["method"], r["rule"]) for r in report["routes"]}
    approved = frozenset(allow)
    if not approved.issubset(known):
        raise ValueError(
            "Every approval must match an audited (endpoint, method, rule)"
        )

    def authorize(ctx: dict[str, Any]) -> bool:
        if not isinstance(ctx, dict):
            return False
        key = (ctx.get("endpoint"), ctx.get("method"), ctx.get("rule"))
        return all(isinstance(value, str) for value in key) and key in approved

    return authorize
