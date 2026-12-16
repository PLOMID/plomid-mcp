#!/usr/bin/env python3
"""Validate checked-in Mintlify documentation sites, navigation, and links."""

from __future__ import annotations

import json
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
link_pattern = re.compile(r"\]\((/[^)\s]+)\)")


def collect_pages(node):
    pages = []
    if isinstance(node, list):
        for item in node:
            pages.extend(collect_pages(item))
    elif isinstance(node, dict):
        if isinstance(node.get("page"), str):
            pages.append(node["page"])
        for page in node.get("pages", []):
            if isinstance(page, str):
                pages.append(page)
            else:
                pages.extend(collect_pages(page))
        for key in ("groups", "tabs", "anchors"):
            pages.extend(collect_pages(node.get(key, [])))
    return pages


def validate_site(site: Path, required: set[str]) -> tuple[int, int]:
    config = json.loads((site / "docs.json").read_text(encoding="utf-8"))
    if "navigation" not in config:
        raise SystemExit(f"{site.name}: docs.json is missing navigation")

    pages = collect_pages(config["navigation"])
    duplicates = sorted({page for page in pages if pages.count(page) > 1})
    if duplicates:
        raise SystemExit(
            f"{site.name}: duplicate Mintlify navigation pages: " + ", ".join(duplicates)
        )

    missing = [page for page in pages if not (site / f"{page}.mdx").is_file()]
    if missing:
        raise SystemExit(f"{site.name}: missing Mintlify pages: " + ", ".join(missing))

    missing_required = sorted(required - set(pages))
    if missing_required:
        raise SystemExit(
            f"{site.name}: required pages are missing from navigation: "
            + ", ".join(missing_required)
        )

    all_mdx = {
        str(path.relative_to(site).with_suffix(""))
        for path in site.rglob("*.mdx")
    }
    orphaned = sorted(all_mdx - set(pages))
    if orphaned:
        raise SystemExit(
            f"{site.name}: orphaned MDX pages not in navigation: " + ", ".join(orphaned)
        )

    links_checked = 0
    for page in pages:
        path = site / f"{page}.mdx"
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        if not lines or lines[0].strip() != "---":
            raise SystemExit(f"{site.name}/{page}.mdx: missing Mintlify frontmatter")
        try:
            frontmatter_end = lines[1:].index("---") + 1
        except ValueError as error:
            raise SystemExit(
                f"{site.name}/{page}.mdx: unterminated Mintlify frontmatter"
            ) from error
        frontmatter = "\n".join(lines[1:frontmatter_end])
        for field in ("title:", "description:"):
            if field not in frontmatter:
                raise SystemExit(
                    f"{site.name}/{page}.mdx: frontmatter is missing {field[:-1]}"
                )

        for match in link_pattern.finditer(text):
            target = match.group(1).split("#", 1)[0].split("?", 1)[0]
            if not target or target == "/":
                continue
            relative = target.lstrip("/")
            if relative.endswith(".mdx"):
                relative = relative[:-4]
            if not (site / f"{relative}.mdx").is_file():
                raise SystemExit(
                    f"{site.name}/{page}.mdx: broken internal link {target}"
                )
            links_checked += 1

    print(
        f"validated {len(pages)} Mintlify navigation pages, "
        f"{links_checked} internal links, frontmatter, and orphan checks in {site.name}"
    )
    return len(pages), links_checked


mcp_required = {
    "index",
    "getting-started/requirements",
    "getting-started/installation",
    "getting-started/quickstart",
    "getting-started/usage",
    "getting-started/first-connection",
    "getting-started/troubleshooting",
    "architecture/overview",
    "architecture/request-lifecycle",
    "architecture/trust-boundaries",
    "configuration/reference",
    "integration/overview",
    "integration/stdio",
    "integration/http",
    "integration/authentication",
    "integration/client-compatibility",
    "tools/catalog",
    "tools/query-contract",
    "tools/write-contract",
    "tools/errors",
    "operations/overview",
    "operations/deployment",
    "operations/runbooks",
    "security/model",
    "security/limitations",
    "development/overview",
    "development/testing",
    "release/platforms",
    "release/verification",
}

dev_required = {
    "index",
    "architecture",
    "configuration",
    "development",
    "testing",
    "operations",
    "security",
    "review-checklist",
    "mcp-server",
    "sql-policy",
    "database-adapter",
    "transports",
    "live-qualification",
}

validate_site(root / "mcp-docs", mcp_required)
validate_site(root / "dev_docs", dev_required)
