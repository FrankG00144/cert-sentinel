"""Load target inventory from a simple JSON file."""

from __future__ import annotations

import json
from pathlib import Path

from .models import Target


def load_targets(path: str | Path) -> list[Target]:
    """Read a JSON config with a top-level ``targets`` array."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw_targets = data.get("targets", data if isinstance(data, list) else [])
    targets: list[Target] = []
    for item in raw_targets:
        targets.append(
            Target(
                name=item.get("name") or item["host"],
                host=item["host"],
                port=int(item.get("port", 443)),
                sni=item.get("sni"),
                expect_name=item.get("expect_name"),
                group=item.get("group", "default"),
                critical=bool(item.get("critical", False)),
            )
        )
    return targets
