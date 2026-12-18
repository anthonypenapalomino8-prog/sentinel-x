"""CycloneDX 1.5 SBOM generation from real manifests/lockfiles. Manifests are untrusted data: parsed, never executed."""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._!+-]+)")
MAX_BYTES = 5 * 1024 * 1024


def _read(path: Path) -> str:
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path.name} exceeds the {MAX_BYTES // 1024 // 1024} MB limit")
    return path.read_text(encoding="utf-8", errors="replace")


def parse_requirements(text: str) -> tuple[list[dict], list[str]]:
    comps, unpinned = [], []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ.match(line)
        if m:
            comps.append({"ecosystem": "pypi", "name": m.group(1).lower().replace("_", "-"), "version": m.group(2)})
        else:
            unpinned.append(line[:100])
    return comps, unpinned


def parse_package_lock(text: str) -> list[dict]:
    data = json.loads(text)
    comps = []
    for key, meta in (data.get("packages") or {}).items():
        if not key or "node_modules/" not in key:
            continue
        name = key.split("node_modules/")[-1]
        if meta.get("version"):
            comps.append({"ecosystem": "npm", "name": name, "version": meta["version"], "direct": key.count("node_modules/") == 1,
                          "license": meta.get("license") if isinstance(meta.get("license"), str) else None})
    return comps


def purl(c: dict) -> str:
    name = quote(c["name"], safe="@/") if c["ecosystem"] == "npm" else c["name"]
    return f"pkg:{c['ecosystem']}/{name}@{c['version']}"


def collect_components(target: Path) -> tuple[list[dict], list[str]]:
    comps, unpinned = [], []
    req = target / "requirements.txt"
    if req.is_file():
        c, u = parse_requirements(_read(req))
        comps += c
        unpinned += u
    lock = target / "package-lock.json"
    if lock.is_file():
        comps += parse_package_lock(_read(lock))
    return comps, unpinned


def build_cyclonedx(asset_name: str, components: list[dict], unpinned: list[str], findings: list[dict], tool_version: str) -> dict:
    refs = {}
    out_components = []
    for c in components:
        ref = purl(c)
        refs[(c["name"], c["version"])] = ref
        comp = {"type": "library", "bom-ref": ref, "name": c["name"], "version": c["version"], "purl": ref}
        if "direct" in c:
            comp["properties"] = [{"name": "sentinelx:direct", "value": str(c["direct"]).lower()}]
        if c.get("license"):
            comp["licenses"] = [{"license": {"id": c["license"]}}]
        out_components.append(comp)
    vulns = []
    for f in findings:  # only vulnerabilities actually reported by scanners; nothing is invented
        ref = refs.get((f.get("package"), f.get("package_version")))
        if ref and f.get("rule_id"):
            vulns.append({"id": f["cve_id"] or f["rule_id"], "source": {"name": f["scanner"]}, "affects": [{"ref": ref}],
                          **({"recommendation": f"Upgrade to {f['fixed_version']}"} if f.get("fixed_version") else {})})
    meta = {"timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "SENTINEL X", "version": tool_version}]},
            "component": {"type": "application", "name": asset_name, "bom-ref": f"asset:{asset_name}"}}
    if unpinned:
        meta["properties"] = [{"name": "sentinelx:unpinned-requirements", "value": str(len(unpinned))}]
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": meta, "components": out_components}
    if vulns:
        doc["vulnerabilities"] = vulns
    return doc
