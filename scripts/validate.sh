#!/usr/bin/env bash
# Validate every skills/*/SKILL.md and the plugin manifests.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 -I - <<'PY'
import json, pathlib, re, sys

errors = []
root = pathlib.Path("skills")
dirs = sorted(p for p in root.iterdir() if p.is_dir()) if root.exists() else []
if not dirs:
    errors.append("no skills found in skills/")

for d in dirs:
    f = d / "SKILL.md"
    if not f.is_file():
        errors.append(f"{d}: missing SKILL.md")
        continue
    text = f.read_text(encoding="utf-8")
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    if not m:
        errors.append(f"{f}: missing YAML frontmatter")
        continue
    fm = {}
    for line in m.group(1).splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            fm[k.strip()] = v.strip()
    name, desc = fm.get("name", ""), fm.get("description", "")
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) or len(name) > 64:
        errors.append(f"{f}: name must be kebab-case, max 64 chars (got {name!r})")
    if name != d.name:
        errors.append(f"{f}: name {name!r} must equal directory name {d.name!r}")
    if not desc:
        errors.append(f"{f}: description is required")
    elif len(desc) > 1024:
        errors.append(f"{f}: description longer than 1024 chars")

versions = {}
for p in (".claude-plugin/plugin.json", ".claude-plugin/marketplace.json"):
    try:
        data = json.load(open(p, encoding="utf-8"))
    except Exception as e:
        errors.append(f"{p}: {e}")
        continue
    versions[p] = data.get("version") or data["plugins"][0].get("version")
if len(set(versions.values())) > 1:
    errors.append(f"version mismatch between manifests: {versions}")

if errors:
    print("\n".join("ERROR " + e for e in errors))
    sys.exit(1)
print(f"OK: {len(dirs)} skill(s), manifests consistent (version {next(iter(versions.values()), '?')})")
PY
