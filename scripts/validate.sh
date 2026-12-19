#!/usr/bin/env bash
# Validate every skills/*/SKILL.md, its docs page, the auth policy and the plugin manifests.
set -euo pipefail
cd "$(dirname "$0")/.."

# Windows often has only `python` or `py`, and its `python3` may be a stub that does nothing.
for py in python3 python "py -3" ""; do
  [ -n "$py" ] || { echo "ERROR Python 3.8 or newer is required" >&2; exit 1; }
  if [ "$($py -c 'import sys; print(sys.version_info >= (3, 8))' 2>/dev/null | tr -d '\r')" = True ]; then break; fi
done

$py -I - <<'PY'
import importlib.util, json, pathlib, re, sys

errors = []
SEMVER = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("policy", "skills/auth-policy/scripts/policy.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)
errors += [f"auth-policy: {e}" for e in policy.check_definition()]
PARAMETERS = policy.parameters(policy.read_json(policy.REFERENCES / "policy.schema.json"))


def check_policy_section(f, text):
    section = re.search(r"^## Policy\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not section:
        return [f"{f}: missing '## Policy' section (see README, Adding a skill)"]
    found = []
    if "../auth-policy/SKILL.md" not in section[1]:
        found.append(f"{f}: Policy section must link to ../auth-policy/SKILL.md")

    def listed(label):
        line = re.search(rf"^{label}:(.*)$", section[1], re.M)
        return [v.strip(" `") for v in line[1].split(",")] if line else []
    scopes = listed("Policy scope")
    if not scopes or set(scopes) - set(policy.SCOPES):
        found.append(f"{f}: 'Policy scope:' must list some of {', '.join(policy.SCOPES)} (got {scopes})")
    for key in listed("Policy keys"):
        matches = [s for p, s in PARAMETERS.items() if p == key or p.startswith(key + ".")]
        if not matches:
            found.append(f"{f}: unknown policy key {key!r}")
        elif not any(set(s["x-scope"]) & set(scopes) for s in matches):
            found.append(f"{f}: policy key {key!r} is outside the scope {scopes}")
    return found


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
    fm, section = {}, None
    for line in m.group(1).splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip(), v.strip().strip("\"'")
        if line.startswith(" "):
            if section:
                fm[section + "." + k] = v
        else:
            section = k if not v else None
            fm[k] = v
    name, desc = fm.get("name", ""), fm.get("description", "")
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) or len(name) > 64:
        errors.append(f"{f}: name must be kebab-case, max 64 chars (got {name!r})")
    if name != d.name:
        errors.append(f"{f}: name {name!r} must equal directory name {d.name!r}")
    if not SEMVER.fullmatch(fm.get("metadata.version", "")):
        errors.append(f"{f}: metadata.version must be a semantic version like 1.0.0")
    if not desc:
        errors.append(f"{f}: description is required")
    elif len(desc) > 1024:
        errors.append(f"{f}: description longer than 1024 chars")
    if d.name != "auth-policy":
        errors += check_policy_section(f, text)
    if not pathlib.Path("docs/skills", d.name + ".html").is_file():
        errors.append(f"{d}: missing docs page docs/skills/{d.name}.html")

for page in sorted(pathlib.Path("docs/skills").glob("*.html")):
    if not (root / page.stem).is_dir():
        errors.append(f"{page}: no skill with this name")

versions = {}
for p in (".claude-plugin/plugin.json", ".claude-plugin/marketplace.json"):
    try:
        data = json.load(open(p, encoding="utf-8"))
    except Exception as e:
        errors.append(f"{p}: {e}")
        continue
    versions[p] = data.get("version") or data["plugins"][0].get("version")
for p, v in versions.items():
    if not SEMVER.fullmatch(v or ""):
        errors.append(f"{p}: version {v!r} is not a semantic version")
if len(set(versions.values())) > 1:
    errors.append(f"version mismatch between manifests: {versions}")

if errors:
    print("\n".join("ERROR " + e for e in errors))
    sys.exit(1)
print(f"OK: {len(dirs)} skill(s), manifests consistent (version {next(iter(versions.values()), '?')})")
PY
