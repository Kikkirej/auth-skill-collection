#!/usr/bin/env python3
"""Build the GitHub Pages site into _site/ from docs/ and skills/."""
import html, json, pathlib, re, shutil

root = pathlib.Path(__file__).resolve().parent.parent
out = root / "_site"
shutil.rmtree(out, ignore_errors=True)
(out / "skills").mkdir(parents=True)


def read(path):
    return (root / path).read_text(encoding="utf-8")


def write(path, text):
    (out / path).write_text(text, encoding="utf-8")


def policy_tables():
    """One table per section of the policy schema, with the shipped defaults."""
    folder = "skills/auth-policy/references/"
    schema, default = json.loads(read(folder + "policy.schema.json")), json.loads(read(folder + "default-policy.json"))

    def show(value):
        if isinstance(value, list):
            return ", ".join(f"<code>{html.escape(v)}</code>" for v in value) or "none"
        return f"<code>{html.escape(value if isinstance(value, str) else json.dumps(value))}</code>"

    def stricter(sub):
        rule = sub.get("x-stricter")
        if rule == "order":
            return " &lt; ".join(" / ".join(l) if isinstance(l, list) else l for l in sub["x-order"])
        return f"<code>{rule}</code>" if rule in ("true", "false") else rule or "-"

    def rows(node, values, prefix=""):
        for key, sub in node["properties"].items():
            if sub["type"] == "object":
                yield from rows(sub, values[key], prefix + key + ".")
                continue
            allowed = sub.get("enum") or sub.get("items", {}).get("enum")
            text = html.escape(sub["description"]) + (f" Allowed: {show(allowed)}." if allowed else "")
            yield (f"<tr><td><code>{prefix}{key}</code></td><td>{show(values[key])}</td><td>{stricter(sub)}</td>"
                   f"<td>{', '.join(sub['x-scope'])}</td><td>{text}</td></tr>")

    parts = []
    for name, sub in schema["properties"].items():
        if sub["type"] == "object":
            parts.append(f'<h3 id="{name}"><code>{name}</code></h3>\n<p>{html.escape(sub["description"])}</p>\n'
                         '<div class="scroll"><table>\n<thead><tr><th>Parameter</th><th>Default</th><th>Stricter</th>'
                         "<th>Scopes</th><th>Description</th></tr></thead>\n<tbody>\n"
                         + "\n".join(rows(sub, default[name])) + "\n</tbody>\n</table></div>")
    return "\n".join(parts)


table = []
for f in sorted((root / "skills").glob("*/SKILL.md")):
    m = re.match(r"---\n(.*?)\n---\n", f.read_text(encoding="utf-8"), re.S)
    lines = m.group(1).splitlines()
    fm = dict(l.split(":", 1) for l in lines if ":" in l and not l.startswith(" "))
    ver = next((l.split(":", 1)[1].strip() for l in lines if l.strip().startswith("version:")), "")
    name, desc = fm["name"].strip(), fm["description"].strip()
    table.append(f'<tr><td><a href="skills/{name}.html"><code>{html.escape(name)}</code></a></td><td>{html.escape(ver)}</td><td>{html.escape(desc)}</td></tr>')
    page = read("docs/skill.template.html")
    for marker, text in {
        "NAME": html.escape(name),
        "VERSION": html.escape(ver),
        "DESCRIPTION": html.escape(desc),
        "SOURCE": f"https://github.com/Kikkirej/auth-skill-collection/blob/main/skills/{name}/SKILL.md",
        "CONTENT": read(f"docs/skills/{name}.html"),
        "POLICY-PARAMETERS": policy_tables() if name == "auth-policy" else "",
    }.items():
        page = page.replace(f"<!--{marker}-->", text)
    write(f"skills/{name}.html", page)

write("index.html", read("docs/index.template.html").replace("<!--SKILLS-->", "\n".join(table)))
shutil.copy(root / "docs/style.css", out / "style.css")
(out / ".nojekyll").touch()
print(f"built {out} with {len(table)} skill(s)")
