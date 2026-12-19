#!/usr/bin/env python3
"""Build the GitHub Pages site into _site/ from docs/ and skills/*/SKILL.md."""
import html, pathlib, re, shutil

root = pathlib.Path(__file__).resolve().parent.parent
out = root / "_site"
shutil.rmtree(out, ignore_errors=True)
out.mkdir()

rows = []
for f in sorted((root / "skills").glob("*/SKILL.md")):
    m = re.match(r"---\n(.*?)\n---\n", f.read_text(encoding="utf-8"), re.S)
    fm = dict(l.split(":", 1) for l in m.group(1).splitlines() if ":" in l and not l.startswith(" "))
    name, desc = fm["name"].strip(), fm["description"].strip()
    link = f"https://github.com/Kikkirej/auth-skill-collection/tree/main/skills/{name}"
    rows.append(f'<tr><td><a href="{link}"><code>{html.escape(name)}</code></a></td><td>{html.escape(desc)}</td></tr>')

page = (root / "docs/index.template.html").read_text(encoding="utf-8")
(out / "index.html").write_text(page.replace("<!--SKILLS-->", "\n".join(rows)), encoding="utf-8")
shutil.copy(root / "docs/style.css", out / "style.css")
(out / ".nojekyll").touch()
print(f"built {out} with {len(rows)} skill(s)")
