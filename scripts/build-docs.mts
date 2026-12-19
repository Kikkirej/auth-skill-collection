/** Build the GitHub Pages site into _site/ from docs/ and skills/. */
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Json, JsonObject, Schema } from "../skills/auth-policy/scripts/policy.mts";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const out = join(root, "_site");
rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "skills"), { recursive: true });

const read = (path: string) => readFileSync(join(root, path), "utf8").replaceAll("\r\n", "\n");
const write = (path: string, text: string) => writeFileSync(join(out, path), text);

const ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" };
const escape = (text: string) => text.replace(/[&<>"']/g, (c) => ESCAPES[c]);

/** One table per section of the policy schema, with the shipped defaults. */
function policyTables(): string {
  const folder = "skills/auth-policy/references/";
  const schema: Schema = JSON.parse(read(folder + "policy.schema.json"));
  const defaults: JsonObject = JSON.parse(read(folder + "default-policy.json"));

  const show = (value: Json): string => {
    if (Array.isArray(value)) return value.map(show).join(", ") || "none";
    return `<code>${escape(typeof value === "string" ? value : JSON.stringify(value))}</code>`;
  };
  const stricter = (sub: Schema): string => {
    const rule = sub["x-stricter"];
    if (rule === "order") return sub["x-order"]!.map((level) => [level].flat().join(" / ")).join(" &lt; ");
    return rule === "true" || rule === "false" ? `<code>${rule}</code>` : rule ?? "-";
  };
  const rows = (node: Schema, values: JsonObject, prefix = ""): string[] =>
    Object.entries(node.properties!).flatMap(([key, sub]) => {
      if (sub.type === "object") return rows(sub, values[key] as JsonObject, `${prefix}${key}.`);
      const allowed = sub.enum ?? sub.items?.enum;
      const text = escape(sub.description!) + (allowed ? ` Allowed: ${show(allowed)}.` : "");
      return `<tr><td><code>${prefix}${key}</code></td><td>${show(values[key])}</td><td>${stricter(sub)}</td>`
        + `<td>${sub["x-scope"]!.join(", ")}</td><td>${text}</td></tr>`;
    });

  return Object.entries(schema.properties!).filter(([, sub]) => sub.type === "object").map(([name, sub]) =>
    `<h3 id="${name}"><code>${name}</code></h3>\n<p>${escape(sub.description!)}</p>\n`
    + '<div class="scroll"><table>\n<thead><tr><th>Parameter</th><th>Default</th><th>Stricter</th>'
    + "<th>Scopes</th><th>Description</th></tr></thead>\n<tbody>\n"
    + rows(sub, defaults[name] as JsonObject).join("\n") + "\n</tbody>\n</table></div>").join("\n");
}

const table: string[] = [];
for (const folder of readdirSync(join(root, "skills")).sort()) {
  const source = `skills/${folder}/SKILL.md`;
  if (!existsSync(join(root, source))) continue;
  const frontmatter = read(source).match(/^---\n(.*?)\n---\n/s)?.[1] ?? "";
  const field = (pattern: RegExp) => frontmatter.match(pattern)?.[1].trim() ?? "";
  const name = field(/^name:(.*)$/m), description = field(/^description:(.*)$/m), version = field(/^\s+version:(.*)$/m);
  table.push(`<tr><td><a href="skills/${name}.html"><code>${escape(name)}</code></a></td>`
    + `<td>${escape(version)}</td><td>${escape(description)}</td></tr>`);
  let page = read("docs/skill.template.html");
  for (const [marker, text] of Object.entries({
    NAME: escape(name),
    VERSION: escape(version),
    DESCRIPTION: escape(description),
    SOURCE: `https://github.com/Kikkirej/auth-skill-collection/blob/main/skills/${name}/SKILL.md`,
    CONTENT: read(`docs/skills/${name}.html`),
    "POLICY-PARAMETERS": name === "auth-policy" ? policyTables() : "",
  })) page = page.replaceAll(`<!--${marker}-->`, () => text);
  write(`skills/${name}.html`, page);
}

write("index.html", read("docs/index.template.html").replaceAll("<!--SKILLS-->", () => table.join("\n")));
copyFileSync(join(root, "docs/style.css"), join(out, "style.css"));
write(".nojekyll", "");
console.log(`built ${out} with ${table.length} skill(s)`);
