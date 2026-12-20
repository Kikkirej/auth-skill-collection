/** Build the GitHub Pages site into _site/ from docs/ and skills/. */
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  evaluate, parameters, readSchema, SCOPES, type Json, type JsonObject, type Layer, type Schema,
} from "../skills/auth-policy/scripts/policy.mts";
import { NOT_IN_PLUGIN_ZIP } from "./build-plugin.mts";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const out = join(root, "_site");
rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "skills"), { recursive: true });

const read = (path: string) => readFileSync(join(root, path), "utf8").replaceAll("\r\n", "\n");
const write = (path: string, text: string) => writeFileSync(join(out, path), text);

const ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" };
const escape = (text: string) => text.replace(/[&<>"']/g, (c) => ESCAPES[c]);

const fill = (template: string, values: Record<string, string>) =>
  Object.entries(values).reduce((text, [marker, value]) => text.replaceAll(`<!--${marker}-->`, () => value), template);

const schema = readSchema();
const defaults: JsonObject = JSON.parse(read("skills/auth-policy/references/default-policy.json"));
const known = parameters(schema);

/** 'PT10M' as '10 minutes'; undefined for everything that is not a duration. */
function duration(value: Json): string | undefined {
  if (typeof value !== "string" || !/^P(?=.)(\d+D)?(T(?=.)(\d+H)?(\d+M)?(\d+S)?)?$/.test(value)) return undefined;
  const units: Record<string, string> = { D: "day", H: "hour", M: "minute", S: "second" };
  return [...value.matchAll(/(\d+)([DHMS])/g)]
    .map(([, amount, unit]) => `${amount} ${units[unit]}${amount === "1" ? "" : "s"}`).join(" ");
}

const code = (value: Json): string =>
  Array.isArray(value) ? value.map(code).join(", ") || "none"
    : `<code>${escape(typeof value === "string" ? value : JSON.stringify(value))}</code>`;

/** Which direction makes a value stricter, as a sentence. */
function stricter(sub: Schema): string {
  switch (sub["x-stricter"]) {
    case undefined: return "";
    case "lower": return sub.pattern ? "Shorter is stricter." : "Lower is stricter.";
    case "higher": return sub.pattern ? "Longer is stricter." : "Higher is stricter.";
    case "fewer": return "Fewer entries are stricter.";
    case "more": return "More entries are stricter.";
    case "order":
      return `From weakest to strictest: ${sub["x-order"]!.map((level) => [level].flat().map(code).join(" or ")).join(", ")}.`;
    default: return `${code(sub["x-stricter"] === "true")} is stricter.`;
  }
}

/** One table per section of the policy schema, with the shipped defaults. */
function policyTables(): string {
  const rows = (node: Schema, values: JsonObject, path: string, prefix = ""): string[] =>
    Object.entries(node.properties!).flatMap(([key, sub]) => {
      if (sub.type === "object") return rows(sub, values[key] as JsonObject, `${path}.${key}`, `${prefix}${key}.`);
      const allowed = sub["x-stricter"] === "order" ? undefined : sub.enum ?? sub.items?.enum;
      const readable = duration(values[key]);
      const scopes = sub["x-scope"]!;
      return `<tr id="${path}.${key}" data-scope="${scopes.join(" ")}"><td><code>${prefix}${key}</code></td>`
        + `<td>${code(values[key])}${readable ? ` <span>${readable}</span>` : ""}</td>`
        + `<td><p>${escape(sub.description!)}${allowed ? ` Allowed: ${code(allowed)}.` : ""}</p>`
        + `<p>${stricter(sub)} Area: ${scopes.join(", ")}.</p></td></tr>`;
    });

  const sections = Object.entries(schema.properties!).filter(([, sub]) => sub.type === "object");
  const choices = ["all", ...SCOPES].map((scope) =>
    `<label><input type="radio" name="scope" value="${scope}"${scope === "all" ? " checked" : ""}><span>${scope}</span></label>`);
  return `<form class="filter needs-js" id="filter">
<fieldset class="choices"><legend>Area</legend>${choices.join("")}</fieldset>
<label class="search">Find a parameter <input type="search" name="text" autocomplete="off" spellcheck="false"></label>
<p role="status">${known.size} parameters</p>
</form>
<nav class="sections" aria-label="Policy sections">${sections.map(([name]) => `<a href="#${name}">${name}</a>`).join(" ")}</nav>
` + sections.map(([name, sub]) =>
    `<section class="parameters"><h3 id="${name}">${name}</h3>\n<p>${escape(sub.description!)}</p>\n`
    + '<table>\n<thead><tr><th>Parameter</th><th>Default</th><th>Meaning</th></tr></thead>\n<tbody>\n'
    + rows(sub, defaults[name] as JsonObject, name).join("\n") + "\n</tbody>\n</table></section>").join("\n");
}

/** Sample values for the demo on the start page. `undefined` means the layer does not set the parameter. */
const DEMO: { path: string; label: string; shared?: Json; project: (Json | undefined)[]; initial: number; unit?: string }[] = [
  { path: "tokens.accessTokenMaxLifetime", label: "Access token lifetime", shared: "PT5M", project: [undefined, "PT2M", "PT15M", "PT1H"], initial: 2 },
  { path: "session.idleTimeout", label: "Session idle time", shared: "PT30M", project: [undefined, "PT15M", "PT2H"], initial: 0 },
  { path: "password.minLength", label: "Password length", project: [undefined, 20, 12, 6], initial: 0, unit: "characters" },
  { path: "mfa.requiredFor", label: "Who needs MFA", shared: "all", project: [undefined, "admin", "none"], initial: 0 },
];
const WORDS: Record<string, string> = { all: "everyone", admin: "admins", none: "nobody" };

/** Every state of the demo, checked by the real policy helper, so the page cannot drift from it. */
function policyDemo(): string {
  const human = (value: Json, unit?: string) =>
    duration(value) ?? (unit ? `${value} ${unit}` : WORDS[value as string] ?? String(value));
  const layer = (name: string, path: string, value: Json | undefined, extra: JsonObject = {}): Layer => {
    const [section, key] = path.split(".");
    return { name, path: name, data: { schemaVersion: 1, ...(value === undefined ? {} : { [section]: { [key]: value } }), ...extra } };
  };

  const rules = DEMO.map(({ path, label }, index) =>
    `<label><input type="radio" name="rule" value="${path}"${index ? "" : " checked"}><span>${label}</span></label>`);
  const panes = DEMO.map(({ path, shared, project, initial, unit }, index) => {
    const base: Layer[] = [{ name: "default", path: "default", data: defaults }, layer("shared", path, shared)];
    const before = evaluate(base, [], [path]);
    const belowName = before.sources.get(path) === "shared" ? "the shared policy" : "the default";

    const states = project.flatMap((value, option) => [false, true].flatMap((recorded) => {
      const exceptions = recorded ? { exceptions: [{ path, reason: "Legacy system" }] } : {};
      const result = evaluate([...base, layer("project", path, value, exceptions)], [], [path]);
      if (recorded && !result.accepted.length) return [];
      const [kind, text] = result.errors.length
        ? ["error", `No policy can go below ${known.get(path)!.minimum} ${unit}. The check fails.`]
        : result.accepted.length ? ["accepted", `Weaker than ${belowName}, but the reason is on record. No warning.`]
          : result.warnings.length ? ["weaker", `Weaker than ${belowName}. Your agent uses it and warns you.`]
            : value === undefined ? ["same", `The project sets nothing, so ${belowName} applies.`]
              : ["stricter", `Stricter than ${belowName}. No warning.`];
      const output = [
        ...result.accepted.map((t) => `ACCEPTED ${t}`), ...result.warnings.map((t) => `WARNING ${t}`),
        ...result.errors.map((t) => `ERROR ${t}`),
      ].join("\n") || `OK: ${result.values.size} parameter(s) checked`;
      const headline = kind === "error" ? `Not allowed: ${human(value!, unit)}` : `Your agent uses ${human(result.values.get(path)!, unit)}`;
      return [`<div class="state ${kind}" data-option="${option}" data-recorded="${recorded}"`
        + ` data-source="${kind === "error" ? "none" : result.sources.get(path)}"${option === initial && !recorded ? "" : " hidden"}>`
        + `<p class="result">${headline}</p><p>${text}</p><pre data-plain><code>${escape(output)}</code></pre></div>`];
    }));

    const step = (name: string, title: string, value: Json | undefined) =>
      `<li data-layer="${name}"><span>${title}</span> <strong>${value === undefined ? "not set" : human(value, unit)}</strong></li>`;
    const options = project.map((value, option) =>
      `<label><input type="radio" name="${path}" value="${option}"${option === initial ? " checked" : ""}>`
      + `<span>${value === undefined ? "not set" : human(value, unit)}</span></label>`);
    const [section, key] = path.split(".");
    return `<div class="pane" data-rule="${path}"${index ? " hidden" : ""}>
<ol class="layers">
${step("default", "Default", (defaults[section] as JsonObject)[key])}
${step("shared", "Shared by your projects", shared)}
<li data-layer="project"><fieldset class="choices"><legend>This project</legend>${options.join("")}</fieldset></li>
</ol>
<div class="answer">
<div role="status">${states.join("\n")}</div>
<label class="record" hidden><input type="checkbox"> Record a reason for the weaker value</label>
<p class="where">Parameter: <a href="skills/auth-policy.html#${path}"><code>${path}</code></a></p>
</div>
</div>`;
  });
  return `<form class="try" id="try" autocomplete="off">
<fieldset class="choices rules"><legend>Rule</legend>${rules.join("")}</fieldset>
${panes.join("\n")}
<p class="note">Example values. The text in the code box is the output of the real policy check.</p>
</form>`;
}

/** The area table from the auth-policy skill, with the number of parameters per area. */
function scopeRows(): string {
  const skill = read("skills/auth-policy/SKILL.md");
  return SCOPES.map((scope) => {
    const covers = skill.match(new RegExp(`^\\| \`${scope}\` \\| (.*) \\|$`, "m"))?.[1];
    if (!covers) throw new Error(`skills/auth-policy/SKILL.md: scope table has no row for '${scope}'`);
    const count = [...known.values()].filter((sub) => sub["x-scope"]!.includes(scope)).length;
    return `<tr><th scope="row">${scope}</th><td>${escape(covers)}</td>`
      + `<td><a href="skills/auth-policy.html?scope=${scope}#parameters" aria-label="${count} ${scope} parameters">${count}</a></td></tr>`;
  }).join("\n");
}

/** Groups of the skill list on the start page. The end of the name decides; the last group takes the rest. */
const KINDS = [
  { id: "review", title: "Review and check", text: "Look at what you have and write a report.", names: /-(review|check)$/ },
  { id: "debug", title: "Find and fix a problem", text: "Find out why something fails, and get it working again.", names: /-debug$/ },
  { id: "explain", title: "Explain and draw", text: "Understand how a system works and get a diagram.", names: /-explain$/ },
  { id: "setup", title: "Set up and fix", text: "Change your project so that it follows the policy.", names: /-setup$/ },
  { id: "design", title: "Design", text: "Decide how it should work before you build it.", names: /-design$/ },
  { id: "basics", title: "Policy and basics", text: "Set your rules and get the concepts right.", names: /^/ },
].map((kind) => ({ ...kind, rows: [] as string[] }));

for (const folder of readdirSync(join(root, "skills")).sort()) {
  const source = `skills/${folder}/SKILL.md`;
  if (!existsSync(join(root, source))) continue;
  const frontmatter = read(source).match(/^---\n(.*?)\n---\n/s)?.[1] ?? "";
  const field = (pattern: RegExp) => frontmatter.match(pattern)?.[1].trim() ?? "";
  const name = field(/^name:(.*)$/m), version = field(/^\s+version:(.*)$/m);
  const content = read(`docs/skills/${name}.html`);
  // The start page shows the first sentence of the summary and the first example prompt of each docs page.
  // Its search covers the whole summary and all prompts.
  const summary = content.match(/^<p>(.*?)<\/p>/s)?.[1];
  const prompts = content.match(/<ul class="prompts">(.*?)<\/ul>/s)?.[1];
  const example = prompts?.match(/<li>(.*?)<\/li>/s)?.[1];
  if (!summary || !prompts || !example) {
    throw new Error(`docs/skills/${name}.html: must start with a <p> summary and contain a <ul class="prompts"> with an example`);
  }
  const short = summary.match(/^.*?[.!?](?=\s+[A-Z]|$)/s)?.[0] ?? summary;
  const search = `${summary} ${prompts}`.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").replaceAll('"', "&quot;").trim();
  KINDS.find((kind) => kind.names.test(name))!.rows.push(
    `<li data-search="${search}"><h4><a href="skills/${name}.html">${escape(name)}</a></h4>\n`
    + `<p>${short}</p>\n<p class="example">${example}</p></li>`);
  write(`skills/${name}.html`, fill(read("docs/skill.template.html"), {
    NAME: escape(name),
    VERSION: escape(version),
    SUMMARY: escape(summary.replace(/<[^>]+>/g, "")),
    SOURCE: `https://github.com/Kikkirej/auth-skill-collection/blob/main/skills/${name}/SKILL.md`,
    CONTENT: content,
    "POLICY-PARAMETERS": name === "auth-policy" ? policyTables() : "",
  }));
}

const total = KINDS.reduce((sum, { rows }) => sum + rows.length, 0);
const filled = KINDS.filter(({ rows }) => rows.length);
const links = filled.map(({ id, title, rows }) => `<a href="#${id}">${title} <span>${rows.length}</span></a>`);
const groups = filled.map(({ id, title, text, rows }) =>
  `<section class="group" id="${id}">\n<div><h3>${title}</h3>\n<p>${text}</p></div>\n<ul>\n${rows.join("\n")}\n</ul>\n</section>`);

write("index.html", fill(read("docs/index.template.html"), {
  KINDS: links.join("\n"), SKILLS: groups.join("\n"), COUNT: String(total), DEMO: policyDemo(), SCOPES: scopeRows(), TOTAL: String(known.size),
}));
const leftOut = Object.entries(NOT_IN_PLUGIN_ZIP);
write("install.html", fill(read("docs/install.template.html"), {
  COUNT: String(total), INCLUDED: String(total - leftOut.length),
  "LEFT-OUT": leftOut.map(([name, reason]) => `<li><a href="skills/${name}.html">${name}</a>: ${escape(reason)}</li>`).join("\n"),
}));
for (const file of ["style.css", "site.js"]) copyFileSync(join(root, "docs", file), join(out, file));
write(".nojekyll", "");
console.log(`built ${out} with ${total} skill(s)`);
