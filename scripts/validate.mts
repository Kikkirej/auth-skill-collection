/** Validate every skills/<name>/SKILL.md, its docs page, the auth policy and the plugin manifests. */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkDefinition, parameters, readSchema, SCOPES } from "../skills/auth-policy/scripts/policy.mts";

process.chdir(dirname(dirname(fileURLToPath(import.meta.url))));

const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/;
const PARAMETERS = parameters(readSchema());
const errors = checkDefinition().map((e) => `auth-policy: ${e}`);

function checkPolicySection(file: string, text: string): void {
  const section = text.split(/^(?=## )/m).find((s) => s.startsWith("## Policy\n"));
  if (!section) {
    errors.push(`${file}: missing '## Policy' section (see README, Adding a skill)`);
    return;
  }
  if (!section.includes("../auth-policy/SKILL.md")) {
    errors.push(`${file}: Policy section must link to ../auth-policy/SKILL.md`);
  }
  const listed = (label: string) =>
    section.match(new RegExp(`^${label}:(.*)$`, "m"))?.[1].split(",").map((v) => v.replace(/^[ `]+|[ `]+$/g, "")) ?? [];
  const scopes = listed("Policy scope");
  if (!scopes.length || scopes.some((s) => !SCOPES.includes(s))) {
    errors.push(`${file}: 'Policy scope:' must list some of ${SCOPES.join(", ")} (got '${scopes.join(", ")}')`);
  }
  for (const key of listed("Policy keys")) {
    const matches = [...PARAMETERS].filter(([path]) => path === key || path.startsWith(key + "."));
    if (!matches.length) {
      errors.push(`${file}: unknown policy key '${key}'`);
    } else if (!matches.some(([, sub]) => sub["x-scope"]!.some((s) => scopes.includes(s)))) {
      errors.push(`${file}: policy key '${key}' is outside the scope '${scopes.join(", ")}'`);
    }
  }
}

/** Frontmatter as flat keys; nested ones look like 'metadata.version'. */
function readFrontmatter(text: string): Map<string, string> | undefined {
  const block = text.match(/^---\n(.*?)\n---\n/s);
  if (!block) return undefined;
  const result = new Map<string, string>();
  let section = "";
  for (const line of block[1].split("\n")) {
    const colon = line.indexOf(":");
    if (colon < 0) continue;
    const key = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim().replace(/^["']+|["']+$/g, "");
    if (line.startsWith(" ")) {
      if (section) result.set(`${section}.${key}`, value);
    } else {
      section = value ? "" : key;
      result.set(key, value);
    }
  }
  return result;
}

const names = existsSync("skills")
  ? readdirSync("skills", { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort() : [];
if (!names.length) errors.push("no skills found in skills/");

for (const folder of names) {
  const file = `skills/${folder}/SKILL.md`;
  if (!existsSync(file)) {
    errors.push(`skills/${folder}: missing SKILL.md`);
    continue;
  }
  const text = readFileSync(file, "utf8").replaceAll("\r\n", "\n");
  const frontmatter = readFrontmatter(text);
  if (!frontmatter) {
    errors.push(`${file}: missing YAML frontmatter`);
    continue;
  }
  const name = frontmatter.get("name") ?? "", description = frontmatter.get("description") ?? "";
  if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(name) || name.length > 64) {
    errors.push(`${file}: name must be kebab-case, max 64 chars (got '${name}')`);
  }
  if (!name.startsWith("auth-")) errors.push(`${file}: name must start with 'auth-' (got '${name}')`);
  if (name !== folder) errors.push(`${file}: name '${name}' must equal directory name '${folder}'`);
  if (!SEMVER.test(frontmatter.get("metadata.version") ?? "")) {
    errors.push(`${file}: metadata.version must be a semantic version like 1.0.0`);
  }
  if (!description) errors.push(`${file}: description is required`);
  else if (description.length > 1024) errors.push(`${file}: description longer than 1024 chars`);
  if (folder !== "auth-policy") checkPolicySection(file, text);
  if (!existsSync(`docs/skills/${folder}.html`)) {
    errors.push(`skills/${folder}: missing docs page docs/skills/${folder}.html`);
  }
}

for (const page of readdirSync("docs/skills").filter((f) => f.endsWith(".html")).sort()) {
  if (!names.includes(page.slice(0, -".html".length))) errors.push(`docs/skills/${page}: no skill with this name`);
}

const versions = new Map<string, unknown>();
for (const file of ["plugin.json", "marketplace.json"]) {
  const path = join(".claude-plugin", file);
  try {
    const data = JSON.parse(readFileSync(path, "utf8"));
    versions.set(path, data.version ?? data.plugins[0].version);
  } catch (error) {
    errors.push(`${path}: ${(error as Error).message}`);
  }
}
for (const [path, version] of versions) {
  if (typeof version !== "string" || !SEMVER.test(version)) {
    errors.push(`${path}: version '${version}' is not a semantic version`);
  }
}
if (new Set(versions.values()).size > 1) {
  errors.push(`version mismatch between manifests: ${[...versions].map(([p, v]) => `${p} ${v}`).join(", ")}`);
}

if (errors.length) {
  console.log(errors.map((e) => `ERROR ${e}`).join("\n"));
  process.exitCode = 1;
} else {
  console.log(`OK: ${names.length} skill(s), manifests consistent (version ${[...versions.values()][0]})`);
}
