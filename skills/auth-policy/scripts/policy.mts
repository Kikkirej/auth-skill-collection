#!/usr/bin/env node
/**
 * Show or check the auth policy that applies to a project.
 *
 * Layers: shipped default < shared policy < project policy.
 * Needs Node.js 22.18+ or Bun, and git only for a shared policy in a git repository. See ../SKILL.md for the rules.
 */
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { isRemote, loadRemote } from "./remote.mts";

const SCRIPT = realpathSync(fileURLToPath(import.meta.url));
export const REFERENCES = join(dirname(dirname(SCRIPT)), "references");
const FILE_NAME = "auth-policy.json";
export const SCOPES = ["client", "provider", "api", "account", "keycloak"];
/** Scopes for one product. Left out unless they are asked for or a policy file has a section with this name. */
export const PRODUCT_SCOPES = ["keycloak"];
const META = ["$schema", "schemaVersion", "extends", "exceptions"];
const KEYWORDS = [
  "$schema", "title", "description", "type", "properties", "additionalProperties", "required",
  "items", "enum", "pattern", "minimum", "maximum", "minLength", "minItems", "uniqueItems",
  "x-scope", "x-stricter", "x-order", "x-maxDuration",
];
const STRICTER = ["lower", "higher", "true", "false", "fewer", "more", "order"];
// The first value must not exceed the second; null means no limit.
const ORDERED_PAIRS = [
  ["session.idleTimeout", "session.absoluteTimeout"],
  ["tokens.refreshTokenIdleLifetime", "tokens.refreshTokenMaxLifetime"],
  ["password.minLength", "password.maxLengthAtLeast"],
] as const;

export type Json = null | boolean | number | string | Json[] | JsonObject;
export type JsonObject = { [key: string]: Json };
/** The subset of JSON Schema used by policy.schema.json. */
export type Schema = {
  type: string | string[];
  description?: string;
  properties?: Record<string, Schema>;
  items?: Schema;
  required?: string[];
  enum?: string[];
  pattern?: string;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  minItems?: number;
  uniqueItems?: boolean;
  "x-scope"?: string[];
  "x-stricter"?: string;
  "x-order"?: (string | string[])[];
  "x-maxDuration"?: string;
};
export type Layer = { name: string; path: string; data: JsonObject };
type Report = { errors: string[]; warnings: string[] };
type Evaluation = Report & { values: Map<string, Json>; sources: Map<string, string>; accepted: string[] };

/** The policy cannot be read at all, for example broken JSON or a missing shared file. */
export class PolicyError extends Error {}

const isObject = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const isFile = (path: string) => statSync(path, { throwIfNoEntry: false })?.isFile() ?? false;

/** Own property or undefined, so that keys like "constructor" are not found on the prototype. */
function own<T>(object: Record<string, T>, key: string): T | undefined {
  return Object.hasOwn(object, key) ? object[key] : undefined;
}

/** Compact JSON with a space after commas and colons. */
export function show(value: Json): string {
  if (Array.isArray(value)) return `[${value.map(show).join(", ")}]`;
  if (isObject(value)) return `{${Object.entries(value).map(([k, v]) => `${JSON.stringify(k)}: ${show(v)}`).join(", ")}}`;
  return JSON.stringify(value);
}

/** JSON.parse silently keeps the last of several equal keys. Expects valid JSON. */
function duplicateKey(text: string): string | undefined {
  const open: Set<string>[] = [];
  for (const [token, key] of text.matchAll(/("(?:[^"\\]|\\.)*")\s*:|"(?:[^"\\]|\\.)*"|[{}]/g)) {
    if (token === "{") open.push(new Set());
    else if (token === "}") open.pop();
    else if (key !== undefined) {
      const name: string = JSON.parse(key);
      const keys = open.at(-1)!;
      if (keys.has(name)) return name;
      keys.add(name);
    }
  }
  return undefined;
}

export const readJson = (path: string) => parseJson(path, () => readFileSync(path));

function parseJson(path: string, read: () => Uint8Array): JsonObject {
  let data: Json;
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(read()); // also drops a byte order mark
    data = JSON.parse(text);
    const duplicate = duplicateKey(text);
    if (duplicate !== undefined) throw new Error(`duplicate key '${duplicate}'`);
  } catch (error) {
    throw new PolicyError(`${path}: ${(error as Error).message}`);
  }
  if (!isObject(data)) throw new PolicyError(`${path}: must contain a JSON object`);
  return data;
}

export const readSchema = () => readJson(join(REFERENCES, "policy.schema.json")) as unknown as Schema;

function seconds(text: string): number {
  const [days, hours, minutes, secs] = ["D", "H", "M", "S"].map((unit) =>
    Number(text.match(new RegExp(`(\\d+)${unit}`))?.[1] ?? 0));
  return ((days * 24 + hours) * 60 + minutes) * 60 + secs;
}

function isType(value: Json, name: string): boolean {
  switch (name) {
    case "null": return value === null;
    case "array": return Array.isArray(value);
    case "object": return isObject(value);
    case "integer": return Number.isInteger(value);
    default: return typeof value === name;
  }
}

/** Check a value against the subset of JSON Schema used by policy.schema.json. */
function problems(value: Json, schema: Schema, path: string): string[] {
  const types = [schema.type].flat();
  if (!types.some((t) => isType(value, t))) return [`${path}: expected ${types.join(" or ")}, got ${show(value)}`];
  const found: string[] = [];
  if (schema.enum && !schema.enum.includes(value as string)) {
    found.push(`${path}: ${show(value)} is not allowed; use one of ${show(schema.enum)}`);
  }
  if (typeof value === "string") {
    const limit = schema["x-maxDuration"];
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) {
      const hint = schema.pattern.startsWith("^P") ? " (durations look like PT15M or P30D)" : "";
      found.push(`${path}: ${show(value)} has the wrong format${hint}`);
    } else if (limit && seconds(value) > seconds(limit)) {
      found.push(`${path}: ${value} is above the fixed limit of ${limit}`);
    }
    if (value.length < (schema.minLength ?? 0)) found.push(`${path}: must not be empty`);
  } else if (typeof value === "number") {
    if (value < (schema.minimum ?? value)) found.push(`${path}: ${value} is below the fixed minimum of ${schema.minimum}`);
    if (value > (schema.maximum ?? value)) found.push(`${path}: ${value} is above the fixed maximum of ${schema.maximum}`);
  } else if (Array.isArray(value)) {
    if (value.length < (schema.minItems ?? 0)) found.push(`${path}: needs at least ${schema.minItems} entry`);
    if (schema.uniqueItems && new Set(value.map(show)).size < value.length) found.push(`${path}: contains duplicates`);
    value.forEach((item, index) => found.push(...problems(item, schema.items!, `${path}[${index}]`)));
  } else if (isObject(value)) {
    for (const key of schema.required ?? []) {
      if (!Object.hasOwn(value, key)) found.push(`${path}: missing '${key}'`);
    }
    for (const [key, item] of Object.entries(value)) {
      const sub = own(schema.properties!, key);
      found.push(...(sub ? problems(item, sub, `${path}.${key}`) : [`${path}: unknown key '${key}'`]));
    }
  }
  return found;
}

/** Map every policy parameter ('password.minLength') to its schema. */
export function parameters(schema: Schema, prefix = ""): Map<string, Schema> {
  const result = new Map<string, Schema>();
  for (const [key, sub] of Object.entries(schema.properties!)) {
    if (!prefix && META.includes(key)) continue;
    const path = prefix + key;
    if (sub.type === "object") parameters(sub, path + ".").forEach((s, p) => result.set(p, s));
    else result.set(path, sub);
  }
  return result;
}

/** Is `value` less strict than `old`? Both must be valid for the schema. */
export function weaker(value: Json, old: Json, schema: Schema): boolean {
  const rule = schema["x-stricter"];
  if (rule === undefined || show(value) === show(old)) return false;
  if (rule === "true" || rule === "false") return value !== (rule === "true");
  if (rule === "fewer") return !(value as Json[]).every((v) => (old as Json[]).includes(v));
  if (rule === "more") return !(old as Json[]).every((v) => (value as Json[]).includes(v));
  if (rule === "order") {
    const rank = (v: Json) => schema["x-order"]!.findIndex((level) => [level].flat().includes(v as string));
    return rank(value) < rank(old);
  }
  if (value === null || old === null) return value === null; // null means no limit
  const [a, b] = [value, old].map((v) => (typeof v === "string" ? seconds(v) : (v as number)));
  return rule === "lower" ? a > b : a < b;
}

/** Nearest auth-policy.json or .auth/auth-policy.json up to the repository root; outside a repository only in `start`. */
function findProject(start: string): string | undefined {
  const folders = [realpathSync(start)];
  while (dirname(folders.at(-1)!) !== folders.at(-1)) folders.push(dirname(folders.at(-1)!));
  const root = Math.max(folders.findIndex((folder) => existsSync(join(folder, ".git"))), 0);
  for (const folder of folders.slice(0, root + 1)) {
    const found = [join(folder, FILE_NAME), join(folder, ".auth", FILE_NAME)].filter(isFile);
    if (found.length > 1) throw new PolicyError(`two project policies: ${found.join(" and ")}; keep only one`);
    if (found.length) return found[0];
  }
  return undefined;
}

/** Leaves ".." to the operating system, which resolves it correctly behind symlinks. */
function resolvePath(text: string, base: string, home: string): string {
  if (text.startsWith("~/")) return join(home, text.slice(2));
  return isAbsolute(text) ? text : base + sep + text;
}

/** Read a shared policy from a path or a remote address. */
async function readShared(source: string, base: string, home: string, origin: string): Promise<Layer> {
  if (!isRemote(source)) {
    const path = resolvePath(source, base, home);
    if (!isFile(path)) throw new PolicyError(`shared policy not found: ${path} (from ${origin})`);
    return { name: "shared", path, data: readJson(path) };
  }
  try {
    const { label, content } = await loadRemote(source);
    return { name: "shared", path: label, data: parseJson(label, () => content) };
  } catch (error) {
    throw new PolicyError(`shared policy not loaded (from ${origin}): ${(error as Error).message}\n`
      + "You can provide the file yourself: save a copy of the shared policy and add --shared FILE");
  }
}

/** Return the layers from weakest to strongest precedence. `sharedSource` replaces the configured shared policy. */
export async function loadLayers(
  cwd: string, projectFile?: string, env: Record<string, string | undefined> = process.env, home = homedir(),
  sharedSource?: string,
): Promise<Layer[]> {
  const layers: Layer[] = [];
  const project = projectFile ? resolvePath(projectFile, cwd, home) : findProject(cwd);
  if (project) layers.push({ name: "project", path: project, data: readJson(project) });

  let shared: Layer | undefined;
  const extended = layers.length ? own(layers[0].data, "extends") : undefined;
  const homePolicy = join(home, ".auth-policy", FILE_NAME);
  if (sharedSource !== undefined) {
    if (!sharedSource) throw new PolicyError("--shared must not be empty");
    shared = await readShared(sharedSource, cwd, home, "--shared");
  } else if (project && extended !== undefined && extended !== null) {
    if (typeof extended !== "string" || !extended || extended.includes("\\")) {
      throw new PolicyError(`${project}: 'extends' must be a path with forward slashes or a remote address`);
    }
    shared = await readShared(extended, dirname(project), home, `'extends' in ${project}`);
  } else if (env.AUTH_POLICY_SHARED) {
    shared = await readShared(env.AUTH_POLICY_SHARED, cwd, home, "AUTH_POLICY_SHARED");
  } else if (isFile(homePolicy)) {
    shared = await readShared(homePolicy, cwd, home, "home folder");
  }
  if (shared) {
    if (Object.hasOwn(shared.data, "extends")) throw new PolicyError(`${shared.path}: a shared policy cannot use 'extends'`);
    const same = project && isFile(shared.path) && realpathSync(shared.path) === realpathSync(project);
    if (!same) layers.unshift(shared);
  }

  const shipped = join(REFERENCES, "default-policy.json");
  layers.unshift({ name: "default", path: shipped, data: readJson(shipped) });
  for (const { path, data } of layers) {
    if (own(data, "schemaVersion") !== 1) throw new PolicyError(`${path}: 'schemaVersion' must be 1`);
  }
  return layers;
}

/** Validate the wanted parameters in one layer and return them by path. */
function collect(
  data: JsonObject, schema: Schema, wanted: Set<string>, full: boolean, label: string, report: Report, prefix = "",
): Map<string, Json> {
  const values = new Map<string, Json>();
  const isWanted = (section: string) => [...wanted].some((p) => p.startsWith(section));
  for (const [key, value] of Object.entries(data)) {
    const path = prefix + key;
    if (!prefix && META.includes(key)) continue;
    const sub = own(schema.properties!, key);
    if (!sub) {
      if (prefix && isWanted(prefix)) report.errors.push(`${label}: ${path}: unknown parameter`);
      // Sections without a scope: an error in a full check, a hint in a narrowed one.
      else if (!prefix) (full ? report.errors : report.warnings).push(`${label}: ${path}: unknown section`);
    } else if (sub.type === "object") {
      if (!isWanted(path + ".")) continue;
      if (isObject(value)) {
        collect(value, sub, wanted, full, label, report, path + ".").forEach((v, p) => values.set(p, v));
      } else report.errors.push(`${label}: ${path}: expected object`);
    } else if (wanted.has(path)) {
      const found = problems(value, sub, path);
      report.errors.push(...found.map((p) => `${label}: ${p}`));
      if (!found.length) values.set(path, value);
    }
  }
  return values;
}

/** Local date as YYYY-MM-DD, which compares correctly as text. */
function localDate(date = new Date()): string {
  const two = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())}`;
}

function isDate(text: string): boolean {
  const date = new Date(`${text}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(text);
}

/** Map the path of each exception recorded in one layer to whether it is still valid. */
function readExceptions(
  data: JsonObject, schema: Schema, known: Map<string, Schema>, wanted: Set<string>, full: boolean,
  label: string, today: string, errors: string[],
): Map<string, boolean> {
  const result = new Map<string, boolean>();
  const entries = own(data, "exceptions") ?? (Object.hasOwn(data, "exceptions") ? null : []);
  if (!Array.isArray(entries)) {
    errors.push(`${label}: exceptions: expected array`);
    return result;
  }
  entries.forEach((entry, index) => {
    const path = isObject(entry) ? own(entry, "path") : undefined;
    if (!full && !(typeof path === "string" && wanted.has(path))) return;
    const where = `exceptions[${index}]`;
    const found = problems(entry, schema.properties!.exceptions.items!, where);
    let valid = true;
    if (!found.length) {
      if (!known.has(path as string)) found.push(`${where}: unknown parameter '${path}'`);
      const expires = own(entry as JsonObject, "expires") as string | undefined;
      if (expires !== undefined) {
        if (!isDate(expires)) found.push(`${where}: ${expires} is not a date`);
        valid = expires >= today;
      }
    }
    errors.push(...found.map((p) => `${label}: ${p}`));
    if (!found.length) result.set(path as string, result.get(path as string) || valid);
  });
  return result;
}

/** Merge and check. `today` is a date like 2027-01-31. */
export function evaluate(layers: Layer[], scopes: string[] = [], keys: string[] = [], today = localDate()): Evaluation {
  const schema = readSchema();
  const known = parameters(schema);
  const matches = (path: string, key: string) => path === key || path.startsWith(key + ".");
  for (const key of keys) {
    if (![...known.keys()].some((p) => matches(p, key))) throw new PolicyError(`unknown parameter or section: ${key}`);
  }
  const unused = PRODUCT_SCOPES.filter((scope) => !layers.some(({ name, data }) => name !== "default" && Object.hasOwn(data, scope)));
  const inScope = (sub: Schema) => sub["x-scope"]!.some((s) => (scopes.length ? scopes.includes(s) : keys.length || !unused.includes(s)));
  const wanted = new Set([...known].filter(([path, sub]) =>
    inScope(sub) && (!keys.length || keys.some((key) => matches(path, key)))).map(([path]) => path));
  const full = (!scopes.length && !keys.length) || wanted.size === known.size;

  const values = new Map<string, Json>();
  const sources = new Map<string, string>();
  const errors: string[] = [], warnings: string[] = [], accepted: string[] = [];
  for (const { name, data } of layers) {
    const layer = collect(data, schema, wanted, full, name, { errors, warnings });
    const exceptions = readExceptions(data, schema, known, wanted, full, name, today, errors);
    for (const [path, value] of layer) {
      const old = values.get(path);
      if (old !== undefined && weaker(value, old, known.get(path)!)) {
        const text = `${name}: ${path}: ${show(value)} is weaker than ${show(old)} (${sources.get(path)})`;
        if (exceptions.get(path)) accepted.push(text);
        else warnings.push(text + (exceptions.has(path) ? "; exception expired" : "; no exception recorded"));
      }
      if (old === undefined || show(value) !== show(old)) {
        values.set(path, value);
        sources.set(path, name);
      }
    }
  }
  for (const [low, high] of ORDERED_PAIRS) {
    const a = values.get(low), b = values.get(high);
    if (a === undefined || b === undefined || b === null) continue;
    const amount = (v: Json) => (typeof v === "string" ? seconds(v) : (v as number));
    if (a === null || amount(a) > amount(b)) errors.push(`${low} (${show(a)}) must not exceed ${high} (${show(b)})`);
  }
  if (values.get("session.cookieHostPrefix") && values.get("session.cookieSecure") === false) {
    errors.push("session.cookieHostPrefix needs session.cookieSecure");
  }
  const ordered = new Map([...known.keys()].filter((p) => values.has(p)).map((p) => [p, values.get(p)!]));
  return { values: ordered, sources, errors, warnings, accepted };
}

/** Check the shipped schema and default themselves; used by scripts/validate.mts. */
export function checkDefinition(): string[] {
  const schema = readSchema();
  const errors: string[] = [];
  const walk = (node: Schema, path: string) => {
    for (const key of Object.keys(node)) {
      if (!KEYWORDS.includes(key)) errors.push(`schema ${path}: unsupported keyword '${key}'`);
    }
    for (const [key, sub] of Object.entries(node.properties ?? {})) walk(sub, `${path}.${key}`);
    if (node.items) walk(node.items, `${path}[]`);
  };
  walk(schema, "$");
  const known = parameters(schema);
  for (const [path, sub] of known) {
    if (!sub["x-scope"]?.length || sub["x-scope"].some((s) => !SCOPES.includes(s))) {
      errors.push(`schema ${path}: needs x-scope with values from ${SCOPES.join(", ")}`);
    }
    if (!sub.description) errors.push(`schema ${path}: needs a description`);
    if (!STRICTER.includes(sub["x-stricter"] ?? "lower")) {
      errors.push(`schema ${path}: unknown x-stricter '${sub["x-stricter"]}'`);
    }
    if (sub["x-stricter"] === "order"
      && show((sub["x-order"] ?? []).flat().sort()) !== show([...(sub.enum ?? [])].sort())) {
      errors.push(`schema ${path}: x-order must list every enum value once`);
    }
  }
  const path = join(REFERENCES, "default-policy.json");
  const result = evaluate([{ name: "default", path, data: readJson(path) }], SCOPES);
  errors.push(...result.errors);
  for (const p of known.keys()) if (!result.values.has(p)) errors.push(`default: ${p}: missing`);
  return errors;
}

const USAGE = `Usage: policy.mts show|check [options]

Show or check the auth policy that applies to a project.

  --scope SCOPE   only this scope: ${SCOPES.join(", ")} (repeatable);
                  without it, keycloak is included only if a policy file has a keycloak section
  --key PATH      only this parameter or section, e.g. tokens or password.minLength (repeatable)
  --project FILE  project policy to use instead of searching for one
  --shared SOURCE shared policy to use instead of the configured one: a file,
                  https://HOST/PATH or git+REMOTE#REF:PATH
  --strict        also fail on weaker values without a valid exception
  -h, --help      show this help`;

function parseCommand(args: string[]) {
  const { values: options, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      scope: { type: "string", multiple: true, default: [] },
      key: { type: "string", multiple: true, default: [] },
      project: { type: "string" },
      shared: { type: "string" },
      strict: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (!options.help) {
    if (positionals.length !== 1 || !["show", "check"].includes(positionals[0])) {
      throw new Error("expected one command: show or check");
    }
    const unknown = options.scope.find((s) => !SCOPES.includes(s));
    if (unknown !== undefined) throw new Error(`unknown scope '${unknown}'; use one of ${SCOPES.join(", ")}`);
  }
  return { ...options, command: positionals[0] };
}

async function main(args: string[]): Promise<number> {
  let options: ReturnType<typeof parseCommand>;
  try {
    options = parseCommand(args);
  } catch (error) {
    console.error(`${USAGE}\n\nERROR ${(error as Error).message}`);
    return 2;
  }
  if (options.help) {
    console.log(USAGE);
    return 0;
  }
  let layers: Layer[], result: Evaluation;
  try {
    layers = await loadLayers(process.cwd(), options.project, process.env, homedir(), options.shared);
    result = evaluate(layers, options.scope, options.key);
  } catch (error) {
    if (!(error instanceof PolicyError)) throw error;
    console.error(`ERROR ${error.message}`);
    return 1;
  }
  const { values, sources, errors, warnings, accepted } = result;
  for (const { name, path } of layers) console.log(`# ${name}: ${path}`);
  if (options.command === "show") {
    for (const [path, value] of values) console.log(`${path} = ${show(value)}  [${sources.get(path)}]`);
  }
  for (const text of accepted) console.log(`ACCEPTED ${text}`);
  for (const text of warnings) console.log(`WARNING ${text}`);
  for (const text of errors) console.log(`ERROR ${text}`);
  if (!errors.length && !warnings.length && options.command === "check") {
    console.log(`OK: ${values.size} parameter(s) checked`);
  }
  return errors.length || (options.strict && warnings.length) ? 1 : 0;
}

// Skills are often installed as links, so compare real paths.
if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === SCRIPT) {
  process.exitCode = await main(process.argv.slice(2));
}
