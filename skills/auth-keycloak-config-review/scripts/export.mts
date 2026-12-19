#!/usr/bin/env node
/**
 * Prepare Keycloak realm exports for a review: find values that look like secrets without printing them,
 * show what is missing, list the effective client settings and write redacted copies.
 *
 * Needs Node.js 22.18+ or Bun and nothing else. Makes no network requests.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

type Json = null | boolean | number | string | Json[] | JsonObject;
type JsonObject = { [key: string]: Json };
export type Leak = { path: string; kind: "secret" | "possible" };

const REDACTED = "<redacted>";
const SECRET_KEY = /secret|passw(or)?d|passphrase|credential|private.?key|api.?key|access.?key|token$/i;
// Keys that match SECRET_KEY but hold settings.
const SETTING_KEY = /passwordless|^passwordPolicy$|^requiredCredentials$|^resetCredentialsFlow$|time$|lifespan$/i;
const SECRET_VALUE = /-----BEGIN [A-Z ]*PRIVATE KEY|:\/\/[^/\s:@]+:[^/\s@]+@|\beyJ[\w-]+\.[\w-]+\.[\w-]+|"d"\s*:\s*"/;
const HARDCODED_VALUE = /(attribute|claim)\.value$/;
const BUILT_IN = new Set([
  "account", "account-console", "admin-cli", "admin-permissions", "broker", "realm-management", "security-admin-console",
]);

const isObject = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const list = (value: Json | undefined): JsonObject[] => (Array.isArray(value) ? value.filter(isObject) : []);
const object = (value: Json | undefined): JsonObject => (isObject(value) ? value : {});

/** Empty, masked by Keycloak, a vault or environment placeholder, or a switch. */
const harmless = (value: string) => /^(\**|true|false|\$\{[^}]+\})$/.test(value.trim());

/** Copy without secrets and without users other than service accounts. */
export function redact(realm: JsonObject): { data: JsonObject; leaks: Leak[]; droppedUsers: number } {
  const leaks: Leak[] = [];
  const visit = (value: Json, key: string, path: string, hardcoded: boolean): Json => {
    if (Array.isArray(value)) return value.map((v, i) => visit(v, key, `${path}[${i}]`, hardcoded));
    if (isObject(value)) {
      const mapper = value.identityProviderMapper ?? value.protocolMapper ?? value.providerId;
      const inside = hardcoded || (typeof mapper === "string" && /hardcoded/i.test(mapper));
      const name = value.clientId ?? value.alias ?? value.name;
      const at = path.endsWith("]") && typeof name === "string" ? `${path.slice(0, path.lastIndexOf("["))}[${name}]` : path;
      return Object.fromEntries(Object.entries(value).map(([k, v]) =>
        // Translated texts have keys such as "passwordLabel"; they are shown to every visitor.
        [k, k === "localizationTexts" ? v : visit(v, k, at ? `${at}.${k}` : k, inside)]));
    }
    if (typeof value !== "string" || harmless(value)) return value;
    const secret = (SECRET_KEY.test(key) && !SETTING_KEY.test(key) && !isAuthenticatorCondition(key, value)) ||
      SECRET_VALUE.test(value);
    if (!secret && !(hardcoded && HARDCODED_VALUE.test(key))) return value;
    leaks.push({ path, kind: secret ? "secret" : "possible" });
    return REDACTED;
  };
  const users = list(realm.users);
  const serviceAccounts = users.filter((u) => typeof u.serviceAccountClientId === "string");
  const { users: _users, federatedUsers: _federated, ...rest } = realm;
  const data = visit({
    ...rest,
    users: serviceAccounts.map(({ username, serviceAccountClientId, enabled, realmRoles, clientRoles, groups }) =>
      Object.fromEntries(Object.entries({ username, serviceAccountClientId, enabled, realmRoles, clientRoles, groups })
        .filter(([, v]) => v !== undefined)) as JsonObject),
  }, "", "", false) as JsonObject;
  return { data, leaks, droppedUsers: users.length - serviceAccounts.length + list(realm.federatedUsers).length };
}

/** "credentials" of the condition "conditional-credential" lists credential types, such as "webauthn-passwordless". */
const isAuthenticatorCondition = (key: string, value: string) =>
  key === "credentials" && /^[a-z-]+(##[a-z-]+)*$/.test(value);

/** Seconds as an ISO 8601 duration, the format of the auth policy. */
export function duration(seconds: number): string {
  if (seconds <= 0) return "PT0S";
  if (seconds % 86400 === 0) return `P${seconds / 86400}D`;
  const parts = [[Math.floor(seconds / 3600), "H"], [Math.floor(seconds / 60) % 60, "M"], [seconds % 60, "S"]];
  return "PT" + parts.filter(([n]) => n).map(([n, unit]) => `${n}${unit}`).join("");
}

/** First value above zero: Keycloak treats 0 and a missing value as "inherit". */
function firstSet(...values: (Json | undefined)[]): number | undefined {
  return values.map(Number).find((n) => n > 0);
}

const isBuiltIn = (client: JsonObject) =>
  BUILT_IN.has(String(client.clientId)) || object(client.attributes).realm_client === "true";

function describeClient(client: JsonObject, realm: JsonObject): string {
  const attributes = object(client.attributes);
  const name = String(client.clientId);
  const lines: string[] = [];
  const type = client.bearerOnly ? "bearer-only" : client.publicClient ? "public" : `confidential (${client.clientAuthenticatorType ?? "?"})`;
  lines.push(`- ${name}: ${client.protocol ?? "openid-connect"}, ${type}` +
    `${client.enabled === false ? ", DISABLED" : ""}`);
  if (client.protocol === "saml" || client.bearerOnly) return lines[0];
  const grants = ([
    ["standardFlowEnabled", "code"], ["implicitFlowEnabled", "IMPLICIT"], ["directAccessGrantsEnabled", "PASSWORD"],
    ["serviceAccountsEnabled", "client_credentials"],
  ] as const).filter(([key]) => client[key] === true).map(([, label]) => label as string);
  if (attributes["oauth2.device.authorization.grant.enabled"] === "true") grants.push("device_code");
  if (attributes["standard.token.exchange.enabled"] === "true") grants.push("token_exchange");
  if (attributes["oidc.ciba.grant.enabled"] === "true") grants.push("ciba");
  lines.push(`  grants: ${grants.join(", ") || "none"}; PKCE: ${attributes["pkce.code.challenge.method"] || "not required"}` +
    `; full scope: ${client.fullScopeAllowed === true ? "yes" : "no"}`);
  const idle = firstSet(realm.ssoSessionIdleTimeout), max = firstSet(realm.ssoSessionMaxLifespan);
  const within = (value: number | undefined, limit: number | undefined) =>
    value && limit ? Math.min(value, limit) : value ?? limit;
  const lifetime = (value: number | undefined) => (value ? duration(value) : "unknown");
  const access = firstSet(attributes["access.token.lifespan"], realm.accessTokenLifespan);
  const refreshIdle = within(firstSet(attributes["client.session.idle.timeout"], realm.clientSessionIdleTimeout), idle);
  const refreshMax = within(firstSet(attributes["client.session.max.lifespan"], realm.clientSessionMaxLifespan), max);
  lines.push(`  access and ID token: ${lifetime(access)}; refresh token: idle ${lifetime(refreshIdle)}, max ${lifetime(refreshMax)}`);
  const scopes = [client.defaultClientScopes, client.optionalClientScopes].flatMap((s) => (Array.isArray(s) ? s : []));
  if (scopes.includes("offline_access")) {
    const offlineIdle = firstSet(attributes["client.offline.session.idle.timeout"],
      realm.clientOfflineSessionIdleTimeout, realm.offlineSessionIdleTimeout);
    const offlineMax = realm.offlineSessionMaxLifespanEnabled === true
      ? lifetime(firstSet(attributes["client.offline.session.max.lifespan"],
        realm.clientOfflineSessionMaxLifespan, realm.offlineSessionMaxLifespan))
      : "UNLIMITED";
    lines.push(`  offline token possible: idle ${lifetime(offlineIdle)}, max ${offlineMax}`);
  }
  for (const key of ["redirectUris", "webOrigins"]) {
    const uris = client[key];
    if (Array.isArray(uris) && uris.length) lines.push(`  ${key}: ${uris.join(" ")}`);
  }
  return lines.join("\n");
}

/** What an export does not contain, compared with a UI export with both switches on. */
export function missingParts(realm: JsonObject): string[] {
  const missing: string[] = [];
  if (!list(realm.clients).length) missing.push("clients (switch \"Include clients\")");
  if (!list(object(realm.roles).realm).length) missing.push("groups and roles (switch \"Include groups and roles\")");
  return missing;
}

/** Realms that the master realm knows: it has one client "<realm>-realm" for each. */
export function knownRealms(master: JsonObject): string[] {
  return list(master.clients).filter((c) => object(c.attributes).realm_client === "true")
    .map((c) => String(c.clientId)).filter((id) => id.endsWith("-realm")).map((id) => id.slice(0, -"-realm".length));
}

function describe(realm: JsonObject, file: string): { text: string; data: JsonObject } {
  const { data, leaks, droppedUsers } = redact(realm);
  const hasKeys = leaks.some(({ path }) => path.startsWith("components.org.keycloak.keys.KeyProvider"));
  const lines = [`## Realm ${realm.realm}`, `File: ${file}`, `Keycloak: ${realm.keycloakVersion ?? "unknown"}`];
  lines.push(`Export: ${hasKeys || droppedUsers ? "command line, contains keys or users" : "looks like an Admin Console export"}`);
  for (const part of missingParts(realm)) lines.push(`MISSING ${part}`);
  if (droppedUsers) lines.push(`NOTE ${droppedUsers} user(s) left out of the redacted copy`);
  for (const { path, kind } of leaks) {
    lines.push(kind === "secret" ? `SECRET in plain text: ${path}` : `CHECK whether this fixed value is a secret: ${path}`);
  }
  const policies = list(object(data.clientPolicies).policies).filter((p) => p.enabled === true);
  if (policies.length) {
    lines.push(`NOTE active client policies can add rules such as PKCE: ${policies.map((p) => p.name).join(", ")}`);
  }
  const clients = list(data.clients);
  lines.push("", "Clients (effective values):",
    ...clients.filter((c) => !isBuiltIn(c)).map((c) => describeClient(c, data)),
    `- built in, look them up in the file: ${clients.filter(isBuiltIn).map((c) => c.clientId).join(", ") || "none"}`);
  const accounts = list(data.users).map((u) => {
    const clientRoles = Object.entries(object(u.clientRoles))
      .flatMap(([client, roles]) => (Array.isArray(roles) ? roles.map((r) => `${client}/${r}`) : []));
    const roles = [...(Array.isArray(u.realmRoles) ? u.realmRoles : []), ...clientRoles];
    return `- ${u.serviceAccountClientId}: ${roles.join(", ") || "no roles"}`;
  });
  if (accounts.length) lines.push("", "Service account roles:", ...accounts);
  return { text: lines.join("\n"), data };
}

const USAGE = `usage: node export.mts FILE_OR_FOLDER... [--out FOLDER]

Prepare Keycloak realm exports for a review. Secret values are never printed.

  --out FOLDER  write a copy of each realm without secrets and users to this folder
  -h, --help    show this help`;

function main(args: string[]): number {
  let out: string | undefined, inputs: string[];
  try {
    const { values, positionals } = parseArgs({
      args, allowPositionals: true,
      options: { out: { type: "string" }, help: { type: "boolean", short: "h", default: false } },
    });
    if (values.help) {
      console.log(USAGE);
      return 0;
    }
    if (!positionals.length) throw new Error("name at least one export file or folder");
    ({ out } = values);
    inputs = positionals;
  } catch (error) {
    console.error(`${USAGE}\n\nERROR ${(error as Error).message}`);
    return 2;
  }

  const errors: string[] = [];
  const files = inputs.flatMap((input) => {
    if (!existsSync(input)) {
      errors.push(`${input}: not found`);
      return [];
    }
    if (!statSync(input).isDirectory()) return [input];
    return readdirSync(input).filter((f) => f.endsWith(".json") && !f.endsWith(".redacted.json")).sort()
      .map((f) => join(input, f));
  });
  const realms: { realm: JsonObject; file: string }[] = [];
  for (const file of files) {
    let data: Json;
    try {
      data = JSON.parse(readFileSync(file, "utf8").replace(/^\uFEFF/, ""));
    } catch {
      // The parser's message can quote the file, and with it a secret.
      errors.push(`${file}: cannot be read as JSON`);
      continue;
    }
    for (const realm of Array.isArray(data) ? data : [data]) {
      // Files with users only, from a command line export, have a realm name but no settings.
      if (isObject(realm) && typeof realm.realm === "string" && "accessTokenLifespan" in realm) realms.push({ realm, file });
      else console.log(`SKIPPED ${file}: not a realm export, or users only\n`);
    }
  }

  const seen = new Set<string>();
  for (const { realm, file } of realms) {
    const name = realm.realm as string;
    if (seen.has(name)) {
      errors.push(`${file}: realm ${name} was already read from another file; keep only the newest export`);
      continue;
    }
    seen.add(name);
    const { text, data } = describe(realm, file);
    console.log(text);
    if (out) {
      mkdirSync(out, { recursive: true });
      const target = join(out, `${encodeURIComponent(name)}.redacted.json`);
      writeFileSync(target, JSON.stringify(data, null, 2) + "\n");
      console.log(`\nRedacted copy: ${resolve(target)}`);
    }
    console.log("");
  }

  const master = realms.find(({ realm }) => realm.realm === "master")?.realm;
  if (!master || !list(master.clients).length) {
    console.log("NOTE no export of the realm master with clients: cannot tell whether all realms are here");
  } else {
    const missing = knownRealms(master).filter((name) => !seen.has(name));
    console.log(missing.length ? `MISSING realms: ${missing.join(", ")}` : "All realms are here");
  }
  if (!realms.length) errors.push("no realm export found");
  for (const text of errors) console.log(`ERROR ${text}`);
  return errors.length ? 1 : 0;
}

// Skills are often installed as links, so compare real paths.
const SCRIPT = realpathSync(fileURLToPath(import.meta.url));
if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === SCRIPT) {
  process.exitCode = main(process.argv.slice(2));
}
