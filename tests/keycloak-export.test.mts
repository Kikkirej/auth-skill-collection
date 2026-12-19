/** Tests for skills/auth-keycloak-config-review/scripts/export.mts. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { duration, knownRealms, missingParts, redact } from "../skills/auth-keycloak-config-review/scripts/export.mts";

const SCRIPT = join(
  dirname(dirname(fileURLToPath(import.meta.url))), "skills", "auth-keycloak-config-review", "scripts", "export.mts",
);
const MASK = "**********";

const realm = () => ({
  realm: "demo",
  keycloakVersion: "26.8.3",
  accessTokenLifespan: 300,
  ssoSessionIdleTimeout: 1800,
  ssoSessionMaxLifespan: 36000,
  offlineSessionIdleTimeout: 2592000,
  offlineSessionMaxLifespanEnabled: false,
  passwordPolicy: "length(12)",
  requiredCredentials: ["password"],
  resetCredentialsFlow: "reset credentials",
  webAuthnPolicyPasswordlessRpEntityName: "keycloak",
  localizationTexts: { en: { passwordLabel: "Your password" } },
  smtpServer: { host: "smtp.example.com", password: MASK },
  roles: { realm: [{ name: "user" }] },
  clients: [{
    clientId: "web",
    publicClient: false,
    standardFlowEnabled: true,
    clientAuthenticatorType: "client-secret",
    secret: MASK,
    redirectUris: ["https://app.example.com/cb"],
    optionalClientScopes: ["offline_access"],
    attributes: {
      "access.token.lifespan": "3600", "client.session.idle.timeout": "7200", "client.secret.creation.time": "1797699277",
      "custom.secret": "LEAK-attribute",
    },
  }, { clientId: "account", publicClient: true }],
  identityProviders: [{ alias: "corp", config: { clientSecret: "${vault.corp}", tokenUrl: "https://idp.example.com/t" } }],
  identityProviderMappers: [
    { name: "fixed", identityProviderMapper: "hardcoded-attribute-idp-mapper", config: { "attribute.value": "LEAK-fixed" } },
  ],
  authenticatorConfig: [{ alias: "condition", config: { credentials: "webauthn-passwordless" } }],
  components: {
    "org.keycloak.storage.UserStorageProvider": [
      { name: "ldap", config: { connectionUrl: ["ldap://u:LEAK-url@ldap.example.com"], bindCredential: ["LEAK-bind"] } },
    ],
  },
  users: [
    { username: "service-account-web", serviceAccountClientId: "web", clientRoles: { "realm-management": ["realm-admin"] } },
    { username: "bob", email: "LEAK-bob@example.com", credentials: [{ secretData: "LEAK-hash" }] },
  ],
});

const master = (...names: string[]) => ({
  ...realm(),
  realm: "master",
  clients: names.map((n) => ({ clientId: `${n}-realm`, attributes: { realm_client: "true" } })),
});

function run(files: Record<string, unknown>, args: string[] = []) {
  const folder = realpathSync(mkdtempSync(join(tmpdir(), "keycloak-export-")));
  try {
    for (const [name, data] of Object.entries(files)) {
      writeFileSync(join(folder, name), typeof data === "string" ? data : JSON.stringify(data));
    }
    const out = join(folder, "out");
    const { status, stdout, stderr } = spawnSync(
      process.execPath, [SCRIPT, folder, ...args.map((a) => (a === "OUT" ? out : a))], { encoding: "utf8" },
    );
    const copy = args.includes("OUT") ? readFileSync(join(out, "demo.redacted.json"), "utf8") : "";
    return { status, output: stdout + stderr, copy };
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

test("secrets and users are removed", () => {
  const { data, leaks, droppedUsers } = redact(realm());
  assert.doesNotMatch(JSON.stringify(data), /LEAK/);
  assert.equal(droppedUsers, 1);
  assert.deepEqual(leaks.map(({ path, kind }) => `${kind} ${path}`), [
    "secret clients[web].attributes.custom.secret",
    "possible identityProviderMappers[fixed].config.attribute.value",
    "secret components.org.keycloak.storage.UserStorageProvider[ldap].config.connectionUrl[0]",
    "secret components.org.keycloak.storage.UserStorageProvider[ldap].config.bindCredential[0]",
  ]);
});

test("settings, masked values and service accounts stay", () => {
  const { data } = redact(realm());
  for (const key of ["passwordPolicy", "requiredCredentials", "resetCredentialsFlow", "localizationTexts",
    "webAuthnPolicyPasswordlessRpEntityName", "smtpServer", "identityProviders", "authenticatorConfig"] as const) {
    assert.deepEqual(data[key], realm()[key], key);
  }
  assert.match(JSON.stringify(data.users), /realm-admin/);
});

test("private keys are found under any name", () => {
  const { leaks } = redact({ realm: "x", attributes: { a: "-----BEGIN RSA PRIVATE KEY-----", b: '{"kty":"EC","d":"x"}' } });
  assert.deepEqual(leaks.map((l) => l.path), ["attributes.a", "attributes.b"]);
});

test("durations use the policy format", () => {
  for (const [seconds, text] of [[60, "PT1M"], [5400, "PT1H30M"], [86400, "P1D"], [90061, "PT25H1M1S"]] as const) {
    assert.equal(duration(seconds), text);
  }
});

test("incomplete exports are recognised", () => {
  assert.deepEqual(missingParts(realm()), []);
  assert.equal(missingParts({ realm: "x" }).length, 2);
  assert.deepEqual(knownRealms(master("master", "demo")), ["master", "demo"]);
});

test("report shows effective values and no secrets", () => {
  const { status, output, copy } = run({ "demo.json": realm(), "master.json": master("master", "demo", "other") }, ["--out", "OUT"]);
  assert.equal(status, 0, output);
  assert.doesNotMatch(output + copy, /LEAK/);
  assert.match(output, /access and ID token: PT1H; refresh token: idle PT30M, max PT10H/); // limited by the realm session
  assert.match(output, /offline token possible: idle P30D, max UNLIMITED/);
  assert.match(output, /web: realm-management\/realm-admin/);
  assert.match(output, /MISSING realms: other/);
});

test("unusable files are reported without their content", () => {
  const { status, output } = run({ "broken.json": '{"secret": LEAK-broken', "users.json": { realm: "demo", users: [] } });
  assert.equal(status, 1);
  assert.doesNotMatch(output, /LEAK/);
  assert.match(output, /broken\.json: cannot be read as JSON/);
  assert.match(output, /SKIPPED .*users\.json/);
});

test("two exports of one realm are an error", () => {
  const { status, output } = run({ "a.json": realm(), "b.json": [realm()] });
  assert.equal(status, 1);
  assert.match(output, /already read from another file/);
});
