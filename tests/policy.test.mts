/** Tests for skills/auth-policy/scripts/policy.mts. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  checkDefinition, evaluate, type Json, loadLayers, parameters, PolicyError, readSchema, weaker,
} from "../skills/auth-policy/scripts/policy.mts";

const SCRIPT = join(dirname(dirname(fileURLToPath(import.meta.url))), "skills", "auth-policy", "scripts", "policy.mts");
const TODAY = "2027-01-15";
type Data = Record<string, unknown>;

class Fixture {
  base = realpathSync(mkdtempSync(join(tmpdir(), "auth-policy-")));
  home = join(this.base, "home");
  repo = join(this.base, "repo");
  env: Record<string, string> = {};

  constructor() {
    mkdirSync(this.home);
    mkdirSync(join(this.repo, ".git"), { recursive: true });
  }

  write(path: string, data: Data): string {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify({ schemaVersion: 1, ...data }));
    return path;
  }

  project(data: Data): string {
    return this.write(join(this.repo, "auth-policy.json"), data);
  }

  layers(cwd = this.repo, project?: string) {
    return loadLayers(cwd, project, this.env, this.home);
  }

  run(scopes: string[] = [], keys: string[] = []) {
    return evaluate(this.layers(), scopes, keys, TODAY);
  }

  assertError(data: Data, text: string, scopes: string[] = []) {
    this.project(data);
    const { errors } = this.run(scopes);
    assert.ok(errors.some((e) => e.includes(text)), `${JSON.stringify(data)}: ${JSON.stringify(errors)}`);
  }
}

/** Every test gets its own home folder and repository. */
function policyTest(name: string, body: (f: Fixture) => void) {
  test(name, () => {
    const fixture = new Fixture();
    try {
      body(fixture);
    } finally {
      rmSync(fixture.base, { recursive: true, force: true });
    }
  });
}

// Definition and merging

test("shipped definition is valid", () => assert.deepEqual(checkDefinition(), []));

policyTest("default only", (f) => {
  const { values, sources, errors, warnings } = f.run();
  assert.equal(values.get("password.minLength"), 15);
  assert.deepEqual(new Set(sources.values()), new Set(["default"]));
  assert.deepEqual([errors, warnings], [[], []]);
});

policyTest("partial override keeps other values", (f) => {
  f.project({ tokens: { accessTokenMaxLifetime: "PT5M" }, password: { argon2id: { iterations: 3 } } });
  const { values, sources, errors, warnings } = f.run();
  assert.equal(values.get("tokens.accessTokenMaxLifetime"), "PT5M");
  assert.equal(sources.get("tokens.accessTokenMaxLifetime"), "project");
  assert.equal(values.get("tokens.idTokenMaxLifetime"), "PT10M");
  assert.equal(values.get("password.argon2id.iterations"), 3);
  assert.equal(values.get("password.argon2id.memoryKiB"), 19456);
  assert.deepEqual([errors, warnings], [[], []]);
});

policyTest("array replaces", (f) => {
  f.project({ keys: { allowedSigningAlgorithms: ["ES256"] } });
  assert.deepEqual(f.run().values.get("keys.allowedSigningAlgorithms"), ["ES256"]);
});

// Errors and the fixed floor

policyTest("rejected values", (f) => {
  const cases: [Data, string][] = [
    [{ oauth: { allowedGrants: ["implicit"] } }, "not allowed"],
    [{ keys: { allowedSigningAlgorithms: ["ES256", "none"] } }, "not allowed"],
    [{ keys: { allowedSigningAlgorithms: ["ES256", "ES256"] } }, "contains duplicates"],
    [{ password: { minLength: 7 } }, "fixed minimum"],
    [{ password: { minLength: true } }, "expected integer"],
    [{ password: { minLength: 15.5 } }, "expected integer"],
    [{ password: { hashAlgorithms: ["md5"] } }, "not allowed"],
    [{ tokens: { maxClockSkew: "P1D" } }, "fixed limit"],
    [{ tokens: { accessTokenMaxLifetime: "5 minutes" } }, "wrong format"],
    [{ tokens: { accessTokenMaxLifetime: "PT5M\n" } }, "wrong format"],
    [{ tokens: { accessTokenMaxLifetime: null } }, "expected string"],
    [{ tokens: { lifetime: "PT5M" } }, "unknown parameter"],
    [{ tokens: { constructor: "PT5M" } }, "unknown parameter"],
    [{ token: {} }, "unknown section"],
    [{ toString: {} }, "unknown section"],
    [{ tokens: "short" }, "expected object"],
    [{ session: { idleTimeout: "P2D" } }, "must not exceed"],
    [{ session: { idleTimeout: null } }, "must not exceed"],
    [{ session: { cookieSecure: false } }, "cookieHostPrefix"],
    [{ exceptions: null }, "expected array"],
    [{ exceptions: [{ path: "password.minLength" }] }, "missing 'reason'"],
    [{ exceptions: [{ path: "password.nope", reason: "x" }] }, "unknown parameter"],
    [{ exceptions: [{ path: ["a"], reason: "x" }] }, "expected string"],
    [{ exceptions: [{ path: "password.minLength", reason: "x", expires: "2027-02-30" }] }, "not a date"],
  ];
  for (const [data, text] of cases) f.assertError(data, text);
});

policyTest("unreadable files", (f) => {
  const path = f.project({});
  for (const content of [
    "{", "[]", "{}", '{"schemaVersion": 2}', '{"schemaVersion": true}',
    '{"schemaVersion": 1, "a": 1, "a": 2}',
    '{"schemaVersion": 1, "tokens": {"x": [{"b": "}"}], "a\\"": 1, "a\\u0022" : 2}}',
    Buffer.from([0x7b, 0xff, 0x7d]),
  ]) {
    writeFileSync(path, content);
    assert.throws(() => f.layers(), PolicyError, String(content));
  }
});

policyTest("equal keys in different objects are no duplicates", (f) => {
  writeFileSync(f.project({}), '{"schemaVersion": 1, "a": {"b": "a", "c": [{"b": 1}, {"b": ":"}]}, "b": {"a": 1}}');
  assert.equal(f.layers().length, 2);
});

policyTest("byte order mark is accepted", (f) => {
  writeFileSync(f.project({}), '\uFEFF{"schemaVersion": 1}');
  assert.equal(f.layers().length, 2);
});

// Weaker values and exceptions

test("weaker and stricter", () => {
  const schema = parameters(readSchema());
  const cases: [string, Json, Json][] = [
    ["tokens.accessTokenMaxLifetime", "PT600S", "PT11M"],
    ["password.minLength", 16, 12],
    ["session.maxConcurrentSessions", 3, null],
    ["oauth.allowedGrants", ["authorization_code"], ["authorization_code", "password"]],
    ["audit.events", ["login_failure", "logout"], ["logout"]],
    ["tokens.senderConstrained", "required", "off"],
    ["session.cookieSecure", true, false],
    ["oauth.allowHttpLoopbackRedirect", false, true],
  ];
  for (const [path, strict, weak] of cases) {
    const sub = schema.get(path)!;
    assert.equal(weaker(weak, strict, sub), true, path);
    assert.equal(weaker(strict, weak, sub), false, path);
    assert.equal(weaker(strict, strict, sub), false, path);
  }
  assert.equal(weaker("temporary_lock", "progressive_delay", schema.get("loginProtection.lockoutMode")!), false);
  assert.equal(weaker("P1D", "P365D", schema.get("audit.retention")!), false);
});

policyTest("exceptions", (f) => {
  const result = (...exceptions: Data[]) => {
    f.project({ password: { minLength: 12 }, exceptions });
    const { values, errors, warnings, accepted } = f.run();
    assert.equal(values.get("password.minLength"), 12);
    assert.deepEqual(errors, []);
    return { warnings, accepted };
  };
  const entry = { path: "password.minLength", reason: "Legacy directory" };
  assert.match(result().warnings[0], /no exception recorded/);
  assert.deepEqual(result(entry).warnings, []);
  const lastDay = result({ ...entry, expires: "2027-01-15" });
  assert.deepEqual([lastDay.warnings, lastDay.accepted.length], [[], 1]);
  const expired = result({ ...entry, expires: "2027-01-14" });
  assert.match(expired.warnings[0], /exception expired/);
  assert.deepEqual(expired.accepted, []);
});

// Scopes

policyTest("scope ignores other entries", (f) => {
  f.project({
    password: { minLength: 1 }, tokens: { accessTokenMaxLifetime: "PT1H" },
    exceptions: [{ path: "password.minLength" }],
  });
  const { values, errors, warnings } = f.run(["client"]);
  assert.ok(![...values.keys()].some((p) => p.startsWith("password.")));
  assert.deepEqual(errors, []);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /accessTokenMaxLifetime/);
  assert.equal(f.run().errors.length, 2); // the full check still finds them
});

policyTest("scope reports typos in its sections", (f) =>
  f.assertError({ tokens: { lifetime: "PT5M" } }, "unknown parameter", ["client"]));

policyTest("keys narrow the scope", (f) => {
  assert.deepEqual([...f.run(["client"], ["keys", "session.idleTimeout"]).values.keys()], [
    "keys.allowedSigningAlgorithms", "keys.jwksCacheMaxAge", "keys.privateKeyStorage", "session.idleTimeout"]);
  assert.throws(() => f.run([], ["nope"]), PolicyError);
});

policyTest("keycloak entries appear only if used", (f) => {
  const shown = (scopes: string[] = [], keys: string[] = []) => [...f.run(scopes, keys).values.keys()].filter((p) => p.startsWith("keycloak."));
  assert.deepEqual(shown(), []);
  assert.deepEqual(shown(["client", "provider", "api", "account"]), []);
  assert.ok(shown(["keycloak"]).includes("keycloak.allowAccountConsole"));
  assert.deepEqual(shown([], ["keycloak.sslRequired"]), ["keycloak.sslRequired"]);
  f.assertError({ token: {} }, "unknown section"); // still a full check

  f.project({ keycloak: { allowAccountConsole: true } });
  assert.ok(shown().includes("keycloak.sslRequired"));
  assert.match(f.run().warnings[0], /allowAccountConsole: true is weaker than false/);
  assert.deepEqual(f.run(["provider"]).warnings, []);
  f.assertError({ keycloak: { allowAcountConsole: true } }, "unknown parameter");
});

policyTest("cipher suites", (f) => {
  f.assertError({ transport: { allowedCipherSuites: ["TLS_RSA_WITH_AES_128_GCM_SHA256"] } }, "not allowed");
  f.project({ transport: { allowedCipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"] } });
  assert.match(f.run().warnings[0], /weaker/);
});

// Finding files

policyTest("nearest project file wins", (f) => {
  const outer = f.project({});
  const nested = f.write(join(f.repo, "a", "auth-policy.json"), {});
  mkdirSync(join(f.repo, "a", "b"));
  mkdirSync(join(f.repo, "c"));
  assert.equal(f.layers(join(f.repo, "a", "b")).at(-1)!.path, nested);
  assert.equal(f.layers(join(f.repo, "c")).at(-1)!.path, outer);
});

policyTest("search stops at repository root", (f) => {
  f.write(join(f.base, "auth-policy.json"), {});
  assert.equal(f.layers().length, 1);
  const outside = join(f.base, "plain");
  mkdirSync(outside);
  assert.equal(f.layers(outside).length, 1);
});

policyTest("named project file", (f) => {
  const path = f.write(join(f.repo, "other.json"), {});
  assert.equal(f.layers(f.repo, "other.json").at(-1)!.path, path);
  assert.throws(() => f.layers(f.repo, "missing.json"), PolicyError);
});

policyTest("shared precedence", (f) => {
  const home = f.write(join(f.home, ".auth-policy", "auth-policy.json"), {});
  assert.deepEqual(f.layers().slice(1).map(({ name, path }) => [name, path]), [["shared", home]]);
  const variable = f.write(join(f.base, "env.json"), {});
  f.env.AUTH_POLICY_SHARED = variable;
  assert.equal(f.layers()[1].path, variable);
  const extended = f.write(join(f.base, "company", "auth-policy.json"), {});
  f.project({ extends: "../company/auth-policy.json" });
  assert.deepEqual(f.layers().map((l) => l.name), ["default", "shared", "project"]);
  assert.equal(realpathSync(f.layers()[1].path), extended);
  const mine = f.write(join(f.home, "mine.json"), {});
  f.project({ extends: "~/mine.json" });
  assert.equal(f.layers()[1].path, mine);
});

policyTest("broken shared policy", (f) => {
  f.write(join(f.base, "chained.json"), { extends: "x.json" });
  for (const value of ["../missing.json", "../chained.json", "..\\chained.json", "", 1]) {
    f.project({ extends: value });
    assert.throws(() => f.layers(), PolicyError, String(value));
  }
  f.project({});
  f.env.AUTH_POLICY_SHARED = "missing.json";
  assert.throws(() => f.layers(), PolicyError);
});

policyTest("project loosening shared policy is reported", (f) => {
  f.write(join(f.home, ".auth-policy", "auth-policy.json"), { tokens: { accessTokenMaxLifetime: "PT2M" } });
  f.project({ tokens: { accessTokenMaxLifetime: "PT5M" } }); // stricter than the default
  const { values, warnings } = f.run();
  assert.equal(values.get("tokens.accessTokenMaxLifetime"), "PT5M");
  assert.ok(warnings[0].includes('weaker than "PT2M" (shared)'), warnings[0]);
});

// Command line

policyTest("command line", (f) => {
  const main = (...args: string[]) => {
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: f.home, USERPROFILE: f.home };
    delete env.AUTH_POLICY_SHARED;
    return spawnSync(process.execPath, [SCRIPT, ...args], { cwd: f.repo, env, encoding: "utf8" });
  };
  f.project({ password: { minLength: 12 } });
  assert.equal(main("check").status, 0);
  assert.equal(main("check", "--strict").status, 1);
  assert.equal(main("check", "--strict", "--scope", "client").status, 0);
  assert.ok(main("show").stdout.includes("password.minLength = 12  [project]"));
  assert.equal(main("--help").status, 0);
  for (const args of [[], ["nope"], ["check", "--nope"], ["check", "--scope", "nope"]]) {
    assert.equal(main(...args).status, 2, args.join(" "));
  }
  f.project({ password: { minLength: 1 } });
  assert.equal(main("check").status, 1);
  f.project({ extends: "missing.json" });
  assert.equal(main("show").status, 1);
});
