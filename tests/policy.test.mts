/** Tests for skills/auth-policy/scripts/policy.mts. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type RequestListener } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  checkDefinition, evaluate, type Json, loadLayers, parameters, PolicyError, readSchema, weaker,
} from "../skills/auth-policy/scripts/policy.mts";
import { isRemote, parseGit } from "../skills/auth-policy/scripts/remote.mts";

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

  layers(cwd = this.repo, project?: string, shared?: string) {
    return loadLayers(cwd, project, this.env, this.home, shared);
  }

  async run(scopes: string[] = [], keys: string[] = []) {
    return evaluate(await this.layers(), scopes, keys, TODAY);
  }

  async assertError(data: Data, text: string, scopes: string[] = []) {
    this.project(data);
    const { errors } = await this.run(scopes);
    assert.ok(errors.some((e) => e.includes(text)), `${JSON.stringify(data)}: ${JSON.stringify(errors)}`);
  }
}

/** For tests that start git many times, which is slow on Windows. */
const GIT_TIMEOUT = 120_000;

/** Every test gets its own home folder and repository. Bun would stop a test after 5 seconds. */
function policyTest(name: string, body: (f: Fixture) => void | Promise<void>, timeout = 30_000) {
  test(name, { timeout }, async () => {
    const fixture = new Fixture();
    try {
      await body(fixture);
    } finally {
      rmSync(fixture.base, { recursive: true, force: true });
    }
  });
}

// Definition and merging

test("shipped definition is valid", () => assert.deepEqual(checkDefinition(), []));

policyTest("default only", async (f) => {
  const { values, sources, errors, warnings } = await f.run();
  assert.equal(values.get("password.minLength"), 15);
  assert.deepEqual(new Set(sources.values()), new Set(["default"]));
  assert.deepEqual([errors, warnings], [[], []]);
});

policyTest("partial override keeps other values", async (f) => {
  f.project({ tokens: { accessTokenMaxLifetime: "PT5M" }, password: { argon2id: { iterations: 3 } } });
  const { values, sources, errors, warnings } = await f.run();
  assert.equal(values.get("tokens.accessTokenMaxLifetime"), "PT5M");
  assert.equal(sources.get("tokens.accessTokenMaxLifetime"), "project");
  assert.equal(values.get("tokens.idTokenMaxLifetime"), "PT10M");
  assert.equal(values.get("password.argon2id.iterations"), 3);
  assert.equal(values.get("password.argon2id.memoryKiB"), 19456);
  assert.deepEqual([errors, warnings], [[], []]);
});

policyTest("array replaces", async (f) => {
  f.project({ keys: { allowedSigningAlgorithms: ["ES256"] } });
  assert.deepEqual((await f.run()).values.get("keys.allowedSigningAlgorithms"), ["ES256"]);
});

// Errors and the fixed floor

policyTest("rejected values", async (f) => {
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
  for (const [data, text] of cases) await f.assertError(data, text);
});

policyTest("unreadable files", async (f) => {
  const path = f.project({});
  for (const content of [
    "{", "[]", "{}", '{"schemaVersion": 2}', '{"schemaVersion": true}',
    '{"schemaVersion": 1, "a": 1, "a": 2}',
    '{"schemaVersion": 1, "tokens": {"x": [{"b": "}"}], "a\\"": 1, "a\\u0022" : 2}}',
    Buffer.from([0x7b, 0xff, 0x7d]),
  ]) {
    writeFileSync(path, content);
    await assert.rejects(f.layers(), PolicyError, String(content));
  }
});

policyTest("equal keys in different objects are no duplicates", async (f) => {
  writeFileSync(f.project({}), '{"schemaVersion": 1, "a": {"b": "a", "c": [{"b": 1}, {"b": ":"}]}, "b": {"a": 1}}');
  assert.equal((await f.layers()).length, 2);
});

policyTest("byte order mark is accepted", async (f) => {
  writeFileSync(f.project({}), '\uFEFF{"schemaVersion": 1}');
  assert.equal((await f.layers()).length, 2);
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

policyTest("exceptions", async (f) => {
  const result = async (...exceptions: Data[]) => {
    f.project({ password: { minLength: 12 }, exceptions });
    const { values, errors, warnings, accepted } = await f.run();
    assert.equal(values.get("password.minLength"), 12);
    assert.deepEqual(errors, []);
    return { warnings, accepted };
  };
  const entry = { path: "password.minLength", reason: "Legacy directory" };
  assert.match((await result()).warnings[0], /no exception recorded/);
  assert.deepEqual((await result(entry)).warnings, []);
  const lastDay = await result({ ...entry, expires: "2027-01-15" });
  assert.deepEqual([lastDay.warnings, lastDay.accepted.length], [[], 1]);
  const expired = await result({ ...entry, expires: "2027-01-14" });
  assert.match(expired.warnings[0], /exception expired/);
  assert.deepEqual(expired.accepted, []);
});

// Scopes

policyTest("scope ignores other entries", async (f) => {
  f.project({
    password: { minLength: 1 }, tokens: { accessTokenMaxLifetime: "PT1H" },
    exceptions: [{ path: "password.minLength" }],
  });
  const { values, errors, warnings } = await f.run(["client"]);
  assert.ok(![...values.keys()].some((p) => p.startsWith("password.")));
  assert.deepEqual(errors, []);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /accessTokenMaxLifetime/);
  assert.equal((await f.run()).errors.length, 2); // the full check still finds them
});

policyTest("scope reports typos in its sections", (f) =>
  f.assertError({ tokens: { lifetime: "PT5M" } }, "unknown parameter", ["client"]));

policyTest("keys narrow the scope", async (f) => {
  assert.deepEqual([...(await f.run(["client"], ["keys", "session.idleTimeout"])).values.keys()], [
    "keys.allowedSigningAlgorithms", "keys.jwksCacheMaxAge", "keys.privateKeyStorage", "session.idleTimeout"]);
  await assert.rejects(f.run([], ["nope"]), PolicyError);
});

policyTest("keycloak entries appear only if used", async (f) => {
  const shown = async (scopes: string[] = [], keys: string[] = []) => [...(await f.run(scopes, keys)).values.keys()].filter((p) => p.startsWith("keycloak."));
  assert.deepEqual(await shown(), []);
  assert.deepEqual(await shown(["client", "provider", "api", "account"]), []);
  assert.ok((await shown(["keycloak"])).includes("keycloak.allowAccountConsole"));
  assert.deepEqual(await shown([], ["keycloak.sslRequired"]), ["keycloak.sslRequired"]);
  await f.assertError({ token: {} }, "unknown section"); // still a full check

  f.project({ keycloak: { allowAccountConsole: true } });
  assert.ok((await shown()).includes("keycloak.sslRequired"));
  assert.match((await f.run()).warnings[0], /allowAccountConsole: true is weaker than false/);
  assert.deepEqual((await f.run(["provider"])).warnings, []);
  await f.assertError({ keycloak: { allowAcountConsole: true } }, "unknown parameter");
});

policyTest("cipher suites", async (f) => {
  await f.assertError({ transport: { allowedCipherSuites: ["TLS_RSA_WITH_AES_128_GCM_SHA256"] } }, "not allowed");
  f.project({ transport: { allowedCipherSuites: ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"] } });
  assert.match((await f.run()).warnings[0], /weaker/);
});

// Finding files

policyTest("nearest project file wins", async (f) => {
  const outer = f.project({});
  const nested = f.write(join(f.repo, "a", "auth-policy.json"), {});
  mkdirSync(join(f.repo, "a", "b"));
  mkdirSync(join(f.repo, "c"));
  assert.equal((await f.layers(join(f.repo, "a", "b"))).at(-1)!.path, nested);
  assert.equal((await f.layers(join(f.repo, "c"))).at(-1)!.path, outer);
});

policyTest("project file in the .auth folder", async (f) => {
  const path = f.write(join(f.repo, ".auth", "auth-policy.json"), { extends: "../../company.json" });
  const company = f.write(join(f.base, "company.json"), {});
  mkdirSync(join(f.repo, "a"));
  const layers = await f.layers(join(f.repo, "a"));
  assert.equal(layers.at(-1)!.path, path);
  assert.equal(realpathSync(layers[1].path), company); // relative to .auth

  const nested = f.write(join(f.repo, "a", "auth-policy.json"), {});
  assert.equal((await f.layers(join(f.repo, "a"))).at(-1)!.path, nested);
  f.project({});
  await assert.rejects(f.layers(), /two project policies/);
});

policyTest("search stops at repository root", async (f) => {
  f.write(join(f.base, "auth-policy.json"), {});
  assert.equal((await f.layers()).length, 1);
  const outside = join(f.base, "plain");
  mkdirSync(outside);
  assert.equal((await f.layers(outside)).length, 1);
});

policyTest("named project file", async (f) => {
  const path = f.write(join(f.repo, "other.json"), {});
  assert.equal((await f.layers(f.repo, "other.json")).at(-1)!.path, path);
  await assert.rejects(f.layers(f.repo, "missing.json"), PolicyError);
});

policyTest("shared precedence", async (f) => {
  const home = f.write(join(f.home, ".auth-policy", "auth-policy.json"), {});
  assert.deepEqual((await f.layers()).slice(1).map(({ name, path }) => [name, path]), [["shared", home]]);
  const variable = f.write(join(f.base, "env.json"), {});
  f.env.AUTH_POLICY_SHARED = variable;
  assert.equal((await f.layers())[1].path, variable);
  const extended = f.write(join(f.base, "company", "auth-policy.json"), {});
  f.project({ extends: "../company/auth-policy.json" });
  assert.deepEqual((await f.layers()).map((l) => l.name), ["default", "shared", "project"]);
  assert.equal(realpathSync((await f.layers())[1].path), extended);
  const mine = f.write(join(f.home, "mine.json"), {});
  f.project({ extends: "~/mine.json" });
  assert.equal((await f.layers())[1].path, mine);
});

policyTest("broken shared policy", async (f) => {
  f.write(join(f.base, "chained.json"), { extends: "x.json" });
  for (const value of ["../missing.json", "../chained.json", "..\\chained.json", "", 1]) {
    f.project({ extends: value });
    await assert.rejects(f.layers(), PolicyError, String(value));
  }
  f.project({});
  f.env.AUTH_POLICY_SHARED = "missing.json";
  await assert.rejects(f.layers(), PolicyError);
});

policyTest("project loosening shared policy is reported", async (f) => {
  f.write(join(f.home, ".auth-policy", "auth-policy.json"), { tokens: { accessTokenMaxLifetime: "PT2M" } });
  f.project({ tokens: { accessTokenMaxLifetime: "PT5M" } }); // stricter than the default
  const { values, warnings } = await f.run();
  assert.equal(values.get("tokens.accessTokenMaxLifetime"), "PT5M");
  assert.ok(warnings[0].includes('weaker than "PT2M" (shared)'), warnings[0]);
});

// Remote shared policies

async function withServer(listener: RequestListener, body: (base: string) => Promise<void>) {
  const server = createServer(listener);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    await body(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

/** A repository with two versions of a policy; the first one is tagged v1. Returns its address. */
function gitRepository(f: Fixture, format = "sha1"): { address: string; first: string } {
  const folder = join(f.base, `policies-${format}`);
  mkdirSync(folder);
  const git = (...args: string[]) => {
    const { status, stdout, stderr } = spawnSync("git", [
      "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", ...args,
    ], { cwd: folder, encoding: "utf8" });
    assert.equal(status, 0, stderr);
    return stdout.trim();
  };
  git("init", "--quiet", `--object-format=${format}`);
  for (const [tag, lifetime] of [["v1", "PT4M"], ["v2", "PT3M"]]) {
    f.write(join(folder, "auth-policy.json"), { tokens: { accessTokenMaxLifetime: lifetime } });
    f.write(join(folder, "teams", "web.json"), { tokens: { accessTokenMaxLifetime: "PT2M" } });
    f.write(join(folder, "chained.json"), { extends: "https://example.com/a.json" });
    git("add", ".");
    git("commit", "--quiet", "-m", tag);
    git("tag", tag);
  }
  return { address: `git+${pathToFileURL(folder).href}`, first: git("rev-parse", "v1") };
}

test("remote addresses are told apart from paths", () => {
  for (const text of ["https://example.com/a.json", "HTTPS://example.com/a", "git+ssh://git@example.com/a.git", "git@example.com:a/b.git"]) {
    assert.equal(isRemote(text), true, text);
  }
  for (const text of ["../a.json", "~/a.json", "/etc/a.json", "C:/policies/a.json", "git/a.json"]) {
    assert.equal(isRemote(text), false, text);
  }
});

test("git addresses", () => {
  const https = "https://git.example.com/team/policies.git";
  assert.deepEqual(parseGit(`git+${https}`), { remote: https, ref: "HEAD", path: "auth-policy.json" });
  assert.deepEqual(parseGit(`git+${https}#v1.2.0`), { remote: https, ref: "v1.2.0", path: "auth-policy.json" });
  assert.deepEqual(parseGit("git+git@example.com:team/p.git#release/1:web/a.json"),
    { remote: "git@example.com:team/p.git", ref: "release/1", path: "web/a.json" });
  assert.deepEqual(parseGit("git+ssh://git@example.com/p.git#:a.json"),
    { remote: "ssh://git@example.com/p.git", ref: "HEAD", path: "a.json" });
  for (const bad of [
    "git+http://example.com/p.git", "git+ext::sh -c id", "git+--upload-pack=id", "git+-x@example.com:p.git", "git+../p.git",
    "git+https://user:pass@example.com/p.git", "git+https://token@example.com/p.git", "git+ssh://git:pass@example.com/p.git",
    `git+${https}?ref=v1`, `git+${https}#--upload-pack=id`, `git+${https}#+main`, `git+${https}#main:/a.json`,
    `git+${https}#main:../a.json`, `git+${https}#main:a\\b.json`,
  ]) {
    assert.throws(() => parseGit(bad), Error, bad);
  }
});

policyTest("shared policy from a web server", async (f) => {
  const policy = JSON.stringify({ schemaVersion: 1, tokens: { accessTokenMaxLifetime: "PT2M" } });
  await withServer((request, response) => {
    const path = request.url!.split("?")[0];
    if (path === "/policy.json") response.end(policy);
    else if (path === "/moved") response.writeHead(302, { location: "/policy.json" }).end();
    else if (path === "/loop") response.writeHead(302, { location: "/loop" }).end();
    else if (path === "/downgrade") response.writeHead(302, { location: "http://example.com/policy.json" }).end();
    else if (path === "/login") response.end("<!doctype html>");
    else if (path === "/large") response.end(" ".repeat(1024 * 1024) + policy);
    else if (path === "/chained") response.end('{"schemaVersion": 1, "extends": "a.json"}');
    else response.writeHead(404).end();
  }, async (base) => {
    for (const path of ["/policy.json", "/moved"]) {
      f.project({ extends: base + path });
      const { values, sources } = await f.run();
      assert.equal(values.get("tokens.accessTokenMaxLifetime"), "PT2M");
      assert.equal(sources.get("tokens.accessTokenMaxLifetime"), "shared");
    }
    f.project({});
    f.env.AUTH_POLICY_SHARED = `${base}/policy.json?token=SECRET`;
    assert.equal((await f.layers())[1].path, `${base}/policy.json?...`);

    const cases: [string, RegExp][] = [
      ["/missing?token=SECRET", /HTTP status 404/], ["/loop", /too many redirects/], ["/downgrade", /not supported/],
      ["/login", /JSON|token/i], ["/large", /larger than 1 MiB/], ["/chained", /cannot use 'extends'/],
    ];
    for (const [path, text] of cases) {
      f.project({ extends: base + path });
      await assert.rejects(f.layers(), (error: Error) =>
        error instanceof PolicyError && text.test(error.message)
        && (path === "/chained" || error.message.includes("--shared FILE")) && !error.message.includes("SECRET"), path);
    }
  });
  for (const address of [
    "http://example.com/a.json", "ftp://example.com/a.json", "https://user:pass@example.com/a.json", "https://", "git@example.com:a/b.git",
  ]) {
    f.project({ extends: address });
    await assert.rejects(f.layers(), (error: Error) => error instanceof PolicyError && !error.message.includes("pass@"), address);
  }
});

for (const format of ["sha1", "sha256"]) {
  policyTest(`shared policy from a git repository (${format})`, async (f) => {
    const { address, first } = gitRepository(f, format);
    const cases = [["", "PT3M"], ["#v1", "PT4M"], [`#${first}`, "PT4M"], ["#v2:teams/web.json", "PT2M"]];
    for (const [fragment, lifetime] of cases) {
      f.project({ extends: address + fragment });
      const layers = await f.layers();
      assert.equal(evaluate(layers, [], [], TODAY).values.get("tokens.accessTokenMaxLifetime"), lifetime, fragment);
      if (fragment === "#v1") assert.ok(layers[1].path.endsWith(`#v1:auth-policy.json (commit ${first})`));
    }
    if (format !== "sha1") return; // the errors do not depend on the format
    for (const fragment of ["#nope", "#v1:nope.json", "#v1:teams", "#v1:chained.json"]) {
      f.project({ extends: address + fragment });
      await assert.rejects(f.layers(), PolicyError, fragment);
    }
  }, GIT_TIMEOUT);
}

policyTest("named shared source replaces the configured one", async (f) => {
  f.project({ extends: "https://policies.invalid/auth-policy.json" });
  const copy = f.write(join(f.repo, "copy.json"), {});
  assert.equal((await f.layers(f.repo, undefined, "copy.json"))[1].path, copy);
  await assert.rejects(f.layers(f.repo, undefined, ""), PolicyError);
});

// Command line

policyTest("command line", async (f) => {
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
  const shown = main("show", "--shared", `${gitRepository(f).address}#v1`);
  assert.equal(shown.status, 0, shown.stderr);
  assert.ok(shown.stdout.includes('accessTokenMaxLifetime = "PT4M"  [shared]'), shown.stdout);
}, GIT_TIMEOUT);
