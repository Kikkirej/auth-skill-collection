/** Tests for the scripts in scripts/: validation, docs build and installation. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { NOT_IN_PLUGIN_ZIP } from "../scripts/build-plugin.mts";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const WINDOWS = process.platform === "win32";
const SKILLS = readdirSync(join(ROOT, "skills")).sort();

function run(command: string, args: string[], options: { cwd?: string; env?: NodeJS.ProcessEnv } = {}) {
  const { status, stdout, stderr, error } = spawnSync(command, args, { encoding: "utf8", ...options });
  return { status, output: `${stdout}${stderr}${error ?? ""}` };
}

/** Runs against a copy, so tests can break it and never touch the working tree. */
function copyTest(name: string, body: (copy: string, temp: string) => void, options: { skip?: string | false } = {}) {
  test(name, options, () => {
    const temp = realpathSync(mkdtempSync(join(tmpdir(), "auth-skills-")));
    try {
      const copy = join(temp, "copy");
      cpSync(ROOT, copy, {
        recursive: true, filter: (path) => ![".git", "_site", "_dist", "node_modules"].includes(basename(path)),
      });
      body(copy, temp);
    } finally {
      rmSync(temp, { recursive: true, force: true });
    }
  });
}

const validate = (copy: string) => run(process.execPath, [join(copy, "scripts", "validate.mts")]);

copyTest("repository is valid", (copy) => {
  const { status, output } = validate(copy);
  assert.equal(status, 0, output);
});

copyTest("policy section is checked", (copy) => {
  const skill = join(copy, "skills", "auth-oidc-basics", "SKILL.md");
  const original = readFileSync(skill, "utf8");
  const line = "Policy scope: client";
  for (const [old, replacement, message] of [
    ["## Policy\n", "## Other\n", "missing '## Policy' section"],
    [line, "Policy scope: everything", "'Policy scope:' must list"],
    [line, "", "'Policy scope:' must list"],
    [line, `${line}\nPolicy keys: tokens.nope`, "unknown policy key 'tokens.nope'"],
    [line, `${line}\nPolicy keys: password`, "outside the scope"],
  ]) {
    assert.ok(original.includes(old));
    writeFileSync(skill, original.replace(old, replacement));
    const { status, output } = validate(copy);
    assert.equal(status, 1, output);
    assert.ok(output.includes(message), output);
  }
});

copyTest("skill name prefix is checked", (copy) => {
  const skills = join(copy, "skills"), pages = join(copy, "docs", "skills");
  renameSync(join(skills, "auth-oidc-basics"), join(skills, "oidc-basics"));
  renameSync(join(pages, "auth-oidc-basics.html"), join(pages, "oidc-basics.html"));
  const skill = join(skills, "oidc-basics", "SKILL.md");
  writeFileSync(skill, readFileSync(skill, "utf8").replace("name: auth-oidc-basics", "name: oidc-basics"));
  const { status, output } = validate(copy);
  assert.equal(status, 1, output);
  assert.match(output, /name must start with 'auth-'/);
});

copyTest("docs pages are checked", (copy) => {
  const pages = join(copy, "docs", "skills");
  renameSync(join(pages, "auth-oidc-basics.html"), join(pages, "unknown.html"));
  const { status, output } = validate(copy);
  assert.equal(status, 1, output);
  assert.match(output, /missing docs page/);
  assert.match(output, /no skill with this name/);
});

copyTest("manifest versions are checked", (copy) => {
  const manifest = join(copy, ".claude-plugin", "plugin.json");
  writeFileSync(manifest, JSON.stringify({ ...JSON.parse(readFileSync(manifest, "utf8")), version: "99.0.0" }));
  const { status, output } = validate(copy);
  assert.equal(status, 1, output);
  assert.match(output, /version mismatch/);
});

copyTest("docs build", (copy) => {
  const { status, output } = run(process.execPath, [join(copy, "scripts", "build-docs.mts")]);
  assert.equal(status, 0, output);
  const read = (...path: string[]) => readFileSync(join(copy, "_site", ...path), "utf8");
  for (const name of SKILLS) {
    assert.ok(read("index.html").includes(`href="skills/${name}.html"`), name);
    assert.ok(!read("skills", `${name}.html`).includes("<!--"), name);
  }
  // One row per skill in the group for its name, so the start page stays short.
  const group = (id: string) => read("index.html").match(new RegExp(`<section class="group" id="${id}">.*?</section>`, "s"))![0];
  assert.equal(read("index.html").match(/class="example"/g)!.length, SKILLS.length);
  // Every group has a link above the list, with the number of its skills.
  const links = [...read("index.html").match(/<nav class="sections kinds".*?<\/nav>/s)![0].matchAll(/href="#(\w+)">[^<]*<span>(\d+)</g)];
  assert.equal(links.length, read("index.html").match(/<section class="group"/g)!.length);
  for (const [, id, count] of links) assert.equal(group(id).match(/<li /g)!.length, Number(count), id);
  for (const [id, name] of [
    ["review", "auth-keycloak-external-check"], ["review", "auth-oidc-external-check"], ["review", "auth-spring-security-review"],
    ["setup", "auth-spring-security-setup"], ["design", "auth-account-design"], ["design", "auth-authz-design"], ["debug", "auth-login-debug"], ["basics", "auth-policy"],
  ]) assert.ok(group(id).includes(`href="skills/${name}.html"`), name);
  assert.ok(read("skills", "auth-policy.html")
    .includes("<code>accessTokenMaxLifetime</code></td><td><code>PT10M</code>"));

  const page = read("install.html");
  assert.ok(!page.includes("<!--"));
  assert.ok(read("index.html").includes('href="install.html#desktop"'));
  for (const name of Object.keys(NOT_IN_PLUGIN_ZIP)) assert.ok(page.includes(`<li><a href="skills/${name}.html">`), name);
  // Links between the two pages must lead to an existing section.
  for (const [from, to] of [["index.html", "install.html"], ["install.html", "index.html"]]) {
    for (const [, id] of read(from).matchAll(new RegExp(`href="${to}#([^"]+)"`, "g"))) {
      assert.ok(read(to).includes(`id="${id}"`), `${from} links to ${to}#${id}`);
    }
  }
});

copyTest("plugin for Claude Desktop and Cowork", (copy) => {
  const build = () => run(process.execPath, [join(copy, "scripts", "build-plugin.mts")]);
  const { status, output } = build();
  assert.equal(status, 0, output);
  const plugin = join(copy, "_dist", "auth-skills");
  assert.deepEqual(readdirSync(plugin).sort(), [".claude-plugin", "LICENSE", "skills"]);
  assert.deepEqual(readdirSync(join(plugin, ".claude-plugin")), ["plugin.json"]);
  // Every skill is in the plugin, unless it is listed with a reason.
  assert.deepEqual(readdirSync(join(plugin, "skills")).sort(), SKILLS.filter((name) => !(name in NOT_IN_PLUGIN_ZIP)));
  for (const path of ["SKILL.md", "scripts/policy.mts", "references/default-policy.json"]) {
    assert.ok(existsSync(join(plugin, "skills", "auth-policy", path)), path);
  }

  rmSync(join(copy, "skills", Object.keys(NOT_IN_PLUGIN_ZIP)[0]), { recursive: true });
  const broken = build();
  assert.notEqual(broken.status, 0, broken.output);
  assert.match(broken.output, /unknown skills/);
});

function install(
  copy: string, home: string, option: "agent" | "target", value: string, uninstall = false, extra: NodeJS.ProcessEnv = {},
): string {
  const [command, args] = WINDOWS
    ? ["powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", join(copy, "scripts", "install.ps1"),
      `-${option}`, value, ...(uninstall ? ["-Uninstall"] : [])]] as const
    : ["bash", [join(copy, "scripts", "install.sh"), `--${option}`, value,
      ...(uninstall ? ["--uninstall"] : [])]] as const;
  const { status, output } = run(command, [...args], { env: { ...process.env, HOME: home, ...extra } });
  assert.equal(status, 0, output);
  return output;
}

copyTest("install and uninstall", (copy, temp) => {
  const target = join(temp, "agent", "skills");
  mkdirSync(join(target, "own-skill"), { recursive: true });
  for (let i = 0; i < 2; i++) install(copy, temp, "target", target); // installing again must work
  for (const name of SKILLS) assert.ok(existsSync(join(target, name, "SKILL.md")), name);

  // The helper must also start through the link that the installation created.
  const helper = join(target, "auth-policy", "scripts", "policy.mts");
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: temp, USERPROFILE: temp };
  delete env.AUTH_POLICY_SHARED;
  const { status, output } = run(process.execPath, [helper, "check"], { cwd: temp, env });
  assert.equal(status, 0, output);
  assert.match(output, /OK: \d+ parameter/);

  install(copy, temp, "target", target, true);
  assert.deepEqual(readdirSync(target), ["own-skill"]);
  assert.ok(existsSync(join(copy, "skills", "auth-oidc-basics", "SKILL.md")));
});

copyTest("install warns about a missing or old runtime", (copy, temp) => {
  // Fake programs that come first on the PATH, so the result does not depend on this machine.
  const bin = join(temp, "bin");
  mkdirSync(bin);
  const pathName = Object.keys(process.env).find((name) => name.toUpperCase() === "PATH")!;
  const env = { [pathName]: `${bin}${delimiter}${process.env[pathName]}` };
  const fake = (name: string, version?: string, typescript = "") => {
    const script = WINDOWS
      ? version ? `@if "%~1"=="--version" (echo ${version}) else (echo ${typescript})\r\n` : "@exit /b 1\r\n"
      : version ? `#!/bin/sh\nif [ "$1" = --version ]; then echo ${version}; else echo ${typescript}; fi\n`
        : "#!/bin/sh\nexit 127\n";
    writeFileSync(join(bin, WINDOWS ? `${name}.cmd` : name), script, { mode: 0o755 });
  };
  const target = join(temp, "skills");
  const output = (uninstall = false) => install(copy, temp, "target", target, uninstall, env);

  fake("node");
  fake("bun");
  const missing = output();
  for (const text of ["WARNING", "not installed", "https://nodejs.org", "https://bun.sh"]) {
    assert.ok(missing.includes(text), missing);
  }
  assert.ok(existsSync(join(target, "auth-policy", "SKILL.md"))); // a warning, not a failure
  assert.doesNotMatch(output(true), /WARNING/);

  fake("node", "v20.0.0", "undefined");
  assert.match(output(), /WARNING: Node\.js v20\.0\.0 is too old/);
  fake("node", "v22.18.0", "strip");
  assert.doesNotMatch(output(), /WARNING/);
  fake("node");
  fake("bun", "1.5.0");
  assert.doesNotMatch(output(), /WARNING/);
});

copyTest("agent folder", (copy, temp) => {
  install(copy, temp, "agent", "codex");
  assert.ok(existsSync(join(temp, ".agents", "skills", "auth-policy", "SKILL.md")));
}, { skip: WINDOWS && "PowerShell takes $HOME from the user profile, which a test must not touch" });
