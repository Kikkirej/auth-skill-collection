/** Tests for skills/auth-flow-explain/scripts/flows.mts. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { analyse, classify, clean, parseLog, render } from "../skills/auth-flow-explain/scripts/flows.mts";

const SCRIPT = join(dirname(dirname(fileURLToPath(import.meta.url))), "skills", "auth-flow-explain", "scripts", "flows.mts");
const AUTH = "/realms/shop/protocol/openid-connect/auth";
const query = "client_id=web&response_type=code&scope=openid+profile&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&state=SECRET-STATE&nonce=n";

const line = (host: string, ip: string, time: string, method: string, target: string, status: number) =>
  `${host}:443 ${ip} - - [19/Dec/2026:20:${time} +0000] "${method} ${target} HTTP/1.1" ${status} 10 "-" "agent"`;

const LOG = [
  line("id.example.com", "203.0.113.5", "00:01", "GET", `${AUTH}?${query}&code_challenge=SECRET-CHALLENGE&code_challenge_method=S256`, 302),
  line("id.example.com", "203.0.113.5", "00:02", "GET", "/realms/shop/login-actions/authenticate?session_code=SECRET-SESSION", 200),
  line("id.example.com", "203.0.113.5", "00:05", "POST", "/realms/shop/login-actions/authenticate?session_code=SECRET-SESSION", 302),
  line("app.example.com", "203.0.113.5", "00:06", "GET", "/cb?code=SECRET-CODE&state=SECRET-STATE", 302),
  line("id.example.com", "198.51.100.7", "00:06", "POST", "/realms/shop/protocol/openid-connect/token", 200),
].join("\n");

const run = (text: string, extra: string[] = []) => {
  const dir = mkdtempSync(join(tmpdir(), "flows-"));
  try {
    const file = join(dir, "idp.log");
    writeFileSync(file, text);
    const { status, stdout, stderr } = spawnSync(process.execPath, [SCRIPT, file, ...extra], { encoding: "utf8" });
    return { status, output: stdout + stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

test("a code flow is rebuilt, linked to its token request and drawn", () => {
  const { entries, bad } = parseLog(LOG, "idp");
  assert.equal(bad, 0);
  const { flows, findings } = analyse(entries);
  assert.equal(flows.length, 1);
  assert.equal(flows[0].outcome, "completed");
  assert.equal(flows[0].pkce, "S256");
  assert.deepEqual(findings, []);
  const { output, status } = run(LOG);
  assert.equal(status, 0, output);
  assert.match(output, /```mermaid\nsequenceDiagram/);
  assert.match(output, /POST \/realms\/shop\/protocol\/openid-connect\/token \(code \+ code_verifier\) → 200/);
  assert.match(output, /2 requests/);
});

test("secrets and addresses never appear in the output", () => {
  const { output } = run(LOG);
  for (const secret of ["SECRET", "203.0.113", "198.51.100", "session_code"]) assert.ok(!output.includes(secret), `${secret} leaked`);
  assert.match(output, /client-1/);
  assert.match(run(LOG, ["--show-addresses"]).output, /203\.0\.113\.5/);
});

test("unsafe flows are reported", () => {
  const log = [
    line("id.example.com", "192.0.2.1", "00:01", "GET", `${AUTH}?client_id=old&response_type=id_token+token&redirect_uri=http%3A%2F%2Fexample.org%2Fcb`, 302),
    line("id.example.com", "192.0.2.2", "01:01", "GET", `${AUTH}?${query.replace("&state=SECRET-STATE", "")}&code_challenge=c&code_challenge_method=plain`, 302),
    line("id.example.com", "192.0.2.3", "02:01", "GET", `${AUTH}?${query}`, 302),
    line("app.example.com", "192.0.2.3", "02:03", "GET", "/cb?code=ONE&state=SECRET-STATE", 302),
    line("app.example.com", "192.0.2.3", "02:04", "GET", "/cb?code=ONE&state=SECRET-STATE", 302),
    line("app.example.com", "192.0.2.4", "03:00", "GET", "/page?access_token=SECRET-TOKEN", 200),
  ].join("\n");
  const keys = analyse(parseLog(log, "idp").entries).findings.map((f) => f.key);
  for (const key of ["implicit-flow@old", "redirect-http@old", "pkce-plain@web", "state-missing@web", "pkce-missing@web", "code-reuse@app.example.com", "token-in-url@app.example.com"]) {
    assert.ok(keys.includes(key), `${key} missing in ${keys}`);
  }
});

test("a loopback redirect is information, not an error", () => {
  const log = line("id.example.com", "192.0.2.1", "00:01", "GET", `${AUTH}?client_id=cli&response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fcb&state=s&nonce=n&code_challenge=c&code_challenge_method=S256`, 302);
  const findings = analyse(parseLog(log, "idp").entries).findings;
  assert.deepEqual(findings.map((f) => [f.level, f.key]), [["INFO", "redirect-loopback@cli"]]);
});

test("token requests without a login are counted separately, a failed code is an outcome", () => {
  const log = [
    line("id.example.com", "192.0.2.9", "00:01", "POST", "/realms/shop/protocol/openid-connect/token", 200),
    line("id.example.com", "192.0.2.1", "01:01", "GET", `${AUTH}?${query}&code_challenge=c&code_challenge_method=S256`, 302),
    line("app.example.com", "192.0.2.1", "01:03", "GET", "/cb?code=X&state=s", 302),
    line("id.example.com", "192.0.2.8", "01:03", "POST", "/realms/shop/protocol/openid-connect/token", 400),
  ].join("\n");
  const { flows, findings } = analyse(parseLog(log, "idp").entries);
  assert.equal(flows[0].outcome, "token request failed (400)");
  assert.ok(findings.some((f) => f.key === "token-without-login"));
});

test("JSON lines of Traefik and Caddy and HAR files are read", () => {
  const traefik = JSON.stringify({ StartUTC: "2026-12-19T20:00:01Z", ClientHost: "192.0.2.1", RequestHost: "id.example.com", RequestMethod: "GET", RequestPath: `${AUTH}?${query}`, DownstreamStatus: 302 });
  const caddy = JSON.stringify({ ts: 1797105602.5, status: 200, request: { remote_ip: "192.0.2.1", method: "GET", host: "id.example.com", uri: "/realms/shop/login-actions/authenticate", headers: { Referer: ["x"] } } });
  const { entries } = parseLog(`${traefik}\n${caddy}\nnot a log line\n`, "idp");
  assert.equal(entries.length, 2);
  assert.deepEqual(entries.map(classify), ["authorize", "login"]);
  const har = JSON.stringify({ log: { entries: [
    { startedDateTime: "2026-12-19T20:00:00Z", request: { method: "POST", url: "https://id.example.com/realms/shop/protocol/openid-connect/token", postData: { text: "grant_type=password&username=u&password=SECRET-PASSWORD" } }, response: { status: 200 } },
  ] } });
  const result = analyse(parseLog(har, "browser").entries);
  assert.ok(result.findings.some((f) => f.key === "password-grant"));
  assert.ok(!render(result).includes("SECRET-PASSWORD"));
});

test("log data cannot break the diagram or the terminal", () => {
  assert.equal(clean("a\u001b[31m;#`\nb"), "a?31m?b");
  const log = line("id.example.com", "192.0.2.1", "00:01", "GET", `${AUTH}?client_id=evil%0A%3BNote%20over%20B&response_type=code&redirect_uri=https%3A%2F%2Fa.example.com%2Fcb`, 302);
  const { output } = run(log);
  assert.ok(!/^\s*Note over B\s*$/m.test(output));
  assert.ok(!output.includes("\u001b"));
});

test("usage and exit codes", () => {
  assert.equal(spawnSync(process.execPath, [SCRIPT], { encoding: "utf8" }).status, 2);
  assert.equal(spawnSync(process.execPath, [SCRIPT, "/nonexistent/file.log"], { encoding: "utf8" }).status, 2);
  assert.equal(run(line("www.example.com", "192.0.2.1", "00:01", "GET", "/index.html", 200)).status, 1);
});
