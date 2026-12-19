/** Tests for skills/auth-login-debug/scripts/trace.mts. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { analyse, clean, parseHar, render, showUri } from "../skills/auth-login-debug/scripts/trace.mts";

const SCRIPT = join(dirname(dirname(fileURLToPath(import.meta.url))), "skills", "auth-login-debug", "scripts", "trace.mts");
const START = Date.parse("2026-12-19T20:00:00Z");
const IDP = "https://id.example.com/realms/shop", APP = "https://app.example.com", CALLBACK = `${APP}/callback`;
const VERIFIER = "SECRET-VERIFIER-0123456789-0123456789-0123456789";
const CHALLENGE = createHash("sha256").update(VERIFIER).digest("base64url");

type Call = {
  at: number; url: string; method?: string; status?: number; form?: Record<string, string>; json?: unknown;
  headers?: Record<string, string>; answer?: Record<string, string>;
};
const pairs = (values: Record<string, string> = {}) => Object.entries(values).map(([name, value]) => ({ name, value }));
const har = (calls: Call[]) => JSON.stringify({ log: { entries: calls.map((c) => ({
  startedDateTime: new Date(START + c.at * 1000).toISOString(),
  request: {
    method: c.method ?? (c.form ? "POST" : "GET"), url: c.url, headers: pairs(c.headers),
    ...(c.form && { postData: { mimeType: "application/x-www-form-urlencoded", text: new URLSearchParams(c.form).toString() } }),
  },
  response: { status: c.status ?? 200, headers: pairs(c.answer), content: { text: c.json ? JSON.stringify(c.json) : "" } },
})) } });

const jwt = (claims: object, header: object = {}) =>
  [{ alg: "RS256", kid: "key-1", ...header }, claims].map((v) => Buffer.from(JSON.stringify(v)).toString("base64url")).join(".") + ".SECRETSIGNATURE";
const now = START / 1000;
const ID = { iss: IDP, aud: "web", nonce: "SECRET-NONCE", iat: now + 5, exp: now + 300, sub: "SECRET-SUBJECT", email: "jane@example.com" };
const ACCESS = { iss: IDP, aud: "shop-api", scope: "openid", iat: now + 5, exp: now + 300, sub: "SECRET-SUBJECT" };

/** A login that works. Every test changes one thing. */
function login() {
  const query = new URLSearchParams({
    client_id: "web", response_type: "code", scope: "openid", redirect_uri: CALLBACK, state: "SECRET-STATE",
    nonce: "SECRET-NONCE", code_challenge: CHALLENGE, code_challenge_method: "S256",
  });
  const calls = {
    discovery: { at: 0, url: `${IDP}/.well-known/openid-configuration`, json: { issuer: IDP } } as Call,
    jwks: { at: 0.1, url: `${IDP}/protocol/openid-connect/certs`, json: { keys: [{ kid: "key-1" }] } } as Call,
    start: { at: 1, url: `${APP}/login`, status: 302, answer: { Location: `${IDP}/protocol/openid-connect/auth?${query}`, "Set-Cookie": "sid=SECRET-SID; Path=/; Secure; HttpOnly; SameSite=Lax" } } as Call,
    authorize: { at: 2, url: `${IDP}/protocol/openid-connect/auth?${query}`, status: 302 } as Call,
    callback: { at: 4, url: `${CALLBACK}?code=SECRET-CODE&state=SECRET-STATE`, status: 302, headers: { Cookie: "sid=SECRET-SID" } } as Call,
    token: {
      at: 5, url: `${IDP}/protocol/openid-connect/token`, json: { id_token: jwt(ID), access_token: jwt(ACCESS), refresh_token: "SECRET-REFRESH" },
      form: { grant_type: "authorization_code", client_id: "web", client_secret: "SECRET-CLIENT", code: "SECRET-CODE", redirect_uri: CALLBACK, code_verifier: VERIFIER },
    } as Call,
    api: { at: 6, url: "https://api.example.com/orders", headers: { Authorization: `Bearer ${jwt(ACCESS)}` } } as Call,
  };
  return calls;
}
const keys = (calls: Call[]) => analyse(parseHar(har(calls))).findings.map((f) => f.key);
const changed = (change: (calls: ReturnType<typeof login>) => void, more: Call[] = []) => {
  const calls = login();
  change(calls);
  return keys([...Object.values(calls), ...more]);
};

function run(files: string[], extra: string[] = []) {
  const dir = mkdtempSync(join(tmpdir(), "trace-"));
  try {
    const paths = files.map((text, i) => { const path = join(dir, `${i}.har`); writeFileSync(path, text); return path; });
    const { status, stdout, stderr } = spawnSync(process.execPath, [SCRIPT, ...paths, ...extra], { encoding: "utf8" });
    return { status, output: stdout + stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a working login has no findings", () => {
  assert.deepEqual(changed(() => {}), []);
});

test("values that do not fit together are found", () => {
  const form = (values: Record<string, string>) => (c: ReturnType<typeof login>) => Object.assign(c.token.form!, values);
  const claims = (id: object) => (c: ReturnType<typeof login>) => { c.token.json = { id_token: jwt({ ...ID, ...id }) }; };
  assert.deepEqual(changed(form({ code_verifier: "other" })), ["pkce-mismatch"]);
  assert.deepEqual(changed((c) => { delete c.token.form!.code_verifier; }), ["pkce-verifier-missing"]);
  assert.deepEqual(changed(form({ redirect_uri: `${CALLBACK}/` })), ["redirect-differs"]);
  assert.deepEqual(changed(form({ client_id: "other" })), ["client-differs"]);
  assert.deepEqual(changed((c) => { c.callback.url = c.callback.url.replace("SECRET-STATE", "OTHER"); }), ["state-unknown"]);
  assert.deepEqual(changed(claims({ nonce: "other" })), ["nonce-mismatch"]);
  assert.deepEqual(changed(claims({ aud: "other" })), ["id-token-audience"]);
  assert.deepEqual(changed(claims({ iss: `${IDP}/` })), ["token-issuer"]);
  assert.deepEqual(changed(claims({ iat: now + 500, exp: now + 900 })), ["clock-skew"]);
  assert.deepEqual(changed((c) => { c.jwks.json = { keys: [{ kid: "new" }] }; }), ["unknown-key"]);
  assert.deepEqual(changed((c) => { c.discovery.url = "http://keycloak:8080/realms/shop/.well-known/openid-configuration"; }), ["discovery-issuer"]);
});

test("refused requests are explained", () => {
  assert.deepEqual(changed((c) => { c.authorize.status = 400; }), ["authorize-rejected"]);
  const again = changed((c) => { c.token.at = 4.5; }, [{ ...login().token, at: 5, status: 400, json: { error: "invalid_grant", error_description: "Code not valid" } }]);
  assert.deepEqual(again, ["token-error@invalid_grant", "code-reused"]);
  const expired = changed((c) => { c.api.at = 400; c.api.status = 401; c.api.answer = { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="expired"' }; });
  assert.deepEqual(expired, ["api-401@api.example.com", "token-expired"]);
  const wrong = changed((c) => { c.api.status = 401; c.api.headers = { Authorization: `Bearer ${jwt(ID)}` }; });
  assert.ok(wrong.includes("id-token-as-access-token"));
});

test("browser problems are found", () => {
  assert.deepEqual(changed((c) => { c.callback.headers = { Cookie: "other=1" }; }), ["cookie-not-sent"]);
  assert.deepEqual(changed((c) => { c.token.headers = { Origin: APP }; }), ["cors"]);
  assert.deepEqual(changed((c) => { c.token.headers = { Origin: APP }; c.token.answer = { "Access-Control-Allow-Origin": APP }; }), []);
  const { authorize } = login();
  assert.deepEqual(changed(() => {}, [3, 8, 12].map((at) => ({ ...authorize, at }))), ["login-loop"]);
  assert.ok(changed((c) => { for (const call of [c.start, c.authorize]) { call.url = call.url.replace("https%3A%2F%2Fapp", "http%3A%2F%2Fapp"); } }).includes("http-redirect-uri"));
});

test("without cookie headers nothing is claimed about cookies", () => {
  const calls = login();
  delete calls.callback.headers;
  const trace = analyse(parseHar(har(Object.values(calls))));
  assert.deepEqual(trace.findings, []);
  assert.match(render(trace), /No cookie headers/);
});

test("secrets never appear in the output, also when the login fails", () => {
  const calls = login();
  const failed: Call = { ...calls.token, at: 6, status: 400, json: { error: "invalid_grant", error_description: `code ${VERIFIER} of jane@example.com` } };
  const { status, output } = run([har([...Object.values(calls), failed])]);
  assert.equal(status, 0, output);
  for (const secret of ["SECRET", "jane", "eyJ", CHALLENGE]) assert.ok(!output.includes(secret), `${secret} leaked:\n${output}`);
  assert.match(output, /code#1/);
  assert.match(output, /https:\/\/id\.example\.com\/realms\/shop\/protocol\/openid-connect\/token/);
});

test("captured text cannot break out of the table or add lines", () => {
  assert.equal(clean("a|b\n## `x` [y](z)"), "a b ## x y (z)");
  assert.equal(showUri("https://app.example.com/cb?token=1"), "https://app.example.com/cb?...");
});

test("a request recorded by browser and proxy counts once", () => {
  const { discovery, jwks, start, authorize, callback, token } = login();
  const { output } = run([har([start, authorize, callback]), har([discovery, jwks, authorize, token])]);
  assert.match(output, /Read 6 requests/);
  assert.match(output, /## Findings\n\nNone/);
});

test("exit codes", () => {
  assert.equal(run([har([{ at: 0, url: "https://example.com/" }])]).status, 1);
  assert.equal(run([]).status, 2);
  const broken = run(["SECRET no json"]);
  assert.equal(broken.status, 2);
  assert.ok(!broken.output.includes("SECRET"));
  assert.equal(run(['{"a":1}']).status, 2);
});
