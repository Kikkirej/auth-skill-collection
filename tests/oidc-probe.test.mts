/** Tests for skills/auth-oidc-external-check/scripts/probe.mts, against a small imitation of an OpenID Connect provider. */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { type Finding, modulusBits, outcome, parseTarget, probe, type Reply } from "../skills/auth-oidc-external-check/scripts/probe.mts";
import { selfSigned } from "./self-signed.mts";

const SCRIPT = join(dirname(dirname(fileURLToPath(import.meta.url))), "skills", "auth-oidc-external-check", "scripts", "probe.mts");
const reply = (status: number, body = "", headers: Reply["headers"] = {}): Reply => ({ status, body, headers });
const LOGIN = `<form action="/login"><input type="password"></form>`;
const REDIRECT = "https://app.example.com/cb";

type Behaviour = { loose: boolean; requests: string[] };

/** loose: trusts headers, publishes a private key, allows every origin and accepts every client request. */
function imitation({ loose, requests }: Behaviour) {
  return (request: IncomingMessage, response: ServerResponse) => {
    requests.push(`${request.method} ${request.url}`);
    const own = `https://${loose && request.headers["x-forwarded-host"] || `127.0.0.1:${request.socket.localPort}`}`;
    const url = new URL(request.url!, own);
    const send = (status: number, body: string, headers: Record<string, string> = {}) => {
      response.writeHead(status, { ...(loose ? {} : { "Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff" }), ...headers });
      response.end(body);
    };
    const issuer = `${own}/tenant`;
    if (url.pathname === "/tenant/.well-known/openid-configuration") {
      return send(200, JSON.stringify({
        issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/keys`,
        introspection_endpoint: `${issuer}/introspect`,
        response_types_supported: ["code", "id_token token"], grant_types_supported: ["authorization_code", "password"],
        id_token_signing_alg_values_supported: loose ? ["RS256", "none"] : ["ES256"], code_challenge_methods_supported: loose ? ["plain"] : ["S256"],
      }));
    }
    if (url.pathname === "/tenant/keys") {
      return send(200, JSON.stringify({ keys: [
        loose ? { kty: "RSA", alg: "RS256", kid: "a", n: Buffer.alloc(128, 255).toString("base64url"), d: "PRIVATE-D-VALUE" }
          : { kty: "EC", alg: "ES256", kid: "a", crv: "P-256" },
      ] }), { "Cache-Control": "max-age=3600" });
    }
    if (url.pathname === "/tenant/token") {
      const origin = loose ? { "Access-Control-Allow-Origin": String(request.headers.origin), "Access-Control-Allow-Credentials": "true" } : {};
      const form = new URLSearchParams(url.search);
      request.resume();
      return send(400, JSON.stringify({ error: loose || form.size ? "invalid_request" : "unsupported_grant_type", error_description: loose ? "Missing username" : "" }), origin);
    }
    if (url.pathname === "/tenant/introspect") return loose ? send(200, `{"active":false}`) : send(401, `{"error":"invalid_client"}`);
    if (url.pathname === "/tenant/authorize") {
      const redirect = url.searchParams.get("redirect_uri")!;
      if (!loose && (redirect !== REDIRECT || url.searchParams.get("code_challenge_method") !== "S256")) {
        return send(302, "", { Location: `${redirect}?error=invalid_request&error_description=x` });
      }
      return send(200, LOGIN);
    }
    return send(404, "");
  };
}

async function withServer(loose: boolean, body: (port: number, requests: string[]) => Promise<void>): Promise<void> {
  const requests: string[] = [];
  const server = createServer(selfSigned(), imitation({ loose, requests }));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    await body((server.address() as AddressInfo).port, requests);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function findings(port: number, path = "/tenant"): Promise<Map<string, Finding>> {
  const result = new Map<string, Finding>();
  await probe(`https://127.0.0.1:${port}${path}`, { client: "web", redirectUri: REDIRECT, timeout: 5000 },
    (finding) => result.set(`${finding.level} ${finding.key}`, finding));
  return result;
}

test("a loose provider is reported", async () => {
  await withServer(true, async (port, requests) => {
    const found = await findings(port);
    for (const key of [
      "ERROR certificate-untrusted", "WARNING hsts-missing", "NOTE nosniff-missing", "ERROR host-header-trusted", "ERROR jwks-private-key",
      "ERROR weak-rsa-key", "WARNING pkce-s256-missing", "NOTE pkce-plain-advertised", "NOTE implicit-advertised", "NOTE password-grant-advertised",
      "NOTE alg-none-advertised", "ERROR cors-token-endpoint", "WARNING introspection-open", "WARNING pkce-not-required@web",
      "ERROR pkce-plain@web", "ERROR implicit-flow@web", "WARNING redirect-path-wildcard@web", "ERROR redirect-any-host@web",
      "INFO password-grant@web",
    ]) assert.ok(found.has(key), `${key} is missing in ${[...found.keys()].join(", ")}`);
    assert.equal(found.get("INFO signing-keys")?.text, "RS256 (1024 bit)");
    assert.match(found.get("INFO tls-versions")!.text, /1\.2, 1\.3/);
    assert.match(found.get("INFO cipher-suites-1.3")!.text, /TLS_AES_128_GCM_SHA256/);
    assert.equal(found.get("INFO grant-types")?.text, "authorization_code, password");
    // The key material must not be repeated in the output.
    assert.ok(![...found.values()].some((finding) => finding.text.includes("PRIVATE-D-VALUE")));
    // It never signs in or registers: only the token and introspection endpoints receive a POST, each with made-up values.
    assert.deepEqual(requests.filter((r) => !r.startsWith("GET ")).sort(),
      ["POST /tenant/introspect", "POST /tenant/token", "POST /tenant/token"]);
  });
});

test("a strict provider has only the certificate error", async () => {
  await withServer(false, async (port) => {
    const found = await findings(port);
    const bad = [...found.keys()].filter((key) => /^(ERROR|WARNING|UNKNOWN)/.test(key));
    assert.deepEqual(bad, ["ERROR certificate-untrusted", "WARNING certificate-expires-soon"]);
    for (const key of ["host-header", "pkce", "cors-token-endpoint", "introspection", "pkce-plain@web", "implicit-flow@web",
      "redirect-any-host@web", "password-grant@web"]) assert.ok(found.has(`OK ${key}`), key);
  });
});

test("a wrong issuer path proves nothing", async () => {
  await withServer(false, async (port) => {
    const found = await findings(port, "/other");
    assert.ok(found.has("UNKNOWN discovery"));
    assert.ok(found.has("UNKNOWN client@web"));
    assert.ok(![...found.keys()].some((key) => key.startsWith("OK host-header")));
  });
});

test("a provider on plain HTTP is reported", async () => {
  const plain = createHttpServer(imitation({ loose: false, requests: [] }));
  await new Promise<void>((resolve) => plain.listen(0, "127.0.0.1", resolve));
  const httpPort = (plain.address() as AddressInfo).port;
  try {
    await withServer(false, async (port) => {
      const found = new Map<string, Finding>();
      await probe(`https://127.0.0.1:${port}/tenant`, { httpPort, timeout: 5000 }, (f) => found.set(`${f.level} ${f.key}`, f));
      assert.ok(found.has("ERROR http-plain"));
    });
  } finally {
    plain.closeAllConnections();
    await new Promise((resolve) => plain.close(resolve));
  }
});

test("answers to authorization requests", () => {
  assert.equal(outcome(reply(200, LOGIN), REDIRECT).result, "accepted");
  assert.equal(outcome(reply(200, "<html><div id=app></div>"), REDIRECT).result, "unclear");
  assert.equal(outcome(reply(200, "<title>Sign in</title> AADSTS50011: The redirect URI does not match"), REDIRECT).result, "rejected");
  assert.equal(outcome(reply(302, "", { location: "/login?state=1" }), REDIRECT).result, "accepted");
  assert.deepEqual(outcome(reply(302, "", { location: `${REDIRECT}#error=unauthorized_client&error_description=no` }), REDIRECT),
    { result: "rejected", reason: "unauthorized_client: no" });
  assert.equal(outcome(reply(302, "", { location: `${REDIRECT}?code=abc` }), REDIRECT).result, "unclear");
  assert.equal(outcome(reply(400, `{"error":"invalid_request"}`), REDIRECT).result, "rejected");
  assert.equal(outcome(reply(503), REDIRECT).result, "unclear");
});

test("addresses", () => {
  const origin = "https://id.example.com";
  assert.deepEqual(parseTarget("id.example.com"), { origin, path: "" });
  assert.deepEqual(parseTarget(`${origin}/tenant/v2.0/.well-known/openid-configuration`), { origin, path: "/tenant/v2.0" });
  assert.deepEqual(parseTarget(`${origin}:8443/realms/shop/`), { origin: `${origin}:8443`, path: "/realms/shop" });
  assert.throws(() => parseTarget("http://id.example.com"), /https/);
  assert.throws(() => parseTarget("https://me:secret@id.example.com"), /credentials/);
  assert.throws(() => parseTarget("https://id.example.com/?a=b"), /query/);
  assert.equal(modulusBits(Buffer.concat([Buffer.from([0, 0x7f]), Buffer.alloc(127, 1)]).toString("base64url")), 1023);
});

test("command line", async () => {
  const run = (...args: string[]) => new Promise<{ status: number | null; output: string }>((resolve) => {
    const child = spawn(process.execPath, [SCRIPT, ...args]);
    let output = "";
    for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => output += chunk);
    child.on("close", (status) => resolve({ status, output }));
  });
  for (const args of [[], ["http://id.example.com"], ["https://id.example.com", "--client", "web"], ["https://id.example.com", "--http-port", "x"]]) {
    const { status, output } = await run(...args);
    assert.equal(status, 2, output);
    assert.match(output, /Usage:/);
  }
  await withServer(true, async (port) => {
    const { status, output } = await run(`https://127.0.0.1:${port}/tenant`);
    assert.equal(status, 1, output);
    assert.match(output, /ERROR {3}jwks-private-key/);
  });
});
