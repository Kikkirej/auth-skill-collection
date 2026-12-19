/** Tests for skills/auth-keycloak-external-check/scripts/probe.mts, against a small imitation of Keycloak. */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  access, checkLoginPage, dhBits, type Finding, modulusBits, outcome, parseTarget, probe, type Reply, serverHello, suiteKind,
} from "../skills/auth-keycloak-external-check/scripts/probe.mts";

const SCRIPT = join(
  dirname(dirname(fileURLToPath(import.meta.url))), "skills", "auth-keycloak-external-check", "scripts", "probe.mts",
);

/** A self-signed certificate for localhost, made here so that no private key is in the repository. */
function selfSigned(): { key: string; cert: string } {
  const der = (tag: number, ...parts: Uint8Array[]): Buffer => {
    const body = Buffer.concat(parts);
    const size = body.length < 128 ? [body.length]
      : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 255];
    return Buffer.concat([Buffer.from([tag, ...size]), body]);
  };
  const oid = (...bytes: number[]) => der(6, Buffer.from(bytes));
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const algorithm = der(0x30, oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2)); // ecdsa-with-SHA256
  const name = der(0x30, der(0x31, der(0x30, oid(0x55, 4, 3), der(0x0c, Buffer.from("localhost")))));
  const time = (days: number) =>
    der(0x17, Buffer.from(`${new Date(Date.now() + days * 86_400_000).toISOString().slice(2, 19).replace(/[-:T]/g, "")}Z`));
  const body = der(0x30, der(2, Buffer.from([1])), algorithm, name, der(0x30, time(-1), time(5.5)), name,
    publicKey.export({ type: "spki", format: "der" }));
  const signature = der(3, Buffer.from([0]), sign("sha256", body, privateKey));
  const cert = der(0x30, body, algorithm, signature).toString("base64").replace(/.{64}/g, "$&\n");
  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }) as string,
    cert: `-----BEGIN CERTIFICATE-----\n${cert}\n-----END CERTIFICATE-----\n`,
  };
}

const reply = (status: number, body = "", headers: Reply["headers"] = {}): Reply => ({ status, body, headers });
const LOGIN = `<form action="/realms/shop/login-actions/authenticate"><input type="password"></form>`;

type Behaviour = { open: boolean; requests: string[] };

/** open: everything is reachable and loose. Otherwise admin paths are blocked and clients are strict. */
function imitation({ open, requests }: Behaviour) {
  return (request: IncomingMessage, response: ServerResponse) => {
    requests.push(`${request.method} ${request.url}`);
    const own = `https://${open && request.headers["x-forwarded-host"] || `127.0.0.1:${request.socket.localPort}`}`;
    const url = new URL(request.url!.replace(/^\/+/, "/"), own);
    const send = (status: number, body: string, headers: Record<string, string | string[]> = {}) => {
      response.writeHead(status, {
        ...(open ? {} : { "Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "frame-ancestors 'self'" }), ...headers,
      });
      response.end(body);
    };
    const path = url.pathname;
    if (!open && /^\/(admin|realms\/master)/.test(path)) return send(403, "Forbidden");
    if (!open && path === "/realms/shop") return send(404, ""); // a strict proxy publishes only what clients need
    if (path === "/realms/shop" || path === "/realms/master") return send(200, JSON.stringify({ realm: path.split("/")[2] }));
    if (/^\/admin\/\w+\/console\/$/.test(path)) return send(200, "<title>Keycloak Administration Console</title>");
    if (path === "/admin/realms") return send(401, `{"error":"HTTP 401 Unauthorized"}`);
    if (path === "/metrics" && open) return send(200, "# HELP jvm_info\n");
    if (path === "/realms/shop/.well-known/openid-configuration") {
      const issuer = `${own}/realms/shop`;
      return send(200, JSON.stringify({ issuer, token_endpoint: `${issuer}/protocol/openid-connect/token` }));
    }
    if (path === "/realms/shop/account/") {
      return open ? send(200, "<title>Account Management</title>") : send(404, `{"error":"account management not enabled"}`);
    }
    if (path.endsWith("/certs")) {
      return send(200, JSON.stringify({ keys: [{ alg: "RS256", use: "sig", n: Buffer.alloc(256, 255).toString("base64url") }] }));
    }
    if (path.endsWith("/token") && request.method === "POST") {
      return send(400, JSON.stringify(open ? { error: "invalid_request", error_description: "Missing parameter: username" }
        : { error: "unauthorized_client", error_description: "Client not allowed for direct access grants" }));
    }
    if (path.endsWith("/auth")) {
      const redirect = url.searchParams.get("redirect_uri")!;
      if (!open && redirect.endsWith("/account/")) return send(400, `<p class="instruction">Client disabled.</p>`);
      const good = redirect === "https://app.example.com/cb" || redirect.endsWith("/account/");
      if (!open && !good) return send(400, `<p class="instruction">Invalid parameter: redirect_uri</p>`);
      if (!open && (url.searchParams.get("code_challenge_method") !== "S256")) {
        return send(302, "", { Location: `${redirect}?error=invalid_request&error_description=x` });
      }
      return send(200, LOGIN);
    }
    return send(404, "");
  };
}

async function withServer(open: boolean, body: (port: number, requests: string[]) => Promise<void>): Promise<void> {
  const requests: string[] = [];
  const server = createServer(selfSigned(), imitation({ open, requests }));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    await body((server.address() as AddressInfo).port, requests);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function findings(port: number, extraPorts: number[] = [], realms = ["shop"]): Promise<Map<string, Finding>> {
  const result = new Map<string, Finding>();
  await probe(`https://127.0.0.1:${port}`, {
    realms, client: "web", redirectUri: "https://app.example.com/cb", extraPorts, timeout: 5000,
  }, (finding) => result.set(`${finding.level} ${finding.key}`, finding));
  return result;
}

test("an open server is reported", async () => {
  await withServer(true, async (port, requests) => {
    const found = await findings(port);
    for (const key of [
      "ERROR certificate-untrusted", "WARNING certificate-expires-soon", "ERROR admin-console-exposed", "ERROR admin-api-exposed",
      "ERROR master-realm-exposed", "WARNING metrics-exposed", "ERROR host-header-trusted@shop", "WARNING hsts-missing@shop",
      "WARNING clickjacking@shop", "WARNING pkce-not-required@shop/web", "ERROR pkce-plain@shop/web", "ERROR implicit-flow@shop/web",
      "WARNING redirect-path-wildcard@shop/web", "ERROR redirect-any-host@shop/web", "INFO password-grant@shop/web",
    ]) assert.ok(found.has(key), `${key} is missing in ${[...found.keys()].join(", ")}`);
    assert.equal(found.get("INFO signing-keys@shop")?.text, "RS256 (2048 bit)");
    assert.match(found.get("INFO tls-versions")!.text, /1\.2, 1\.3/);
    assert.match(found.get("INFO cipher-suites-1.2")!.text, /TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256/);
    assert.match(found.get("INFO cipher-suites-1.3")!.text, /TLS_AES_128_GCM_SHA256/);
    assert.equal(found.get("INFO account-console@shop")?.text, "enabled and reachable");

    // It must never try to sign in or to change something.
    assert.deepEqual(requests.filter((r) => !r.startsWith("GET ")), ["POST /realms/shop/protocol/openid-connect/token"]);
    assert.ok(!requests.some((r) => /clients-registrations|login-actions/.test(r)));
  });
});

test("a protected server has only the certificate error", async () => {
  await withServer(false, async (port) => {
    const found = await findings(port);
    const bad = [...found.keys()].filter((key) => /^(ERROR|WARNING|UNKNOWN)/.test(key));
    assert.deepEqual(bad, ["ERROR certificate-untrusted", "WARNING certificate-expires-soon"]);
    for (const key of ["admin-console-blocked", "admin-api-blocked", "master-realm-blocked", "host-header@shop"]) {
      assert.ok(found.has(`OK ${key}`), key);
    }
    assert.equal(found.get("INFO account-console@shop")?.text, "disabled in Keycloak");
    assert.match(found.get("INFO login-page@shop")!.text, /password form/); // through the named client
  });
});

test("blocked paths prove nothing if Keycloak was not found", async () => {
  await withServer(false, async (port) => {
    const found = await findings(port, [], []);
    assert.ok(found.has("UNKNOWN keycloak"));
    assert.ok(found.has("UNKNOWN admin-console"));
    assert.ok(![...found.keys()].some((key) => key.endsWith("-blocked")));
  });
});

test("cipher suites of a server are listed and rated", async () => {
  const server = createServer({ ...selfSigned(), maxVersion: "TLSv1.2", ciphers: "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-SHA" },
    imitation({ open: true, requests: [] }));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const found = await findings((server.address() as AddressInfo).port);
    assert.deepEqual(found.get("INFO cipher-suites-1.2")!.text.split(", ").sort(),
      ["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"]);
    assert.ok(found.has("NOTE tls13-missing"));
    assert.ok(found.get("NOTE tls-cbc-cipher")!.text.endsWith(": TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"));
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
  for (const [name, kind] of [
    ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "broken"], ["TLS_DH_anon_WITH_AES_128_GCM_SHA256", "broken"], ["TLS_DHE_RSA_WITH_DES_CBC_SHA", "broken"],
    ["TLS_RSA_WITH_AES_128_GCM_SHA256", "no-forward-secrecy"], ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "cbc"],
    ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "modern"], ["TLS_AES_128_GCM_SHA256", "modern"],
  ]) assert.equal(suiteKind(name), kind, name);
});

test("another port that serves Keycloak is reported", async () => {
  const direct = createHttpServer(imitation({ open: true, requests: [] }));
  await new Promise<void>((resolve) => direct.listen(0, "127.0.0.1", resolve));
  const extra = (direct.address() as AddressInfo).port;
  try {
    await withServer(false, async (port) => {
      assert.ok((await findings(port, [extra])).has(`ERROR port-${extra}-keycloak`));
    });
  } finally {
    direct.closeAllConnections();
    await new Promise((resolve) => direct.close(resolve));
  }
});

test("only a refusal counts as blocked", () => {
  const marker = /"realm"/;
  assert.equal(access(reply(200, `{"realm":"master"}`), marker), "exposed");
  for (const status of [403, 404]) assert.equal(access(reply(status), marker), "blocked");
  assert.equal(access({ ...reply(0), error: "timeout" }, marker), "blocked");
  for (const status of [401, 302]) assert.equal(access(reply(status), marker), "gateway");
  for (const status of [200, 429, 503]) assert.equal(access(reply(status), marker), "unclear");
  assert.equal(access({ ...reply(0), error: "ENOTFOUND" }, marker), "unclear");
});

test("answers to authorization requests", () => {
  const origin = "https://id.example.com";
  assert.equal(outcome(reply(200, LOGIN), origin).result, "accepted");
  assert.equal(outcome(reply(200, "Just a moment"), origin).result, "unclear");
  assert.equal(outcome(reply(303, "", { location: "/realms/shop/broker/corp/login" }), origin).result, "accepted");
  assert.deepEqual(outcome(reply(302, "", { location: "https://app.example.com/cb#error=unauthorized_client&error_description=no" }), origin),
    { result: "rejected", reason: "unauthorized_client: no" });
  assert.deepEqual(outcome(reply(400, `<p class="instruction">Client not found.</p>`), origin),
    { result: "rejected", reason: "Client not found." });
  assert.equal(outcome(reply(503), origin).result, "unclear");
});

test("login page: cookies, foreign scripts and insecure forms", () => {
  const found: string[] = [];
  checkLoginPage(reply(200, `<script src="https://cdn.example.net/a.js"></script><form action="http://id.example.com/x">`, {
    "x-frame-options": "SAMEORIGIN",
    "set-cookie": ["AUTH_SESSION_ID=1; Path=/", "KC_AUTH_SESSION_HASH=1; Secure", "KC_RESTART=1;Secure;HttpOnly"],
  }), "https://id.example.com", (level, key, text) => found.push(`${level} ${key} ${text}`));
  const all = found.join("\n");
  for (const text of [
    "OK clickjacking", "WARNING cookie-not-secure AUTH_SESSION_ID", "WARNING cookie-not-httponly AUTH_SESSION_ID",
    "ERROR login-over-http", "NOTE login-foreign-script scripts from https://cdn.example.net",
  ]) assert.ok(all.includes(text), `${text} is missing in ${all}`);
  assert.doesNotMatch(all, /KC_/);
});

test("addresses", () => {
  const origin = "https://id.example.com";
  assert.deepEqual(parseTarget("id.example.com"), { origin, prefix: "", realm: undefined });
  assert.deepEqual(parseTarget(`${origin}/auth/realms/my%20shop/account/`), { origin, prefix: "/auth", realm: "my shop" });
  assert.deepEqual(parseTarget(`${origin}:8443/auth/admin/master/console/`), { origin: `${origin}:8443`, prefix: "/auth", realm: undefined });
  assert.throws(() => parseTarget("http://id.example.com"), /https/);
  assert.throws(() => parseTarget("https://me:secret@id.example.com"), /credentials/);
});

test("ServerHello and key size", () => {
  const hello = (version: number[], cipher: number[], extensions: number[] = []) => {
    const body = [...version, ...Array<number>(32).fill(0), 0, ...cipher, 0, 0, extensions.length, ...extensions];
    return Buffer.from([22, 3, 3, 0, body.length + 4, 2, 0, 0, body.length, ...body]);
  };
  assert.deepEqual(serverHello(hello([3, 1], [0, 10])), { version: 0x301, cipher: 0x000a });
  assert.deepEqual(serverHello(hello([3, 3], [0x13, 1], [0, 43, 0, 2, 3, 4])), { version: 0x304, cipher: 0x1301 });
  assert.equal(serverHello(hello([3, 1], [0, 10]).subarray(0, 20)), undefined);
  assert.equal(serverHello(Buffer.from([21, 3, 1, 0, 2, 2, 70])), "refused");
  // ServerHello and ServerKeyExchange with a prime of 1024 bits, in two records
  const prime = Buffer.alloc(128, 255), exchange = Buffer.concat([Buffer.from([12, 0, 0, 132, 0, 128]), prime, Buffer.from([0, 0])]);
  const records = Buffer.concat([hello([3, 3], [0, 0x9e]), Buffer.from([22, 3, 3, 0, 60]), exchange.subarray(0, 60),
    Buffer.from([22, 3, 3, 0, exchange.length - 60]), exchange.subarray(60)]);
  assert.equal(dhBits(records), 1024);
  assert.equal(dhBits(records.subarray(0, -10)), undefined);
  assert.equal(modulusBits(Buffer.concat([Buffer.from([0, 0x7f]), Buffer.alloc(127, 1)]).toString("base64url")), 1023);
});

test("command line", async () => {
  const run = (...args: string[]) => new Promise<{ status: number | null; output: string }>((resolve) => {
    const child = spawn(process.execPath, [SCRIPT, ...args]);
    let output = "";
    for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => output += chunk);
    child.on("close", (status) => resolve({ status, output }));
  });
  for (const args of [[], ["http://id.example.com"], ["https://id.example.com", "--client", "web"], ["https://id.example.com", "--extra-ports", "x"]]) {
    const { status, output } = await run(...args);
    assert.equal(status, 2, output);
    assert.match(output, /Usage:/);
  }
  await withServer(true, async (port) => {
    const { status, output } = await run(`https://127.0.0.1:${port}/realms/shop`, "--extra-ports", "none");
    assert.equal(status, 1, output);
    assert.match(output, /ERROR {3}admin-api-exposed/);
  });
});
