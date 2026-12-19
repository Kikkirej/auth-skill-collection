#!/usr/bin/env node
/**
 * Check a Keycloak server from the outside: TLS, admin access, management endpoints, realm metadata, login page
 * and, if asked, one client. Only for servers you may test.
 *
 * Sends a small number of harmless requests: no logins, no passwords, no registration, nothing is changed.
 * Needs Node.js 22.18+ or Bun and nothing else.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, realpathSync } from "node:fs";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect, isIP } from "node:net";
import { connect as tlsConnect, type PeerCertificate } from "node:tls";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export type Level = "ERROR" | "WARNING" | "NOTE" | "UNKNOWN" | "OK" | "INFO";
export type Finding = { level: Level; key: string; text: string };
export type Reply = { status: number; headers: IncomingHttpHeaders; body: string; error?: string };
export type Options = {
  realms: string[]; client?: string; redirectUri?: string; httpPort?: number; extraPorts: number[]; timeout: number;
};
type Report = (level: Level, key: string, text: string) => void;
type Target = { origin: string; host: string; port: number; prefix: string; timeout: number };
type Json = Record<string, unknown>;
type Client = { id: string; redirectUri: string };

const FOREIGN_HOST = "probe.invalid"; // reserved name that can never exist (RFC 2606)
const MAX_BODY = 300_000;
const INSTRUCTION = /class=["']instruction["'][^>]*>([^<]+)/; // the message on an error page of Keycloak

/** Server data goes to a terminal and to an agent: one short line without control characters. */
const clean = (value: unknown, max = 160) => String(value).replace(/[\p{C}\s]+/gu, " ").trim().slice(0, max);

function request(url: string, timeout: number, options: { headers?: Record<string, string>; form?: string } = {}): Promise<Reply> {
  const [, scheme, authority, path] = url.match(/^(https?):\/\/([^/?#]+)(.*)$/)!;
  const { hostname, port } = new URL(`${scheme}://${authority}`);
  const host = hostname.replace(/^\[|\]$/g, "");
  return new Promise((resolve) => {
    const failed = (error: string) => resolve({ status: 0, headers: {}, body: "", error });
    const send = scheme === "https" ? httpsRequest : httpRequest;
    const call = send({
      host, port: port || (scheme === "https" ? 443 : 80), path: path || "/", // a raw path, so it is not normalised
      method: options.form === undefined ? "GET" : "POST",
      agent: false,
      headers: {
        Host: authority, "User-Agent": "keycloak-external-check", Accept: "*/*",
        ...(options.form === undefined ? {} : {
          "Content-Type": "application/x-www-form-urlencoded", "Content-Length": String(Buffer.byteLength(options.form)),
        }),
        ...options.headers,
      },
      // The certificate is checked separately. No request contains anything confidential.
      ...(scheme === "https" ? { rejectUnauthorized: false, servername: isIP(host) ? "" : host } : {}),
    }, (response) => {
      let body = "";
      const done = () => {
        clearTimeout(timer);
        resolve({ status: response.statusCode ?? 0, headers: response.headers, body });
      };
      response.setEncoding("utf8");
      response.on("data", (chunk: string) => {
        body += chunk;
        if (body.length > MAX_BODY) {
          done();
          call.destroy();
        }
      });
      response.on("end", done);
      response.on("error", done);
    });
    const timer = setTimeout(() => {
      failed("timeout");
      call.destroy();
    }, timeout);
    call.on("error", (error: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      failed(error.code ?? error.message);
    });
    call.end(options.form);
  });
}

function parseJson(body: string): Json | undefined {
  try {
    const value: unknown = JSON.parse(body);
    return typeof value === "object" && value !== null && !Array.isArray(value) ? value as Json : undefined;
  } catch {
    return undefined;
  }
}

const one = (value: string | string[] | undefined) => (Array.isArray(value) ? value.join(", ") : value ?? "");

// ---------------------------------------------------------------------------------------------------------------
// TLS

const word = (value: number) => [value >> 8, value & 255];
const block = (bytes: number[]) => [...word(bytes.length), ...bytes];
const extension = (type: number, bytes: number[]) => [...word(type), ...block(bytes)];

const TLS13_SUITES: Record<string, number> = {
  TLS_AES_128_GCM_SHA256: 0x1301, TLS_AES_256_GCM_SHA384: 0x1302, TLS_CHACHA20_POLY1305_SHA256: 0x1303,
  TLS_AES_128_CCM_SHA256: 0x1304, TLS_AES_128_CCM_8_SHA256: 0x1305,
};
/** Suites up to TLS 1.2 with their IANA names and numbers. */
const SUITES: Record<string, number> = {
  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: 0xc02b, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: 0xc02c,
  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: 0xc02f, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: 0xc030,
  TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: 0xcca9, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: 0xcca8,
  TLS_DHE_RSA_WITH_AES_128_GCM_SHA256: 0x009e, TLS_DHE_RSA_WITH_AES_256_GCM_SHA384: 0x009f,
  TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256: 0xccaa,
  TLS_ECDHE_ECDSA_WITH_AES_128_CCM: 0xc0ac, TLS_ECDHE_ECDSA_WITH_AES_256_CCM: 0xc0ad,
  TLS_DHE_RSA_WITH_AES_128_CCM: 0xc09e, TLS_DHE_RSA_WITH_AES_256_CCM: 0xc09f,
  TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: 0xc009, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: 0xc00a,
  TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: 0xc013, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: 0xc014,
  TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: 0xc023, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384: 0xc024,
  TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: 0xc027, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384: 0xc028,
  TLS_DHE_RSA_WITH_AES_128_CBC_SHA: 0x0033, TLS_DHE_RSA_WITH_AES_256_CBC_SHA: 0x0039,
  TLS_DHE_RSA_WITH_AES_128_CBC_SHA256: 0x0067, TLS_DHE_RSA_WITH_AES_256_CBC_SHA256: 0x006b,
  TLS_RSA_WITH_AES_128_GCM_SHA256: 0x009c, TLS_RSA_WITH_AES_256_GCM_SHA384: 0x009d,
  TLS_RSA_WITH_AES_128_CCM: 0xc09c, TLS_RSA_WITH_AES_256_CCM: 0xc09d,
  TLS_RSA_WITH_AES_128_CBC_SHA: 0x002f, TLS_RSA_WITH_AES_256_CBC_SHA: 0x0035,
  TLS_RSA_WITH_AES_128_CBC_SHA256: 0x003c, TLS_RSA_WITH_AES_256_CBC_SHA256: 0x003d,
  TLS_RSA_WITH_3DES_EDE_CBC_SHA: 0x000a, TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA: 0x0016,
  TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA: 0xc008, TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: 0xc012,
  TLS_RSA_WITH_RC4_128_MD5: 0x0004, TLS_RSA_WITH_RC4_128_SHA: 0x0005,
  TLS_ECDHE_ECDSA_WITH_RC4_128_SHA: 0xc007, TLS_ECDHE_RSA_WITH_RC4_128_SHA: 0xc011,
  TLS_RSA_WITH_DES_CBC_SHA: 0x0009, TLS_DHE_RSA_WITH_DES_CBC_SHA: 0x0015,
  TLS_RSA_WITH_NULL_MD5: 0x0001, TLS_RSA_WITH_NULL_SHA: 0x0002, TLS_RSA_WITH_NULL_SHA256: 0x003b,
  TLS_ECDHE_ECDSA_WITH_NULL_SHA: 0xc006, TLS_ECDHE_RSA_WITH_NULL_SHA: 0xc010,
  TLS_RSA_EXPORT_WITH_RC4_40_MD5: 0x0003, TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5: 0x0006,
  TLS_RSA_EXPORT_WITH_DES40_CBC_SHA: 0x0008, TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA: 0x0014,
  TLS_DH_anon_WITH_RC4_128_MD5: 0x0018, TLS_DH_anon_WITH_3DES_EDE_CBC_SHA: 0x001b,
  TLS_DH_anon_WITH_AES_128_CBC_SHA: 0x0034, TLS_DH_anon_WITH_AES_256_CBC_SHA: 0x003a,
  TLS_DH_anon_WITH_AES_128_CBC_SHA256: 0x006c, TLS_DH_anon_WITH_AES_256_CBC_SHA256: 0x006d,
  TLS_DH_anon_WITH_AES_128_GCM_SHA256: 0x00a6, TLS_DH_anon_WITH_AES_256_GCM_SHA384: 0x00a7,
  TLS_ECDH_anon_WITH_AES_128_CBC_SHA: 0xc018, TLS_ECDH_anon_WITH_AES_256_CBC_SHA: 0xc019,
};

export function suiteKind(name: string): "broken" | "no-forward-secrecy" | "cbc" | "modern" {
  if (/3DES|RC4|RC2|_DES|NULL|EXPORT|anon/.test(name)) return "broken";
  if (name.startsWith("TLS_RSA_")) return "no-forward-secrecy";
  return name.includes("_CBC_") ? "cbc" : "modern";
}
export const TLS_VERSIONS: Record<string, number> = { "SSL 3.0": 0x300, "1.0": 0x301, "1.1": 0x302, "1.2": 0x303, "1.3": 0x304 };

/** Written by hand, because current runtimes refuse to offer the old versions and ciphers we look for. */
function clientHello(host: string, version: number, ciphers: number[]): Buffer {
  const tls13 = version === 0x304;
  const name = [...Buffer.from(host)];
  const groups = [0x001d, 0x0017, 0x0018, 0x0019].flatMap(word);
  const signatures = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201].flatMap(word);
  const extensions = [
    ...(isIP(host) ? [] : extension(0, block([0, ...block(name)]))),
    ...extension(10, block(groups)),
    ...extension(11, [1, 0]),
    ...(version >= 0x303 ? extension(13, block(signatures)) : []),
    ...(tls13 ? extension(43, [2, ...word(version)]) : []),
    ...(tls13 ? extension(51, block([...word(0x001d), ...block([...randomBytes(32)])])) : []),
  ];
  const session = tls13 ? [32, ...randomBytes(32)] : [0];
  const hello = [
    ...word(Math.min(version, 0x303)), ...randomBytes(32), ...session, ...block(ciphers.flatMap(word)), 1, 0,
    ...(version === 0x300 ? [] : block(extensions)),
  ];
  const handshake = [1, 0, ...word(hello.length), ...hello];
  return Buffer.from([22, ...word(version === 0x300 ? 0x300 : 0x301), ...block(handshake)]);
}

/** Version and cipher of a ServerHello, "refused" for an alert, undefined while it is incomplete. */
export function serverHello(data: Buffer): { version: number; cipher: number } | "refused" | undefined {
  if (data.length && data[0] !== 22) return "refused";
  if (data.length < 5 || data.length < 5 + data.readUInt16BE(3)) return undefined;
  const hello = data.subarray(5, 5 + data.readUInt16BE(3));
  if (hello.length < 41 || hello[0] !== 2) return "refused";
  let at = 39 + hello[38];
  if (hello.length < at + 2) return "refused";
  let version = hello.readUInt16BE(4);
  const cipher = hello.readUInt16BE(at);
  at += 5; // cipher, compression, length of the extensions
  while (at + 4 <= hello.length) {
    const type = hello.readUInt16BE(at), length = hello.readUInt16BE(at + 2);
    if (type === 43 && at + 6 <= hello.length) version = hello.readUInt16BE(at + 4);
    at += 4 + length;
  }
  return { version, cipher };
}

/** Size of the prime in a ServerKeyExchange for a DHE suite, undefined until that message has arrived completely. */
export function dhBits(data: Buffer): number | undefined {
  const parts: Buffer[] = [];
  for (let at = 0; at + 5 <= data.length && data[at] === 22; at += 5 + data.readUInt16BE(at + 3)) {
    parts.push(data.subarray(at + 5, at + 5 + data.readUInt16BE(at + 3)));
  }
  const messages = Buffer.concat(parts);
  for (let at = 0; at + 4 <= messages.length;) {
    const end = at + 4 + messages.readUIntBE(at + 1, 3);
    if (messages[at] === 12 && end >= at + 6 && end <= messages.length) {
      const prime = messages.subarray(at + 6, Math.min(end, at + 6 + messages.readUInt16BE(at + 4)));
      return BigInt(`0x${prime.toString("hex") || "0"}`).toString(2).length;
    }
    at = end;
  }
  return undefined;
}

function readDhBits(target: Target, version: number, ciphers: number[]): Promise<number | undefined> {
  return new Promise((resolve) => {
    let data = Buffer.alloc(0);
    const socket = connect({ host: target.host, port: target.port });
    const done = (bits?: number) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(bits);
    };
    const timer = setTimeout(() => done(), target.timeout);
    socket.on("connect", () => socket.write(clientHello(target.host, version, ciphers)));
    socket.on("data", (chunk: Buffer) => {
      data = Buffer.concat([data, chunk]);
      const bits = dhBits(data);
      if (bits) done(bits);
      else if (data.length > MAX_BODY) done();
    });
    socket.on("error", () => done());
    socket.on("close", () => done());
  });
}

/** The cipher the server picks, false: refused, undefined: no answer */
export function negotiate(
  target: Pick<Target, "host" | "port" | "timeout">, version: number, ciphers: number[],
): Promise<number | false | undefined> {
  return new Promise((resolve) => {
    let data = Buffer.alloc(0), connected = false;
    const socket = connect({ host: target.host, port: target.port });
    const done = (result: number | false | undefined) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(result);
    };
    const timer = setTimeout(() => done(undefined), target.timeout);
    socket.on("connect", () => {
      connected = true;
      socket.write(clientHello(target.host, version, ciphers));
    });
    socket.on("data", (chunk: Buffer) => {
      data = Buffer.concat([data, chunk]);
      const answer = serverHello(data);
      if (answer) done(answer !== "refused" && answer.version === version && ciphers.includes(answer.cipher) && answer.cipher);
    });
    socket.on("error", () => done(connected ? false : undefined));
    socket.on("close", () => done(connected ? false : undefined));
  });
}

/** Offer all suites, then all but the one that was picked, and so on. `complete` is false if an answer is missing. */
async function acceptedSuites(target: Target, version: number): Promise<{ names: string[]; complete: boolean }> {
  const left = new Map(Object.entries(version === 0x304 ? TLS13_SUITES : SUITES).map(([name, id]) => [id, name]));
  const names: string[] = [];
  while (left.size) {
    // Some servers drop a connection now and then, so ask twice before giving up.
    const picked = await negotiate(target, version, [...left.keys()]) ?? await negotiate(target, version, [...left.keys()]);
    if (picked === undefined) return { names, complete: false };
    if (picked === false) break;
    names.push(left.get(picked)!);
    left.delete(picked);
  }
  return { names, complete: true };
}

type Certificate = { certificate?: PeerCertificate; problem?: string; address?: string; error?: string };

function readCertificate(target: Target): Promise<Certificate> {
  return new Promise((resolve) => {
    const done = (result: Certificate) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(result);
    };
    const socket = tlsConnect({
      host: target.host, port: target.port, rejectUnauthorized: false, servername: isIP(target.host) ? "" : target.host,
    }, () => done({
      certificate: socket.getPeerCertificate(),
      address: socket.remoteAddress,
      problem: socket.authorized ? undefined
        : clean((socket.authorizationError as Error & { code?: string })?.code ?? socket.authorizationError ?? "not trusted"),
    }));
    const timer = setTimeout(() => done({ error: "timeout" }), target.timeout);
    socket.on("error", (error: NodeJS.ErrnoException) => done({ error: error.code ?? error.message }));
  });
}

async function checkTls(target: Target, report: Report): Promise<void> {
  const { certificate, problem, address, error } = await readCertificate(target);
  if (address) report("INFO", "address", `the checks reached ${address}; other addresses of this name are not checked`);
  if (!certificate?.valid_to) {
    report("UNKNOWN", "certificate", `could not be read (${clean(error ?? "no certificate")})`);
  } else {
    const days = Math.floor((Date.parse(certificate.valid_to) - Date.now()) / 86_400_000);
    const details = `issued by ${clean(certificate.issuer?.O ?? certificate.issuer?.CN ?? "unknown")}, valid until ${
      clean(certificate.valid_to)} (${days} days)${certificate.bits ? `, ${certificate.bits} bit key` : ""}`;
    if (problem) {
      const hint = problem.includes("VERIFY_LEAF")
        ? "; often the server does not send the intermediate certificate, otherwise the CA is private" : "";
      report("ERROR", "certificate-untrusted", `${problem}${hint}; ${details}`);
    } else report("OK", "certificate", details);
    if (days >= 0 && days < 30) report(days < 14 ? "WARNING" : "NOTE", "certificate-expires-soon", `in ${days} days`);
  }

  const accepted: string[] = [], silent: string[] = [], suites = new Set<string>();
  for (const [name, version] of Object.entries(TLS_VERSIONS)) {
    const { names, complete } = await acceptedSuites(target, version);
    if (names.length) {
      accepted.push(name);
      report("INFO", `cipher-suites-${name.replace(" ", "").toLowerCase()}`, names.join(", "));
    }
    if (!complete) silent.push(name);
    names.forEach((suite) => suites.add(suite));
  }
  report("INFO", "tls-versions", `accepted: ${accepted.join(", ") || "none"}`);
  if (silent.length) report("UNKNOWN", "tls-versions", `no answer for ${silent.join(", ")}, so versions and cipher suites may be missing here`);
  const old = accepted.filter((name) => TLS_VERSIONS[name] < 0x303);
  if (old.length) report("ERROR", "tls-old-version", `accepts ${old.join(", ")}`);
  if (!accepted.includes("1.3") && !silent.includes("1.3")) report("NOTE", "tls13-missing", "TLS 1.3 is not offered");

  const ofKind = (kind: ReturnType<typeof suiteKind>) => [...suites].filter((name) => suiteKind(name) === kind).join(", ");
  if (ofKind("broken")) report("ERROR", "tls-broken-cipher", `accepts ${ofKind("broken")}`);
  else if (suites.size && !silent.length) report("OK", "tls-ciphers", "refuses 3DES, RC4, DES, NULL, export and anonymous cipher suites");
  if (ofKind("no-forward-secrecy")) {
    report("WARNING", "tls-no-forward-secrecy", `recorded traffic can be read if the key leaks: ${ofKind("no-forward-secrecy")}`);
  }
  const dhe = [...suites].filter((name) => name.startsWith("TLS_DHE_"));
  if (dhe.length) {
    const version = Math.max(...accepted.map((name) => TLS_VERSIONS[name]).filter((v) => v < 0x304));
    const bits = await readDhBits(target, version, dhe.map((name) => SUITES[name]));
    if (!bits) report("UNKNOWN", "tls-dh-size", "the size of the DH parameters could not be read");
    else if (bits < 2048) report(bits < 1024 ? "ERROR" : "WARNING", "tls-weak-dh", `DHE suites use parameters of only ${bits} bits`);
    else report("OK", "tls-dh-size", `${bits} bits`);
  }
  if (ofKind("cbc")) report("NOTE", "tls-cbc-cipher", `CBC suites, which SSL Labs marks as weak: ${ofKind("cbc")}`);
}

// ---------------------------------------------------------------------------------------------------------------
// Admin access

export type Access = "exposed" | "blocked" | "gateway" | "unclear";

/** An answer counts as exposed only if Keycloak sent it, and as blocked only if something really refused it. */
export function access(reply: Reply, marker: RegExp): Access {
  if (reply.status && marker.test(reply.body)) return "exposed";
  if (reply.error) return /timeout|RESET|REFUSED|socket hang up/i.test(reply.error) ? "blocked" : "unclear";
  if ([403, 404, 410, 444].includes(reply.status)) return "blocked";
  if (reply.status === 401 || (reply.status >= 300 && reply.status < 400)) return "gateway";
  return "unclear";
}

const answer = (reply: Reply) => {
  const location = reply.headers.location ? ` to ${clean(reply.headers.location.split("?")[0])}` : "";
  return reply.error ? `no answer, ${clean(reply.error)}` : `HTTP ${reply.status}${location}`;
};

const REST_MARKER = /"error"\s*:\s*"HTTP 401 Unauthorized"/;
const CONSOLE_MARKER = /keycloak admin(istration)? console|\/admin\/keycloak(\.v\d+)?\/|"consoleBaseUrl"/i;
const METRICS_MARKER = /^# (HELP|TYPE) /m;
const HEALTH_MARKER = /"status"\s*:\s*"(UP|DOWN)"/;

async function checkAdmin(target: Target, realms: string[], found: boolean, report: Report): Promise<void> {
  const get = (path: string) => request(`${target.origin}${path}`, target.timeout);
  const base = target.prefix;
  const area = async (key: string, name: string, paths: [string, RegExp][], exposedText: string): Promise<Access> => {
    const results: { path: string; reply: Reply; result: Access }[] = [];
    for (const [path, marker] of paths) {
      const reply = await get(path);
      results.push({ path, reply, result: access(reply, marker) });
    }
    const show = (wanted: Access) => results.filter((r) => r.result === wanted)
      .map((r) => `${clean(r.path)} (${answer(r.reply)})`).join(", ");
    const has = (wanted: Access) => results.some((r) => r.result === wanted);
    if (has("exposed")) {
      report("ERROR", `${key}-exposed`, `${exposedText}: ${show("exposed")}`);
      return "exposed";
    }
    if (has("gateway")) {
      report("UNKNOWN", key, `${name}: something in front of Keycloak answers, check what it protects: ${show("gateway")}`);
      return "gateway";
    }
    if (has("unclear") || !found) {
      report("UNKNOWN", key, `${name}: ${found ? "unclear answer" : "no Keycloak found, so this proves nothing"}: ${
        show("unclear") || show("blocked")}`);
      return "unclear";
    }
    report("OK", `${key}-blocked`, `${name}: ${show("blocked")}`);
    return "blocked";
  };

  await area("admin-console", "Admin Console",
    ["master", ...realms.filter((r) => r !== "master")].map((r) => [`${base}/admin/${encodeURIComponent(r)}/console/`, CONSOLE_MARKER]),
    "the Admin Console is reachable");
  const rest = await area("admin-api", "Admin REST API",
    [[`${base}/admin/realms`, REST_MARKER], [`${base}/admin/serverinfo`, REST_MARKER]],
    "the Admin REST API is reachable, a stolen token is enough to use it");
  await area("master-realm", "master realm", [
    [`${base}/realms/master`, /"realm"\s*:\s*"master"/],
    [`${base}/realms/master/.well-known/openid-configuration`, /"issuer"\s*:/],
    [`${base}/realms/master/protocol/openid-connect/token`, /"error"\s*:\s*"HTTP 405/],
  ], "administrator accounts can be attacked from here, even without the Admin Console");

  if (rest === "blocked" && found) {
    for (const path of [`/${base}/admin/realms`, `${base}/%61dmin/realms`, `${base}/realms/%2e%2e/admin/realms`]) {
      const reply = await get(path);
      if (access(reply, REST_MARKER) === "exposed") {
        report("ERROR", "admin-block-bypass", `the block can be avoided with another spelling of the path: ${path}`);
      }
    }
  }

  const start = await get(`${base}/`);
  const others = new Set([start, await get(`${base}/admin/`)].map((reply) => reply.headers.location ?? "")
    .filter((location) => URL.canParse(location, target.origin) && /\/admin(\/|$)/.test(new URL(location, target.origin).pathname))
    .map((location) => new URL(location, target.origin).host).filter((host) => host !== new URL(target.origin).host));
  if (others.size) {
    report("NOTE", "admin-host-revealed", `redirects name ${clean([...others].join(", "))} as admin address; check whether it is reachable too`);
  }
  if (/(create|set up)[^<]{0,40}(administrative|admin) user/i.test(start.body)) {
    report("ERROR", "setup-page-exposed", "the start page offers to create the first administrator");
  } else if (/welcome to [^<]{0,40}keycloak/i.test(start.body)) {
    report("WARNING", "welcome-page-exposed", "the Keycloak welcome page is public");
  }
  const debug = await get(`${base}/realms/${encodeURIComponent(realms[0] ?? "master")}/hostname-debug`);
  if (debug.status === 200 && /hostname/i.test(debug.body)) {
    report("WARNING", "hostname-debug-exposed", "hostname-debug is on and shows the server configuration");
  }
}

async function checkManagement(target: Target, report: Report): Promise<void> {
  const seen = new Set<string>();
  for (const prefix of new Set([target.prefix, ""])) {
    for (const [path, marker, level] of [["/metrics", METRICS_MARKER, "WARNING"], ["/health", HEALTH_MARKER, "NOTE"]] as const) {
      const reply = await request(`${target.origin}${prefix}${path}`, target.timeout);
      if (reply.status && marker.test(reply.body)) {
        seen.add(path);
        report(level, `${path.slice(1)}-exposed`, `${prefix}${path} is public`);
      } else if (!reply.error && ![401, 403, 404, 410].includes(reply.status)) {
        report("UNKNOWN", path.slice(1), `${prefix}${path}: ${answer(reply)}`);
      }
    }
  }
  if (!seen.size) report("OK", "management", "no metrics or health data found on the main port");
}

async function checkPorts(target: Target, options: Options, report: Report): Promise<void> {
  const name = target.host.includes(":") ? `[${target.host}]` : target.host;
  const realm = options.realms[0] ?? "master";
  if (options.httpPort) {
    const reply = await request(`http://${name}:${options.httpPort}${target.prefix}/realms/${encodeURIComponent(realm)}/.well-known/openid-configuration`, target.timeout, {
      headers: { Host: options.httpPort === 80 ? name : `${name}:${options.httpPort}` },
    });
    if (/"issuer"\s*:/.test(reply.body)) report("ERROR", "http-plain", `port ${options.httpPort} serves Keycloak without encryption`);
    else if (reply.headers.location?.startsWith("https://")) report("OK", "http-redirect", `port ${options.httpPort}: ${answer(reply)}`);
    else if (reply.headers.location) report("WARNING", "http-redirect", `port ${options.httpPort} does not redirect to HTTPS: ${answer(reply)}`);
    else if (reply.error || reply.status >= 400) report("OK", "http", `port ${options.httpPort} serves no Keycloak: ${answer(reply)}`);
    else report("UNKNOWN", "http", `port ${options.httpPort}: ${answer(reply)}`);
  }
  for (const port of options.extraPorts.filter((p) => p !== target.port)) {
    const found: string[] = [];
    let open = false;
    for (const scheme of ["https", "http"]) {
      for (const prefix of new Set([target.prefix, ""])) {
        for (const [path, marker] of [
          ["/realms/master", /"realm"\s*:\s*"master"/], [`/realms/${encodeURIComponent(realm)}`, /"realm"\s*:\s*"/],
          ["/admin/realms", REST_MARKER], ["/metrics", METRICS_MARKER], ["/health", HEALTH_MARKER],
        ] as const) {
          const reply = await request(`${scheme}://${name}:${port}${prefix}${path}`, Math.min(target.timeout, 4000));
          if (reply.status) open = true;
          if (reply.status && marker.test(reply.body)) found.push(`${scheme} ${prefix}${path}`);
          if (reply.error) break; // closed, filtered or the other scheme
        }
      }
    }
    const list = [...new Set(found)].join(", ");
    if (/realms/.test(list)) report("ERROR", `port-${port}-keycloak`, `Keycloak is reachable on port ${port}, past the rules for the main port: ${list}`);
    else if (list) report("WARNING", `port-${port}-management`, `the management interface is public on port ${port}: ${list}`);
    else if (open) report("NOTE", `port-${port}-open`, `port ${port} answers, but not as Keycloak`);
    else report("OK", `port-${port}`, "no HTTP service reachable");
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Realm

const CHALLENGE = "&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; // RFC 7636

function authorize(target: Target, realm: string, client: string, redirectUri: string, type: string, extra: string): Promise<Reply> {
  const query = `client_id=${encodeURIComponent(client)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=${type}`;
  return request(`${target.origin}${target.prefix}/realms/${encodeURIComponent(realm)}/protocol/openid-connect/auth?${query
    }&scope=openid&state=${randomUUID()}&nonce=${randomUUID()}${extra}`, target.timeout);
}

/** Where an HTML tag loads something from or sends something to. */
const links = (html: string, tag: string, attribute: string) =>
  [...html.matchAll(new RegExp(`<${tag}\\b[^>]*?\\s${attribute}\\s*=\\s*["']([^"']+)`, "gi"))].map((m) => m[1].replaceAll("&amp;", "&"));

export function checkLoginPage(reply: Reply, origin: string, report: Report): void {
  const header = (name: string) => one(reply.headers[name]);
  const policy = header("content-security-policy");
  const ancestors = policy.match(/frame-ancestors([^;]*)/i)?.[1].trim();
  if (ancestors === undefined ? !/deny|sameorigin/i.test(header("x-frame-options")) : /(^|\s)(\*|https?:)(\s|$)/.test(ancestors)) {
    report("WARNING", "clickjacking", "any website may embed the login page: no effective frame-ancestors or X-Frame-Options");
  } else report("OK", "clickjacking", `frame-ancestors ${clean(ancestors ?? "not set, X-Frame-Options is")}`);
  if (!/nosniff/i.test(header("x-content-type-options"))) report("NOTE", "nosniff-missing", "X-Content-Type-Options is missing");
  if (!header("referrer-policy")) report("NOTE", "referrer-policy-missing", "Referrer-Policy is missing");

  for (const cookie of reply.headers["set-cookie"] ?? []) {
    const name = clean(cookie.split("=")[0]), has = (flag: string) => new RegExp(`;\\s*${flag}\\s*(;|$)`, "i").test(cookie);
    if (!has("secure")) report("WARNING", "cookie-not-secure", `${name} has no Secure`);
    // KC_AUTH_SESSION_HASH is read by a script of Keycloak and is not a credential.
    if (/^(AUTH_SESSION_ID|KC_RESTART|KEYCLOAK_IDENTITY)/.test(name) && !has("httponly")) {
      report("WARNING", "cookie-not-httponly", `${name} has no HttpOnly`);
    }
  }

  const html = reply.body;
  const insecure = [...links(html, "form", "action"), ...links(html, "script", "src")].filter((url) => url.startsWith("http://"));
  if (insecure.length) report("ERROR", "login-over-http", `the login page uses ${clean(insecure[0].split("?")[0])}`);
  const foreign = new Set(links(html, "script", "src").filter((url) => URL.canParse(url, origin))
    .map((url) => new URL(url, origin).origin).filter((o) => o !== origin));
  if (foreign.size) report("NOTE", "login-foreign-script", `scripts from ${clean([...foreign].join(", "))} can read passwords`);
  const features = [
    /type=["']password["']/i.test(html) && "password form",
    /login-actions\/registration/.test(html) && "self-registration",
    /login-actions\/reset-credentials/.test(html) && "password reset",
    /name=["']rememberMe["']/.test(html) && "remember me",
    /\/broker\/[^"']+\/login/.test(html) && "other identity providers",
  ].filter(Boolean);
  report("INFO", "login-page", `shows: ${features.join(", ") || "nothing known, possibly a custom theme"}`);
}

/** Bits of an RSA modulus in a JWK. */
export const modulusBits = (n: string) => BigInt(`0x${Buffer.from(n, "base64url").toString("hex") || "0"}`).toString(2).length;

async function checkRealm(target: Target, realm: string, client: Client | undefined, report: Report): Promise<void> {
  const path = `${target.origin}${target.prefix}/realms/${encodeURIComponent(realm)}`;
  // The random query keeps caches from storing the answers to changed host headers.
  const discover = (headers?: Record<string, string>) =>
    request(`${path}/.well-known/openid-configuration?probe=${randomUUID()}`, target.timeout, { headers });
  const reply = await discover();
  const metadata = parseJson(reply.body);
  if (typeof metadata?.issuer !== "string") {
    report("UNKNOWN", "realm", `no OpenID Connect metadata: ${answer(reply)}`);
    return;
  }
  const issuer = metadata.issuer;
  report(issuer === path ? "OK" : "WARNING", "issuer", issuer === path ? clean(issuer) : `${clean(issuer)} differs from the checked address ${path}`);
  const endpoints = Object.entries(metadata).filter(([key, value]) =>
    /(_endpoint|_uri|_iframe)$/.test(key) && typeof value === "string" && URL.canParse(value)) as [string, string][];
  const plain = endpoints.filter(([, url]) => url.startsWith("http://"));
  if (plain.length) report("ERROR", "endpoint-over-http", `${plain.map(([key]) => clean(key)).join(", ")}`);
  const hosts = new Set(endpoints.map(([, url]) => new URL(url).host).filter((h) => h !== new URL(target.origin).host));
  if (hosts.size) report("NOTE", "endpoint-other-host", `metadata names ${clean([...hosts].join(", "))}; check that no internal name leaks`);

  const reflected: string[] = [];
  for (const [name, headers] of [
    ["X-Forwarded-Host", { "X-Forwarded-Host": FOREIGN_HOST }], ["Forwarded", { Forwarded: `host=${FOREIGN_HOST}` }],
    ["Host", { Host: FOREIGN_HOST }],
  ] as [string, Record<string, string>][]) {
    if (String(parseJson((await discover(headers)).body)?.issuer).includes(FOREIGN_HOST)) reflected.push(name);
  }
  if (reflected.length) {
    report("ERROR", "host-header-trusted", `a visitor can set the server address with ${reflected.join(", ")}: links in emails, such as password reset, can point to an attacker`);
  } else report("OK", "host-header", "changed host headers have no effect");

  report("INFO", "par-required", String(metadata.require_pushed_authorization_requests ?? "not stated"));
  const hsts = one(reply.headers["strict-transport-security"]);
  report(hsts ? "INFO" : "WARNING", hsts ? "hsts" : "hsts-missing", hsts ? clean(hsts) : "Strict-Transport-Security is missing");
  const software = ["server", "x-powered-by", "via"].map((name) => [name, one(reply.headers[name])]).filter(([, v]) => /\d+\.\d+/.test(v));
  if (software.length) report("NOTE", "version-revealed", software.map(([name, value]) => `${name}: ${clean(value)}`).join(", "));

  const keys = parseJson((await request(`${path}/protocol/openid-connect/certs`, target.timeout)).body)?.keys;
  if (!Array.isArray(keys) || !keys.length) report("UNKNOWN", "signing-keys", "could not be read");
  else {
    const signing = (keys as Json[]).filter((key) => key.use !== "enc");
    report("INFO", "signing-keys", signing.map((key) => typeof key.n === "string"
      ? `${clean(key.alg, 20)} (${modulusBits(key.n)} bit)` : `${clean(key.alg, 20)} (${clean(key.crv, 20)})`).join(", "));
  }

  const account = await request(`${path}/account/`, target.timeout);
  if (/account management not enabled/i.test(account.body)) report("INFO", "account-console", "disabled in Keycloak");
  else if (account.status === 200 && /account/i.test(account.body)) report("INFO", "account-console", "enabled and reachable");
  else if (access(account, /(?!)/) === "blocked") report("INFO", "account-console", `not reachable: ${answer(account)}`);
  else report("UNKNOWN", "account-console", answer(account));

  // The built-in client needs no knowledge of the realm. If it is off, use the client the user named.
  const isLogin = (reply: Reply) => reply.status === 200 && /<form/i.test(reply.body);
  let login = await authorize(target, realm, "account-console", `${issuer}/account/`, "code", CHALLENGE);
  if (!isLogin(login) && client) login = await authorize(target, realm, client.id, client.redirectUri, "code", CHALLENGE);
  if (isLogin(login)) checkLoginPage(login, target.origin, report);
  else {
    const message = login.body.match(INSTRUCTION)?.[1];
    report("UNKNOWN", "login-page", `not shown: ${answer(login)}${message ? `, ${clean(message)}` : ""}${client ? "" : "; name a client with --client and --redirect-uri"}`);
  }
}

/** What Keycloak made of an authorization request. */
export function outcome(reply: Reply, origin: string): { result: "accepted" | "rejected" | "unclear"; reason: string } {
  if (reply.status === 200) return { result: /<form|login-actions/i.test(reply.body) ? "accepted" : "unclear", reason: "HTTP 200" };
  const location = reply.headers.location;
  if (location && URL.canParse(location, origin)) {
    const url = new URL(location, origin);
    const params = new URLSearchParams(url.hash ? url.hash.slice(1) : url.search);
    if (params.has("error")) return { result: "rejected", reason: clean(`${params.get("error")}: ${params.get("error_description") ?? ""}`) };
    if (url.origin === origin) return { result: "accepted", reason: "login continues" };
  }
  const message = reply.body.match(INSTRUCTION)?.[1];
  if (reply.status === 400) return { result: "rejected", reason: clean(message ?? "HTTP 400") };
  return { result: "unclear", reason: answer(reply) };
}

async function checkClient(target: Target, realm: string, client: string, redirectUri: string, report: Report): Promise<void> {
  const attempt = async (type: string, extra: string, uri = redirectUri) =>
    outcome(await authorize(target, realm, client, uri, type, extra), target.origin);
  const normal = await attempt("code", CHALLENGE);
  if (normal.result !== "accepted") {
    const par = /pushed/i.test(normal.reason);
    report(par ? "OK" : "UNKNOWN", par ? "par" : "client",
      `${par ? "only pushed authorization requests are accepted" : "a normal login request is not accepted"}, so the other client checks did not run (${normal.reason})`);
    return;
  }
  const changed = new URL(redirectUri), foreign = new URL(redirectUri);
  changed.pathname += `${changed.pathname.endsWith("/") ? "" : "/"}probe`;
  foreign.host = FOREIGN_HOST;
  const web = /^https?:$/.test(foreign.protocol);
  const expectRejected: [string, Level, string, Promise<ReturnType<typeof outcome>>][] = [
    ["pkce-not-required", "WARNING", "a login without PKCE is accepted; an error if this is a public client", attempt("code", "")],
    ["pkce-plain", "ERROR", "PKCE with the method plain is accepted", attempt("code", CHALLENGE.replace("S256", "plain"))],
    ["implicit-flow", "ERROR", "the implicit flow is accepted", attempt("token", "")],
    ["redirect-path-wildcard", "WARNING", "another path of the redirect URI is accepted; an error if this is a public client", attempt("code", CHALLENGE, changed.href)],
    ...(web ? [["redirect-any-host", "ERROR", "a redirect URI on another host is accepted", attempt("code", CHALLENGE, foreign.href)] as [string, Level, string, Promise<ReturnType<typeof outcome>>]] : []),
  ];
  for (const [key, level, text, pending] of expectRejected) {
    const { result, reason } = await pending;
    if (result === "accepted") report(level, key, text);
    else report(result === "rejected" ? "OK" : "UNKNOWN", key, `${result} (${reason})`);
  }
  // Without a user name this is never a login attempt. The error tells whether the grant is on.
  const grant = await request(`${target.origin}${target.prefix}/realms/${encodeURIComponent(realm)}/protocol/openid-connect/token`, target.timeout, {
    form: `grant_type=password&client_id=${encodeURIComponent(client)}`,
  });
  const error = parseJson(grant.body);
  const reason = clean(`${error?.error ?? answer(grant)}: ${error?.error_description ?? ""}`);
  if (/direct access grants/i.test(reason)) report("OK", "password-grant", "rejected for this client");
  else if (/missing parameter: username/i.test(reason)) report("INFO", "password-grant", "accepted for this client");
  else report("UNKNOWN", "password-grant", `${reason}; normal for a client with a secret`);
}

// ---------------------------------------------------------------------------------------------------------------

/** Accepts the base URL or the URL of a realm, with or without a relative path such as /auth. */
export function parseTarget(input: string): { origin: string; prefix: string; realm?: string } {
  const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `https://${input}`);
  if (url.protocol !== "https:") throw new Error("the address must start with https://; port 80 is checked as well");
  if (url.username || url.password) throw new Error("do not put credentials in the address");
  const [, prefix, realm] = url.pathname.match(/^(.*?)(?:\/(?:realms\/([^/]+)|realms|admin)(?:\/.*)?)?$/)!;
  return { origin: url.origin, prefix: prefix.replace(/\/+$/, ""), realm: realm && decodeURIComponent(realm) };
}

export async function probe(address: string, options: Options, emit: (finding: Finding) => void): Promise<void> {
  const { origin, prefix, realm } = parseTarget(address);
  const url = new URL(origin);
  const target: Target = { origin, prefix, host: url.hostname.replace(/^\[|\]$/g, ""), port: Number(url.port || 443), timeout: options.timeout };
  const realms = [...new Set([...(realm ? [realm] : []), ...options.realms])];
  const report: Report = (level, key, text) => emit({ level, key, text });

  let found = false;
  search: for (const candidate of new Set([prefix, "/auth"])) {
    for (const name of [...realms, "master"]) {
      const path = `/realms/${encodeURIComponent(name)}`;
      // A strict proxy may publish the metadata, but not the page of the realm.
      for (const page of ["", "/.well-known/openid-configuration"]) {
        const json = parseJson((await request(`${origin}${candidate}${path}${page}`, target.timeout)).body);
        if (typeof json?.realm === "string" || (typeof json?.issuer === "string" && json.issuer.endsWith(path))) {
          target.prefix = candidate;
          found = true;
          break search;
        }
      }
    }
  }
  if (found) report("INFO", "keycloak", `found at ${origin}${target.prefix}`);
  else report("UNKNOWN", "keycloak", "not recognised: name a realm with --realm, and add the path if Keycloak does not run at the root");

  await checkTls(target, report);
  await checkAdmin(target, realms, found, report);
  await checkManagement(target, report);
  await checkPorts(target, { ...options, realms }, report);
  const client = options.client && options.redirectUri ? { id: options.client, redirectUri: options.redirectUri } : undefined;
  for (const [index, name] of realms.entries()) {
    await checkRealm(target, name, index ? undefined : client, (level, key, text) => report(level, `${key}@${clean(name)}`, text));
  }
  if (!realms.length) report("UNKNOWN", "realm", "no realm was named, so metadata, login page and keys are not checked; use --realm");
  if (options.client && options.redirectUri && realms.length) {
    const suffix = `@${clean(realms[0])}/${clean(options.client)}`;
    await checkClient(target, realms[0], options.client, options.redirectUri, (level, key, text) => report(level, key + suffix, text));
  }
}

const USAGE = `Usage: probe.mts https://HOST[/PATH] [--realm NAME]... [--client ID --redirect-uri URI]
                 [--http-port 80] [--extra-ports 8080,8443,9000] [--timeout SECONDS]

Only for servers you may test. The client belongs to the first realm. "none" turns a port check off.`;

async function main(args: string[]): Promise<number> {
  const ports = (value: string) => (value === "none" ? [] : value.split(",").map(Number));
  let address: string, options: Options;
  try {
    const { values, positionals } = parseArgs({
      args, allowPositionals: true, options: {
        realm: { type: "string", multiple: true, default: [] }, client: { type: "string" }, "redirect-uri": { type: "string" },
        "http-port": { type: "string" }, "extra-ports": { type: "string", default: "8080,8443,9000" },
        timeout: { type: "string", default: "10" }, help: { type: "boolean", short: "h" },
      },
    });
    if (values.help) {
      console.log(USAGE);
      return 0;
    }
    if (positionals.length !== 1) throw new Error("name exactly one address");
    address = positionals[0];
    const target = parseTarget(address);
    if (!values.client !== !values["redirect-uri"]) throw new Error("--client and --redirect-uri belong together");
    if (values["redirect-uri"] && !URL.canParse(values["redirect-uri"])) throw new Error("--redirect-uri is not a URI");
    if (values.client && !target.realm && !values.realm.length) throw new Error("--client needs --realm");
    // On another HTTPS port, port 80 may belong to something else.
    const httpPorts = ports(values["http-port"] ?? (new URL(target.origin).port ? "none" : "80"));
    const extraPorts = ports(values["extra-ports"]), seconds = Number(values.timeout);
    if ([...httpPorts, ...extraPorts].some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) throw new Error("invalid port");
    if (!(seconds > 0 && seconds <= 60)) throw new Error("--timeout must be between 0 and 60");
    options = {
      realms: values.realm, client: values.client, redirectUri: values["redirect-uri"],
      httpPort: httpPorts[0], extraPorts, timeout: seconds * 1000,
    };
  } catch (error) {
    console.error(`${(error as Error).message}\n\n${USAGE}`);
    return 2;
  }
  const count = new Map<Level, number>();
  await probe(address, options, ({ level, key, text }) => {
    count.set(level, (count.get(level) ?? 0) + 1);
    console.log(`${level.padEnd(7)} ${key}: ${text}`);
  });
  console.log(`\n${count.get("ERROR") ?? 0} error(s), ${count.get("WARNING") ?? 0} warning(s), ${
    count.get("UNKNOWN") ?? 0} unknown. INFO values must be compared with the policy.`);
  return count.get("ERROR") ? 1 : 0;
}

// Skills are often installed as links, so compare real paths.
const SCRIPT = realpathSync(fileURLToPath(import.meta.url));
if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === SCRIPT) {
  process.exitCode = await main(process.argv.slice(2));
}
