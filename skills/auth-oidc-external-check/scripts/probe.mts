#!/usr/bin/env node
/**
 * Check an OpenID Connect provider from the outside, with only its issuer URL: TLS, discovery document, signing keys,
 * headers, public endpoints and, if asked, one client. Only for servers you may test.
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
export type Options = { client?: string; redirectUri?: string; httpPort?: number; timeout: number };
type Report = (level: Level, key: string, text: string) => void;
type Target = { origin: string; host: string; port: number; path: string; timeout: number };
type Json = Record<string, unknown>;

const FOREIGN_HOST = "probe.invalid"; // reserved name that can never exist (RFC 2606)
const MAX_BODY = 300_000;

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
        Host: authority, "User-Agent": "oidc-external-check", Accept: "*/*",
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


const answer = (reply: Reply) => {
  const location = reply.headers.location ? ` to ${clean(reply.headers.location.split("?")[0])}` : "";
  return reply.error ? `no answer, ${clean(reply.error)}` : `HTTP ${reply.status}${location}`;
};

// ---------------------------------------------------------------------------------------------------------------
// Provider

const PROVIDERS: [RegExp, string, string][] = [
  [/\/realms\/[^/]+$/, "Keycloak", "self-hosted; auth-keycloak-external-check also looks at admin pages and ports"],
  [/(^|\.)login\.microsoftonline\.com$|(^|\.)sts\.windows\.net$|(^|\.)ciamlogin\.com$/, "Microsoft Entra ID", "managed by the vendor"],
  [/\.(okta|oktapreview)\.com$|\.okta-emea\.com$/, "Okta", "managed by the vendor"],
  [/\.auth0\.com$/, "Auth0", "managed by the vendor"],
  [/^cognito-idp\.[^.]+\.amazonaws\.com$/, "Amazon Cognito", "managed by the vendor"],
  [/^accounts\.google\.com$/, "Google", "managed by the vendor"],
  [/\.zitadel\.cloud$/, "ZITADEL Cloud", "managed by the vendor"],
];

const strings = (value: unknown) => (Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : []);

/** A list from the metadata as one short line for the report. */
const list = (value: unknown, none = "not stated") => {
  const items = strings(value).map((item) => clean(item, 60));
  return items.length ? items.join(", ") : none;
};

async function checkDiscovery(target: Target, report: Report): Promise<{ metadata?: Json; reply?: Reply }> {
  // OpenID Connect adds the well-known path after the issuer; RFC 8414 puts it between host and path.
  const candidates = [
    `${target.origin}${target.path}/.well-known/openid-configuration`,
    `${target.origin}/.well-known/openid-configuration${target.path}`,
    `${target.origin}/.well-known/oauth-authorization-server${target.path}`,
  ];
  for (const [index, url] of candidates.entries()) {
    const reply = await request(url, target.timeout);
    const metadata = parseJson(reply.body);
    if (typeof metadata?.issuer === "string") {
      report("INFO", "discovery", index ? `found at ${clean(url)}, not below the issuer` : clean(url));
      return { metadata, reply };
    }
    if (index === 0 && reply.error) {
      report("UNKNOWN", "discovery", `no answer: ${clean(reply.error)}`);
      return {};
    }
  }
  report("UNKNOWN", "discovery", `no metadata document found for ${target.origin}${target.path}; the issuer URL is usually the value of iss in a token`);
  return {};
}

function checkMetadata(target: Target, metadata: Json, reply: Reply, report: Report): void {
  const issuer = String(metadata.issuer), expected = `${target.origin}${target.path}`;
  report(issuer === expected ? "OK" : "WARNING", "issuer", issuer === expected ? clean(issuer)
    : `${clean(issuer)} differs from the address checked, ${expected}. Clients must compare the issuer exactly. Normal only if the server has several names`);
  if (issuer.startsWith("http://")) report("ERROR", "issuer-over-http", clean(issuer));

  const endpoints = Object.entries(metadata).filter(([key, value]) =>
    /(_endpoint|_uri|_iframe)$/.test(key) && !/^(service_documentation|op_policy_uri|op_tos_uri)$/.test(key)
    && typeof value === "string" && URL.canParse(value)) as [string, string][];
  const plain = endpoints.filter(([, url]) => url.startsWith("http://"));
  if (plain.length) report("ERROR", "endpoint-over-http", plain.map(([key]) => clean(key)).join(", "));
  const hosts = new Set(endpoints.map(([, url]) => new URL(url).host).filter((host) => host !== new URL(target.origin).host));
  if (hosts.size) report("NOTE", "endpoint-other-host", `metadata names ${clean([...hosts].join(", "))}; check that none is an internal name`);
  const missing = ["authorization_endpoint", "token_endpoint", "jwks_uri"].filter((key) => typeof metadata[key] !== "string");
  if (missing.length) report("WARNING", "metadata-incomplete", `missing: ${missing.join(", ")}`);

  const methods = strings(metadata.code_challenge_methods_supported);
  if (!methods.length) report("NOTE", "pkce-not-advertised", "code_challenge_methods_supported is missing; many providers support PKCE without saying so, so test with a client");
  else if (!methods.includes("S256")) report("WARNING", "pkce-s256-missing", `only ${list(methods)} offered`);
  else report("OK", "pkce", list(methods));
  if (methods.includes("plain")) report("NOTE", "pkce-plain-advertised", "the method plain is offered; check that clients cannot use it, use --client");

  const implicit = strings(metadata.response_types_supported).filter((type) => {
    const parts = type.split(" ");
    return !parts.includes("code") && (parts.includes("token") || parts.includes("id_token"));
  });
  if (implicit.length) report("NOTE", "implicit-advertised", `the software offers ${list(implicit)}; a finding only if a client may use it, use --client`);
  const grants = strings(metadata.grant_types_supported);
  report("INFO", "grant-types", list(grants));
  if (grants.includes("password")) report("NOTE", "password-grant-advertised", "offers the password grant; a finding only if a client may use it, use --client");

  const algs = strings(metadata.id_token_signing_alg_values_supported);
  report("INFO", "id-token-algs", list(algs));
  if (algs.includes("none")) report("NOTE", "alg-none-advertised", "lists none as ID token algorithm; clients must never accept it, and no client may be set to it");
  if (algs.some((alg) => alg.startsWith("HS"))) report("NOTE", "alg-hmac-advertised", "lists HS algorithms; they need a shared secret and are not for public clients");
  report("INFO", "client-auth-methods", list(metadata.token_endpoint_auth_methods_supported));
  report("INFO", "par-required", String(metadata.require_pushed_authorization_requests ?? "not stated"));
  report("INFO", "par-endpoint", typeof metadata.pushed_authorization_request_endpoint === "string" ? "offered" : "not offered");
  report("INFO", "dpop", list(metadata.dpop_signing_alg_values_supported, "not offered"));
  report("INFO", "iss-parameter", String(metadata.authorization_response_iss_parameter_supported ?? "not stated"));
  report("INFO", "logout", [
    typeof metadata.end_session_endpoint === "string" && "end_session_endpoint",
    typeof metadata.revocation_endpoint === "string" && "revocation_endpoint",
    metadata.backchannel_logout_supported === true && "back-channel logout",
    metadata.frontchannel_logout_supported === true && "front-channel logout",
  ].filter(Boolean).join(", ") || "nothing offered");
  if (typeof metadata.registration_endpoint === "string") {
    report("NOTE", "registration-endpoint", "dynamic client registration is offered; check that it needs an initial access token. A test would create a client, so this is not done");
  }

  const header = (name: string) => one(reply.headers[name]);
  const hsts = header("strict-transport-security");
  report(hsts ? "INFO" : "WARNING", hsts ? "hsts" : "hsts-missing", hsts ? clean(hsts) : "Strict-Transport-Security is missing");
  if (!/nosniff/i.test(header("x-content-type-options"))) report("NOTE", "nosniff-missing", "X-Content-Type-Options is missing");
  const software = ["server", "x-powered-by", "via"].map((name) => [name, header(name)]).filter(([, value]) => /\d+\.\d+/.test(value));
  if (software.length) report("NOTE", "version-revealed", software.map(([name, value]) => `${name}: ${clean(value)}`).join(", "));
}

async function checkHostHeader(target: Target, report: Report): Promise<void> {
  const reflected: string[] = [];
  for (const [name, headers] of [
    ["X-Forwarded-Host", { "X-Forwarded-Host": FOREIGN_HOST }], ["Forwarded", { Forwarded: `host=${FOREIGN_HOST}` }],
    ["Host", { Host: FOREIGN_HOST }],
  ] as [string, Record<string, string>][]) {
    // The random query keeps caches from storing the answers to changed host headers.
    const reply = await request(`${target.origin}${target.path}/.well-known/openid-configuration?probe=${randomUUID()}`, target.timeout, { headers });
    if (reply.body.includes(FOREIGN_HOST)) reflected.push(name);
  }
  if (reflected.length) {
    report("ERROR", "host-header-trusted", `a visitor can set the addresses in the metadata with ${reflected.join(", ")}: tokens, links in emails and redirects can point to an attacker`);
  } else report("OK", "host-header", "changed host headers have no effect");
}

/** Bits of an RSA modulus in a JWK. */
export const modulusBits = (n: string) => BigInt(`0x${Buffer.from(n, "base64url").toString("hex") || "0"}`).toString(2).length;

const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "k"];

async function checkKeys(target: Target, metadata: Json, report: Report): Promise<void> {
  if (typeof metadata.jwks_uri !== "string" || !URL.canParse(metadata.jwks_uri)) {
    report("UNKNOWN", "signing-keys", "the metadata names no jwks_uri");
    return;
  }
  const reply = await request(metadata.jwks_uri, target.timeout);
  const keys = parseJson(reply.body)?.keys;
  if (!Array.isArray(keys) || !keys.length) {
    report("UNKNOWN", "signing-keys", `could not be read: ${answer(reply)}`);
    return;
  }
  const all = keys.filter((key): key is Json => typeof key === "object" && key !== null);
  const signing = all.filter((key) => key.use !== "enc");
  report("INFO", "signing-keys", signing.map((key) => {
    const detail = typeof key.n === "string" ? `${modulusBits(key.n)} bit` : clean(key.crv ?? key.kty, 20);
    return `${clean(key.alg ?? key.kty, 20)} (${detail}${key.kid ? "" : ", no kid"})`;
  }).join(", "));
  const secret = all.filter((key) => key.kty === "oct" || PRIVATE_MEMBERS.some((member) => member in key));
  if (secret.length) {
    report("ERROR", "jwks-private-key", `the key set contains private or secret key material: ${secret.map((key) => clean(key.kid ?? key.kty, 40)).join(", ")}. Treat the key as stolen and replace it`);
  }
  const weak = signing.filter((key) => typeof key.n === "string" && modulusBits(key.n) < 2048);
  if (weak.length) report("ERROR", "weak-rsa-key", `RSA key below 2048 bit: ${weak.map((key) => `${clean(key.kid ?? "no kid", 40)} ${modulusBits(key.n as string)} bit`).join(", ")}`);
  if (signing.length > 1 && signing.some((key) => !key.kid)) {
    report("NOTE", "jwks-no-kid", "several keys, and some have no kid; clients cannot pick the right one");
  }
  const ids = signing.map((key) => key.kid).filter(Boolean);
  if (new Set(ids).size !== ids.length) report("WARNING", "jwks-duplicate-kid", "two keys share a kid");
  report("INFO", "jwks-cache", clean(one(reply.headers["cache-control"]) || "no Cache-Control header"));
}

async function checkEndpoints(target: Target, metadata: Json, report: Report): Promise<void> {
  const url = (key: string) => (typeof metadata[key] === "string" && /^https?:\/\//.test(metadata[key] as string) ? metadata[key] as string : undefined);
  const token = url("token_endpoint");
  if (token) {
    // An unknown grant type is refused before any client is looked at. Nothing can be issued.
    const reply = await request(token, target.timeout, {
      form: "grant_type=probe-unknown-grant", headers: { Origin: `https://${FOREIGN_HOST}` },
    });
    const origin = one(reply.headers["access-control-allow-origin"]);
    const credentials = /^true$/i.test(one(reply.headers["access-control-allow-credentials"]));
    if (reply.error) report("UNKNOWN", "token-endpoint", `no answer: ${clean(reply.error)}`);
    else if (origin === "*" || origin === `https://${FOREIGN_HOST}`) {
      report(credentials ? "ERROR" : "WARNING", "cors-token-endpoint",
        `the token endpoint allows ${origin === "*" ? "every origin" : "an origin that is not registered anywhere"}${credentials ? " with credentials" : ""}`);
    } else report("OK", "cors-token-endpoint", origin ? clean(origin) : "no CORS header for a foreign origin");
  }
  const introspection = url("introspection_endpoint");
  if (introspection) {
    const reply = await request(introspection, target.timeout, { form: `token=${randomBytes(24).toString("hex")}` });
    if (reply.status === 200 && /"active"\s*:/.test(reply.body)) {
      report("WARNING", "introspection-open", "the introspection endpoint answers without client authentication; anyone can test tokens");
    } else if (reply.error) report("UNKNOWN", "introspection", `no answer: ${clean(reply.error)}`);
    else if ([400, 401, 403].includes(reply.status)) report("OK", "introspection", `needs authentication: HTTP ${reply.status}`);
    else report("UNKNOWN", "introspection", answer(reply));
  }
}

async function checkPlainHttp(target: Target, port: number, report: Report): Promise<void> {
  const name = target.host.includes(":") ? `[${target.host}]` : target.host;
  const reply = await request(`http://${name}:${port}${target.path}/.well-known/openid-configuration`, target.timeout, {
    headers: { Host: port === 80 ? name : `${name}:${port}` },
  });
  if (/"issuer"\s*:/.test(reply.body)) report("ERROR", "http-plain", `port ${port} serves the provider without encryption`);
  else if (reply.headers.location?.startsWith("https://")) report("OK", "http-redirect", `port ${port}: ${answer(reply)}`);
  else if (reply.headers.location) report("WARNING", "http-redirect", `port ${port} does not redirect to HTTPS: ${answer(reply)}`);
  else if (reply.error || reply.status >= 400) report("OK", "http", `port ${port} serves no metadata: ${answer(reply)}`);
  else report("UNKNOWN", "http", `port ${port}: ${answer(reply)}`);
}

// ---------------------------------------------------------------------------------------------------------------
// Client

const CHALLENGE = "&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; // RFC 7636
const ERROR_TEXT = /AADSTS\d+|invalid[_ ](request|client|redirect)|redirect[_ ]uri[^<]{0,40}(not|mismatch|invalid|does not match)|unauthorized_client|unsupported_response_type|error_description/i;

function authorize(endpoint: string, timeout: number, client: string, redirectUri: string, type: string, extra: string): Promise<Reply> {
  const query = `client_id=${encodeURIComponent(client)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=${type}`;
  return request(`${endpoint}${endpoint.includes("?") ? "&" : "?"}${query}&scope=openid&state=${randomUUID()}&nonce=${randomUUID()}${extra}`, timeout);
}

/** What the provider made of an authorization request. Pages that look the same for good and bad requests are unclear. */
export function outcome(reply: Reply, redirectUri: string): { result: "accepted" | "rejected" | "unclear"; reason: string } {
  const location = reply.headers.location;
  if (location && URL.canParse(location, redirectUri)) {
    const url = new URL(location, redirectUri), own = new URL(redirectUri);
    const params = new URLSearchParams(url.hash ? url.hash.slice(1) : url.search);
    if (params.has("error")) return { result: "rejected", reason: clean(`${params.get("error")}: ${params.get("error_description") ?? ""}`) };
    if (params.has("code") || params.has("access_token") || params.has("id_token")) {
      return { result: "unclear", reason: "redirected with a result, without a login" };
    }
    if (url.origin === own.origin && url.pathname === own.pathname) return { result: "unclear", reason: "redirected to the redirect URI" };
    return { result: "accepted", reason: "the login continues" };
  }
  if (reply.status === 200) {
    const message = reply.body.match(ERROR_TEXT)?.[0];
    if (message) return { result: "rejected", reason: clean(message) };
    return { result: /<form|type=["']password|sign[ -]?in|log[ -]?in/i.test(reply.body) ? "accepted" : "unclear", reason: "HTTP 200" };
  }
  if ([400, 401, 403].includes(reply.status)) {
    return { result: "rejected", reason: clean(reply.body.match(ERROR_TEXT)?.[0] ?? `HTTP ${reply.status}`) };
  }
  return { result: "unclear", reason: answer(reply) };
}

async function checkClient(target: Target, metadata: Json, client: string, redirectUri: string, report: Report): Promise<void> {
  const endpoint = metadata.authorization_endpoint;
  if (typeof endpoint !== "string" || !endpoint.startsWith("https://")) {
    report("UNKNOWN", "client", "the metadata names no https authorization_endpoint");
    return;
  }
  const attempt = async (type: string, extra: string, uri = redirectUri) =>
    outcome(await authorize(endpoint, target.timeout, client, uri, type, extra), uri);
  const normal = await attempt("code", CHALLENGE);
  if (normal.result !== "accepted") {
    const par = metadata.require_pushed_authorization_requests === true || /pushed|request_uri/i.test(normal.reason);
    report(par ? "OK" : "UNKNOWN", par ? "par" : "client",
      `${par ? "only pushed authorization requests are accepted" : "a normal login request is not accepted"}, so the other client checks did not run (${normal.reason})`);
    return;
  }
  const changed = new URL(redirectUri), foreign = new URL(redirectUri);
  changed.pathname += `${changed.pathname.endsWith("/") ? "" : "/"}probe`;
  foreign.host = FOREIGN_HOST;
  type Check = [string, Level, string, Promise<ReturnType<typeof outcome>>];
  const checks: Check[] = [
    ["pkce-not-required", "WARNING", "a login without PKCE is accepted; an error if this is a public client", attempt("code", "")],
    ["pkce-plain", "ERROR", "PKCE with the method plain is accepted", attempt("code", CHALLENGE.replace("S256", "plain"))],
    ["implicit-flow", "ERROR", "the implicit flow is accepted", attempt("token", "")],
    ["redirect-path-wildcard", "WARNING", "another path of the redirect URI is accepted; an error if this is a public client", attempt("code", CHALLENGE, changed.href)],
    ...(/^https?:$/.test(foreign.protocol)
      ? [["redirect-any-host", "ERROR", "a redirect URI on another host is accepted", attempt("code", CHALLENGE, foreign.href)] as Check] : []),
  ];
  for (const [key, level, text, pending] of checks) {
    const { result, reason } = await pending;
    if (result === "accepted") report(level, key, text);
    else report(result === "rejected" ? "OK" : "UNKNOWN", key, `${result} (${reason})`);
  }
  if (typeof metadata.token_endpoint === "string" && metadata.token_endpoint.startsWith("https://")) {
    // Without a user name this is never a login attempt. The error tells whether the grant is on.
    const grant = await request(metadata.token_endpoint, target.timeout, { form: `grant_type=password&client_id=${encodeURIComponent(client)}` });
    const error = parseJson(grant.body);
    const reason = clean(`${error?.error ?? answer(grant)}: ${error?.error_description ?? ""}`);
    if (/unsupported_grant_type|unauthorized_client|not (allowed|enabled|supported)/i.test(reason)) report("OK", "password-grant", "rejected for this client");
    else if (/username|password|invalid_grant/i.test(reason)) report("INFO", "password-grant", `seems accepted for this client: ${reason}`);
    else report("UNKNOWN", "password-grant", `${reason}; normal for a client with a secret`);
  }
}

// ---------------------------------------------------------------------------------------------------------------

/** Accepts the issuer URL, also with the path of the metadata document. */
export function parseTarget(input: string): { origin: string; path: string } {
  const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `https://${input}`);
  if (url.protocol !== "https:") throw new Error("the address must start with https://; port 80 is checked as well");
  if (url.username || url.password) throw new Error("do not put credentials in the address");
  if (url.search || url.hash) throw new Error("the issuer URL has no query or fragment");
  const path = url.pathname.replace(/\/\.well-known\/(openid-configuration|oauth-authorization-server)$/, "").replace(/\/+$/, "");
  return { origin: url.origin, path };
}

export async function probe(address: string, options: Options, emit: (finding: Finding) => void): Promise<void> {
  const { origin, path } = parseTarget(address);
  const url = new URL(origin);
  const target: Target = { origin, path, host: url.hostname.replace(/^\[|\]$/g, ""), port: Number(url.port || 443), timeout: options.timeout };
  const report: Report = (level, key, text) => emit({ level, key, text });

  const provider = PROVIDERS.find(([pattern]) => pattern.test(path) || pattern.test(url.hostname));
  report("INFO", "provider", provider ? `looks like ${provider[1]}, ${provider[2]}` : "not recognised from the address");

  const { metadata, reply } = await checkDiscovery(target, report);
  if (metadata && reply) checkMetadata(target, metadata, reply, report);
  await checkTls(target, report);
  if (metadata) {
    await checkHostHeader(target, report);
    await checkKeys(target, metadata, report);
    await checkEndpoints(target, metadata, report);
  }
  if (options.httpPort) await checkPlainHttp(target, options.httpPort, report);
  if (options.client && options.redirectUri) {
    const suffix = `@${clean(options.client)}`;
    if (metadata) await checkClient(target, metadata, options.client, options.redirectUri, (level, key, text) => report(level, key + suffix, text));
    else report("UNKNOWN", `client${suffix}`, "no metadata, so the authorization endpoint is not known");
  }
}

const USAGE = `Usage: probe.mts https://ISSUER [--client ID --redirect-uri URI] [--http-port 80] [--timeout SECONDS]

Only for servers you may test. ISSUER is the issuer URL of the provider, the value of "iss" in its tokens.
"--http-port none" turns the check of the plain HTTP port off.`;

async function main(args: string[]): Promise<number> {
  let address: string, options: Options;
  try {
    const { values, positionals } = parseArgs({
      args, allowPositionals: true, options: {
        client: { type: "string" }, "redirect-uri": { type: "string" }, "http-port": { type: "string" },
        timeout: { type: "string", default: "10" }, help: { type: "boolean", short: "h" },
      },
    });
    if (values.help) {
      console.log(USAGE);
      return 0;
    }
    if (positionals.length !== 1) throw new Error("name exactly one issuer URL");
    address = positionals[0];
    const target = parseTarget(address);
    if (!values.client !== !values["redirect-uri"]) throw new Error("--client and --redirect-uri belong together");
    if (values["redirect-uri"] && !URL.canParse(values["redirect-uri"])) throw new Error("--redirect-uri is not a URI");
    // On another HTTPS port, port 80 may belong to something else.
    const raw = values["http-port"] ?? (new URL(target.origin).port ? "none" : "80");
    const httpPort = raw === "none" ? undefined : Number(raw), seconds = Number(values.timeout);
    if (httpPort !== undefined && (!Number.isInteger(httpPort) || httpPort < 1 || httpPort > 65535)) throw new Error("invalid port");
    if (!(seconds > 0 && seconds <= 60)) throw new Error("--timeout must be between 0 and 60");
    options = { client: values.client, redirectUri: values["redirect-uri"], httpPort, timeout: seconds * 1000 };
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
