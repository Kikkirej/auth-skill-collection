#!/usr/bin/env node
/**
 * Find out why a login fails, from a HAR capture of a browser or of mitmproxy.
 *
 * Compares the values that must match (state, PKCE, redirect URI, nonce, issuer, audience, times, cookies) and writes a
 * timeline and findings as Markdown. Reads files only: nothing is sent anywhere. Secret values are never printed; equal
 * values get the same label, such as code#1, so that they can still be followed. Token signatures are not checked.
 * Needs Node.js 22.18+ or Bun and nothing else.
 */
import { createHash, X509Certificate } from "node:crypto";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

type Values = Record<string, string>;
export type Exchange = {
  time: number; url: URL; method: string; status: number; query: Values; form: Values;
  headers: Record<string, string[]>; answer: Record<string, string[]>; json?: Record<string, any>;
};
export type Level = "ERROR" | "WARNING" | "NOTE";
export type Finding = { level: Level; key: string; text: string };
export type Jwt = { header: Record<string, any>; claims: Record<string, any> };
type Token = { label: string; kind: string; jwt: Jwt; time: number };
export type Trace = { exchanges: Exchange[]; findings: Finding[]; rows: string[]; tokens: Token[]; unseen: string[] };

// ---- safe output ---------------------------------------------------------------------------------------------------

/** Captured text goes to a terminal, an agent and a report: one line of harmless characters. */
const plain = (value: unknown, max = 120) =>
  String(value ?? "").replace(/[^\p{L}\p{N}.:/_=,;*~<>#{}()' -]+/gu, " ").replace(/\s+/g, " ").trim().slice(0, max);

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

/** For free text: hides mail addresses and everything that looks like a token. Public names such as client IDs use plain. */
export const clean = (value: unknown, max = 160) =>
  plain(String(value ?? "").replace(/[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+/g, "<email>").replace(/eyJ[\w.-]+/g, "<hidden>")
    .replace(/[A-Za-z0-9_~+=-]{32,}/g, (text) => (UUID.test(text) ? text : "<hidden>")), max);

const showPath = (path: string) => clean(path.split("/")
  .map((part) => (part.length > 31 && !UUID.test(part) || /^[0-9a-f]{20,}$/i.test(part) ? ":id" : part)).join("/"), 120);

/** Scheme, host and path. Query values could be secret, so only their presence is shown. */
export function showUri(value: string): string {
  try {
    const url = new URL(value);
    return `${plain(`${url.protocol}//${url.host}`)}${showPath(url.pathname)}${url.search ? "?..." : ""}`;
  } catch { return clean(value); }
}

// ---- reading -------------------------------------------------------------------------------------------------------

const toValues = (text: string): Values => {
  const result: Values = {};
  for (const [key, value] of new URLSearchParams(text)) result[key] ??= value;
  return result;
};

function toHeaders(list: unknown): Record<string, string[]> {
  const result: Record<string, string[]> = {};
  for (const { name, value } of (Array.isArray(list) ? list : []) as { name: string; value: string }[]) {
    // Chrome joins repeated Set-Cookie headers with line breaks.
    (result[String(name).toLowerCase()] ??= []).push(...String(value).split("\n"));
  }
  return result;
}

function toJson(text: string): Record<string, any> | undefined {
  try {
    const value = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? value : undefined;
  } catch { return undefined; }
}

/** Throws if the text is not a HAR file. */
export function parseHar(text: string): Exchange[] {
  const entries = JSON.parse(text.replace(/^\uFEFF/, ""))?.log?.entries;
  if (!Array.isArray(entries)) throw new Error("not a HAR file: log.entries is missing");
  const result: Exchange[] = [];
  for (const { startedDateTime, request, response } of entries) {
    const url = URL.parse(request?.url ?? ""), time = Date.parse(startedDateTime);
    if (!url || !/^https?:$/.test(url.protocol) || Number.isNaN(time)) continue;
    const { text: body, params, mimeType } = request.postData ?? {};
    const form = /json/i.test(mimeType ?? "") ? toJson(body ?? "") ?? {}
      : body ? toValues(body) : Object.fromEntries((params ?? []).map((p: { name: string; value?: string }) => [p.name, p.value ?? ""]));
    const content = response?.content ?? {};
    const answer = content.encoding === "base64" ? Buffer.from(content.text ?? "", "base64").toString("utf8") : content.text ?? "";
    result.push({
      time, url, method: String(request.method).toUpperCase(), status: Number(response?.status) || 0,
      query: toValues(url.search.slice(1)), form: Object.fromEntries(Object.entries(form).map(([k, v]) => [k, String(v)])),
      headers: toHeaders(request.headers), answer: toHeaders(response?.headers), json: toJson(answer),
    });
  }
  return result;
}

export function decodeJwt(value: unknown): Jwt | undefined {
  const parts = String(value ?? "").split(".");
  if (parts.length !== 3) return undefined;
  const [header, claims] = parts.slice(0, 2).map((part) => toJson(Buffer.from(part, "base64url").toString("utf8")));
  return header && claims ? { header, claims } : undefined;
}

// ---- classifying ---------------------------------------------------------------------------------------------------

export type Kind = "discovery" | "jwks" | "authorize" | "callback" | "token" | "userinfo" | "logout" | "other";

export function classify({ url, query, form, method }: Exchange): Kind {
  const path = url.pathname.replace(/\/+$/, "").toLowerCase();
  if (/\/\.well-known\/(openid-configuration|oauth-authorization-server)/.test(path)) return "discovery";
  if (/\/(certs|jwks|jwks\.json|keys)$/.test(path)) return "jwks";
  if (form.grant_type) return "token";
  if (/\/token$/.test(path) && (method === "POST" || method === "OPTIONS")) return "token";
  if (query.client_id && (query.response_type || query.request_uri)) return "authorize";
  const values = { ...query, ...form };
  if ((values.code || values.error || values.id_token) && (values.state || /callback|\/cb$|signin-oidc|redirect/.test(path))) return "callback";
  if (/\/userinfo$/.test(path)) return "userinfo";
  if (/\/(logout|end_session|endsession|signout)$/.test(path)) return "logout";
  return "other";
}

// ---- analysing -----------------------------------------------------------------------------------------------------

const LOOPBACK = /^(localhost|127\.0\.0\.1|\[::1\])$/;
const seconds = (ms: number) => `${Math.round(Math.abs(ms) / 1000)} s`;
const one = (headers: Record<string, string[]>, name: string) => headers[name]?.[0] ?? "";
const list = (value: unknown) => (Array.isArray(value) ? value : value === undefined ? [] : [value]).map(String);

function cookieNames(header: string[] = []): string[] {
  return header.flatMap((line) => line.split(";")).map((pair) => pair.split("=")[0].trim()).filter(Boolean);
}

export function analyse(input: Exchange[], options: { skew?: number } = {}): Trace {
  const skew = (options.skew ?? 60) * 1000;
  const exchanges = [...input].sort((a, b) => a.time - b.time);
  const kinds = new Map(exchanges.map((e) => [e, classify(e)]));
  const of = (kind: Kind) => exchanges.filter((e) => kinds.get(e) === kind && e.method !== "OPTIONS");
  const number = new Map(exchanges.map((e, i) => [e, `#${i + 1}`]));

  const findings = new Map<string, Finding>();
  const add = (level: Level, key: string, text: string) => { if (!findings.has(key)) findings.set(key, { level, key, text }); };

  const labels = new Map<string, string>(), used = new Map<string, number>();
  const label = (name: string, value: string) => {
    if (!labels.has(value)) {
      used.set(name, (used.get(name) ?? 0) + 1);
      labels.set(value, `${name}#${used.get(name)}`);
    }
    return labels.get(value)!;
  };

  const authorizes = of("authorize"), callbacks = of("callback"), tokenCalls = of("token");
  const issuers = new Set<string>(), kids = new Set<string>();

  // Discovery and keys
  for (const e of of("discovery")) {
    if (e.status >= 400 || !e.json) { add("ERROR", "discovery-failed", `${number.get(e)}: the discovery document was not delivered (status ${e.status}).`); continue; }
    const issuer = String(e.json.issuer ?? "");
    issuers.add(issuer);
    const at = e.url.href.match(/^(.*?)\/\.well-known\/openid-configuration/)?.[1];
    if (at !== undefined && issuer !== at && !issuer.includes("{") && issuer !== `${at}/`) {
      add("ERROR", "discovery-issuer", `${number.get(e)}: the document was read from ${showUri(at)} but names the issuer ${showUri(issuer)}. Libraries reject this. Typical causes: an internal host name, http instead of https behind a proxy, or a missing path.`);
    }
  }
  for (const e of of("jwks")) for (const key of Array.isArray(e.json?.keys) ? e.json.keys : []) if (key?.kid) kids.add(String(key.kid));

  // Authorization requests
  for (const e of authorizes) {
    const { redirect_uri: redirect = "", response_type: type = "", code_challenge_method: method = "" } = e.query;
    if (e.status >= 400) add("ERROR", "authorize-rejected", `${number.get(e)}: the provider refused the authorization request (status ${e.status}) without sending the user back. This usually means an unknown client_id or a redirect URI that is not registered. Sent: client_id ${plain(e.query.client_id)}, redirect_uri ${showUri(redirect)}.`);
    const target = URL.parse(redirect);
    if (target?.protocol === "http:" && !LOOPBACK.test(target.hostname)) {
      add("WARNING", "http-redirect-uri", `${number.get(e)}: the redirect URI ${showUri(redirect)} uses http. Behind a TLS proxy this means that the application does not see the original scheme (forwarded headers).`);
    }
    if (/\b(token|id_token)\b/.test(type)) add("ERROR", "implicit-flow", `${number.get(e)}: response_type "${clean(type)}" returns tokens through the browser. Use the code flow with PKCE.`);
    else if (type && !e.query.code_challenge) add("ERROR", "no-pkce", `${number.get(e)}: the authorization request has no code_challenge. A provider that requires PKCE refuses it.`);
    else if (type && method !== "S256") add("ERROR", "pkce-plain", `${number.get(e)}: code_challenge_method is "${clean(method) || "missing (plain)"}", must be S256.`);
    const start = exchanges.findLast((s) => s.time <= e.time && s !== e && e.query.state !== undefined
      && URL.parse(one(s.answer, "location"), s.url)?.searchParams.get("state") === e.query.state);
    if (start && target && start.url.hostname !== target.hostname && start.url.hostname !== e.url.hostname) {
      add("WARNING", "callback-host", `The login starts on ${clean(start.url.hostname)} but returns to ${clean(target.hostname)}. Cookies set at the start are not sent to another host, so state or session can be lost.`);
    }
  }
  const byClient = Map.groupBy(authorizes, (e) => e.query.client_id);
  for (const [client, all] of byClient) {
    if (all.some((e, i) => i >= 2 && e.time - all[i - 2].time <= 60_000)) {
      add("ERROR", "login-loop", `Client ${plain(client)} started ${all.length} logins, at least three within a minute: a login loop. The provider signs the user in, but the application does not keep the session. Look at the answer to the callback and its cookies.`);
    }
  }

  // Cookies. Some browsers leave cookie headers out of a HAR; then nothing can be said about them.
  const cookiesVisible = exchanges.some((e) => e.headers.cookie);
  for (const e of exchanges) {
    for (const line of e.answer["set-cookie"] ?? []) {
      const name = clean(line.split("=")[0], 40), secure = /;\s*secure/i.test(line);
      if (/;\s*samesite=none/i.test(line) && !secure) add("ERROR", `cookie-none@${name}`, `${number.get(e)}: cookie ${name} has SameSite=None without Secure. Browsers drop it.`);
      else if (secure && e.url.protocol === "http:" && !LOOPBACK.test(e.url.hostname)) add("ERROR", `cookie-http@${name}`, `${number.get(e)}: cookie ${name} is Secure but was set over http. Browsers drop it.`);
    }
  }
  for (const e of callbacks) {
    const values = { ...e.query, ...e.form }, at = number.get(e);
    if (values.error) add("ERROR", `callback-error@${clean(values.error, 40)}`, `${at}: the provider sent the user back with error "${clean(values.error, 60)}"${values.error_description ? `: ${clean(values.error_description)}` : ""}.`);
    if (authorizes.length && values.state && !authorizes.some((a) => a.query.state === values.state) && !authorizes.some((a) => a.query.request_uri)) {
      add("ERROR", "state-unknown", `${at}: the state in the callback belongs to no authorization request in this capture. The login was started elsewhere (second tab, bookmark, back button), or the capture began too late.`);
    }
    if (e.status >= 400) add("ERROR", "callback-failed", `${at}: the application answered the callback with status ${e.status}. Its own log has the reason.`);
    if (cookiesVisible) {
      const sent = new Set(cookieNames(e.headers.cookie));
      const earlier = exchanges.filter((s) => s.time < e.time && s.url.hostname === e.url.hostname).flatMap((s) => s.answer["set-cookie"] ?? []);
      // The newest line per name counts; an expired one was deleted on purpose.
      const latest = new Map(earlier.map((line) => [line.split("=")[0].trim(), line]));
      const missing = [...latest].filter(([name, line]) => !sent.has(name) && !/max-age=0|expires=[^;]*(1970|1969)/i.test(line) && e.url.pathname.startsWith(line.match(/;\s*path=([^;]+)/i)?.[1].trim() ?? "/"));
      if (missing.length) {
        const shown = missing.slice(0, 5).map(([name, line]) => `${clean(name, 40)} (SameSite ${clean(line.match(/samesite=(\w+)/i)?.[1] ?? "not set", 10)})`);
        add("WARNING", "cookie-not-sent", `${at}: the callback arrived without cookies that the application had set before: ${shown.join(", ")}. ${e.method === "POST" ? "The callback is a cross-site POST (form_post): only SameSite=None; Secure cookies are sent." : "SameSite=Strict cookies are not sent after a redirect from another site; check also Secure, Domain and Path."}`);
      }
    }
  }

  // Token requests
  const codes = new Map<string, Exchange>(), refreshes = new Map<string, Exchange>(), tokens: Token[] = [], idTokens = new Set<string>();
  for (const e of tokenCalls) {
    const { form } = e, at = number.get(e), failed = e.status >= 400;
    if (failed) add("ERROR", `token-error@${clean(e.json?.error ?? e.status, 40)}`, `${at}: the token endpoint answered ${e.status}${e.json?.error ? ` "${clean(e.json.error, 60)}"` : ""}${e.json?.error_description ? `: ${clean(e.json.error_description)}` : ""} (grant ${plain(form.grant_type) || "unknown"}).`);
    const callback = form.code ? callbacks.findLast((c) => (c.query.code ?? c.form.code) === form.code && c.time <= e.time) : undefined;
    const state = callback && (callback.query.state ?? callback.form.state);
    const request = state ? authorizes.findLast((a) => a.query.state === state) : undefined;
    if (form.code) {
      if (codes.has(form.code)) add("ERROR", "code-reused", `${number.get(codes.get(form.code)!)} and ${at} send the same authorization code. A code works once. Typical causes: a reload of the callback page, a double request, or a retry.`);
      codes.set(form.code, e);
      if (callback && e.time - callback.time > 60_000) add("WARNING", "code-late", `${at}: the code was redeemed ${seconds(e.time - callback.time)} after the callback. Codes are often valid for one minute or less.`);
    }
    if (request) {
      const { code_challenge: challenge, code_challenge_method: method, redirect_uri: redirect } = request.query;
      if (challenge && !form.code_verifier) add("ERROR", "pkce-verifier-missing", `${at}: the login used PKCE, but the token request has no code_verifier.`);
      else if (challenge && (method === "S256" ? createHash("sha256").update(form.code_verifier).digest("base64url") : form.code_verifier) !== challenge) {
        add("ERROR", "pkce-mismatch", `${at}: the code_verifier does not fit the code_challenge of ${number.get(request)}. The verifier was overwritten by a second login or stored in another session or instance.`);
      }
      if (redirect && form.redirect_uri !== redirect) add("ERROR", "redirect-differs", `${at}: redirect_uri is ${form.redirect_uri ? showUri(form.redirect_uri) : "missing"}, but ${number.get(request)} sent ${showUri(redirect)}. Both must be identical${showUri(form.redirect_uri ?? "") === showUri(redirect) ? "; they differ in the query or in encoding" : ""}.`);
      if (form.client_id && form.client_id !== request.query.client_id) add("ERROR", "client-differs", `${at}: the code was issued for client ${plain(request.query.client_id)} but is redeemed by ${plain(form.client_id)}.`);
    }
    if (form.refresh_token) {
      if (refreshes.has(form.refresh_token)) add(failed ? "ERROR" : "WARNING", "refresh-reused", `${number.get(refreshes.get(form.refresh_token)!)} and ${at} use the same refresh token. With rotation the second use fails and can end the session. Typical cause: parallel refreshes.`);
      refreshes.set(form.refresh_token, e);
    }
    for (const kind of ["id_token", "access_token"]) {
      const value = e.json?.[kind], jwt = decodeJwt(value);
      if (!jwt) continue;
      tokens.push({ label: label(kind, value), kind, jwt, time: e.time });
      if (kind !== "id_token") continue;
      idTokens.add(value);
      const client = request?.query.client_id ?? form.client_id, audience = list(jwt.claims.aud);
      if (client && !audience.includes(client)) add("ERROR", "id-token-audience", `${at}: the ID token is for ${plain(audience.join(", "))}, not for client ${plain(client)}.`);
      if (request?.query.nonce && jwt.claims.nonce !== request.query.nonce) add("ERROR", "nonce-mismatch", `${at}: the nonce in the ID token is ${jwt.claims.nonce ? "not the one" : "missing, although one was"} sent in ${number.get(request)}.`);
    }
  }

  // Bearer tokens
  for (const e of exchanges) {
    const value = one(e.headers, "authorization").match(/^(?:Bearer|DPoP)\s+(\S+)/i)?.[1], at = number.get(e);
    const jwt = decodeJwt(value);
    if (value && jwt && !labels.has(value)) tokens.push({ label: label("access_token", value), kind: "access_token", jwt, time: e.time });
    if (e.url.searchParams.has("access_token") || /(^|[#&])access_token=/.test(e.url.hash)) add("ERROR", "token-in-url", `${at}: an access token stands in the URL, where logs and the browser history keep it.`);
    if (!value || (e.status !== 401 && e.status !== 403)) continue;
    const challenge = one(e.answer, "www-authenticate");
    const reason = ["error", "error_description", "scope"].map((k) => challenge.match(new RegExp(`(?:^|[\\s,])${k}="([^"]*)"`))?.[1]).filter(Boolean).map((v) => clean(v)).join("; ");
    const exp = Number(jwt?.claims.exp) * 1000;
    const known = jwt ? ` Token: iss ${showUri(String(jwt.claims.iss ?? "none"))}, aud ${plain(list(jwt.claims.aud).join(", ")) || "none"}, scope ${plain(list(jwt.claims.scope ?? jwt.claims.scp).join(" ")) || "none"}.` : " The token is opaque or cannot be decoded.";
    add("ERROR", `api-${e.status}@${clean(e.url.host, 60)}`, `${at}: the API answered ${e.status} although a token was sent.${reason ? ` It says: ${reason}.` : ""}${known}`);
    if (idTokens.has(value)) add("ERROR", "id-token-as-access-token", `${at}: the application sends the ID token to the API. It must send the access token.`);
    if (exp && exp <= e.time) add("ERROR", "token-expired", `${at}: the token had expired ${seconds(e.time - exp)} earlier.`);
  }

  // Every token that was seen
  for (const { label: name, jwt: { header, claims }, time } of tokens) {
    if (/^none$/i.test(String(header.alg))) add("ERROR", `alg-none@${name}`, `${name} is not signed (alg none). It must be refused.`);
    if (issuers.size && claims.iss && !issuers.has(String(claims.iss)) && ![...issuers].some((i) => i.includes("{"))) {
      add("ERROR", "token-issuer", `${name} was issued by ${showUri(String(claims.iss))}, but the discovery document names ${[...issuers].map(showUri).join(", ")}. The comparison is exact, including a final slash.`);
    }
    if (kids.size && header.kid && !kids.has(String(header.kid))) add("ERROR", "unknown-key", `${name} is signed with a key that is not in the key set of this capture. Old cached keys, a rotated key or another provider.`);
    for (const claim of ["iat", "nbf"]) {
      const ahead = Number(claims[claim]) * 1000 - time;
      if (ahead > skew) add("ERROR", "clock-skew", `${name}: ${claim} is ${seconds(ahead)} in the future for the computer that made the capture. One of the clocks is wrong.`);
    }
  }
  for (const e of exchanges) {
    const kind = kinds.get(e)!, at = number.get(e);
    const date = Date.parse(one(e.answer, "date"));
    if (["authorize", "token"].includes(kind) && !one(e.answer, "age") && Math.abs(date - e.time) > skew) add("WARNING", "clock-difference", `${at}: the clock of ${clean(e.url.host)} differs by ${seconds(date - e.time)} from the computer that made the capture.`);
    const origin = one(e.headers, "origin");
    if (["token", "userinfo", "discovery", "jwks"].includes(kind) && origin && origin !== "null" && origin !== e.url.origin) {
      const allowed = one(e.answer, "access-control-allow-origin");
      if (allowed !== "*" && allowed !== origin) add("ERROR", "cors", `${at}: the page at ${clean(origin)} may not read this answer, because the provider does not allow the origin (CORS). Register the exact origin for this client.`);
    }
    if (e.status === 431 || (e.status === 400 && (e.headers.cookie ?? []).join("; ").length > 7000)) add("ERROR", "headers-too-large", `${at}: the request headers are probably too large for the server (status ${e.status}). Tokens in cookies or leftover state cookies of failed logins cause this.`);
  }

  // What this capture cannot show
  const unseen: string[] = [];
  if (!authorizes.length) unseen.push("No authorization request: start the capture before the login begins.");
  if (authorizes.length && !callbacks.length) unseen.push("No callback: the login did not return to the application, or its host was not captured.");
  if (callbacks.some((c) => c.query.code ?? c.form.code) && !tokenCalls.length) unseen.push("No token request: the application's server sends it, so a browser does not see it. Use its log, or a proxy between the application and the provider.");
  if (!cookiesVisible) unseen.push("No cookie headers: the browser left them out of the file, so nothing can be said about cookies.");
  if (tokenCalls.some((e) => e.status < 300 && !e.json)) unseen.push("The content of some token answers is missing.");

  // Timeline: login requests, refused requests and redirects into a login
  const rows = exchanges.flatMap((e) => {
    const kind = kinds.get(e)!, location = one(e.answer, "location");
    const starts = /[?&]client_id=/.test(location);
    if (kind === "other" && !starts && ![0, 400, 401, 403, 431].includes(e.status) && e.status < 500) return [];
    const shown: string[] = [];
    for (const [key, value] of Object.entries({ ...e.query, ...e.form })) {
      if (kind === "other") break;
      if (key === "redirect_uri") shown.push(`redirect_uri=${showUri(value)}`);
      else if (["client_id", "response_type", "response_mode", "grant_type", "scope", "code_challenge_method", "prompt", "error"].includes(key)) shown.push(`${key}=${key === "error" ? clean(value, 60) : plain(value)}`);
      else if (["state", "code", "nonce", "refresh_token", "id_token", "code_challenge", "code_verifier"].includes(key)) shown.push(value ? label(key, value) : `${key} empty`);
    }
    return [`| ${number.get(e)} | +${((e.time - exchanges[0].time) / 1000).toFixed(1)} s | ${kind} | ${clean(e.method, 10)} ${showUri(e.url.origin + e.url.pathname)} | ${shown.join(", ")} | ${e.status || "blocked"}${location ? ` → ${showUri(URL.parse(location, e.url)?.href ?? "")}` : ""} |`];
  });
  const order: Level[] = ["ERROR", "WARNING", "NOTE"];
  return { exchanges, rows, tokens, unseen, findings: [...findings.values()].sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level)) };
}

// ---- writing -------------------------------------------------------------------------------------------------------

export function render({ exchanges, findings, rows, tokens, unseen }: Trace): string {
  const out = [`Read ${exchanges.length} requests, ${rows.length} of them shown.`, "", "## Findings", ""];
  if (!findings.length) out.push("None. The values that this helper compares fit together. The cause is somewhere else; this does not mean that the login is safe.");
  for (const { level, key, text } of findings) out.push(`- **${level}** \`${key}\`: ${text}`);
  out.push("", "## Timeline", "", "Equal labels mean equal values; the values themselves are never shown.", "",
    "| # | Time | Step | Request | Parameters | Answer |", "| --- | --- | --- | --- | --- | --- |", ...rows.slice(0, 80));
  if (rows.length > 80) out.push("", `${rows.length - 80} more requests left out. Make a shorter capture.`);
  if (tokens.length) {
    out.push("", "## Tokens", "", "Decoded only. The signatures were not checked.", "", "| Token | alg | iss | aud | scope | Valid for |", "| --- | --- | --- | --- | --- | --- |");
    for (const { label, jwt: { header, claims }, time } of tokens.slice(0, 20)) {
      const left = Number(claims.exp) * 1000 - time;
      out.push(`| ${label} | ${clean(header.alg, 10)} | ${showUri(String(claims.iss ?? "none"))} | ${plain(list(claims.aud).join(", ")) || "none"} | ${plain(list(claims.scope ?? claims.scp).join(" ")) || "none"} | ${Number.isNaN(left) ? "no exp" : left > 0 ? seconds(left) : `expired ${seconds(left)} before`} |`);
    }
  }
  out.push("", "## Not visible", "", ...(unseen.length ? unseen : ["The application's own checks and its log."]).map((line) => `- ${line}`));
  return out.join("\n");
}

/** The value for Chromium's --ignore-certificate-errors-spki-list, which trusts one key in one browser process only. */
export const spki = (certificate: string | Buffer) =>
  createHash("sha256").update(new X509Certificate(certificate).publicKey.export({ type: "spki", format: "der" })).digest("base64");

// ---- command line --------------------------------------------------------------------------------------------------

const USAGE = `Usage: trace.mts CAPTURE.har... [--skew SECONDS]
       trace.mts --spki CERTIFICATE.pem

Reads HAR captures of one login (browser, mitmproxy, or both) and writes findings and a timeline as Markdown. Secret
values are never printed. --spki prints the key hash of a proxy certificate, for a browser that trusts only this key.
Exit code 1: no login or token requests found; 2: the call was wrong.`;

function main(argv: string[]): number {
  try {
    const { positionals, values } = parseArgs({
      args: argv, allowPositionals: true,
      options: { skew: { type: "string", default: "60" }, spki: { type: "string" }, help: { type: "boolean", short: "h" } },
    });
    const skew = Number(values.skew);
    if (values.spki && !values.help) { console.log(spki(readFileSync(values.spki))); return 0; }
    if (values.help || !positionals.length || !(skew >= 0)) { console.error(USAGE); return 2; }
    const exchanges: Exchange[] = [];
    const same = (a: Exchange, b: Exchange) => a.method === b.method && a.url.href === b.url.href
      && JSON.stringify(a.form) === JSON.stringify(b.form) && Math.abs(a.time - b.time) < 2000;
    for (const file of positionals) {
      if (!existsSync(file)) throw new Error(`no such file: ${clean(file)}`);
      // A browser and a proxy can both have recorded a request: keep it once, but keep repeats within one file.
      const others = [...exchanges];
      exchanges.push(...parseHar(readFileSync(file, "utf8")).filter((e) => !others.some((o) => same(o, e))));
    }
    const trace = analyse(exchanges, { skew });
    console.log(render(trace));
    return trace.exchanges.some((e) => classify(e) !== "other") ? 0 : 1;
  } catch (error) {
    // JSON errors quote the file, which holds secrets.
    console.error(error instanceof SyntaxError ? "not a HAR file: no valid JSON" : (error as Error).message);
    return 2;
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  process.exitCode = main(process.argv.slice(2));
}
