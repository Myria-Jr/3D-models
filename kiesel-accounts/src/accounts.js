import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { sql } from "./db.js";
import {
  hashPassword,
  isValidEmail,
  isValidName,
  isValidPassword,
  normalizeEmail,
  randomToken,
  safeEqual,
  sha256,
  verifyPassword,
} from "./crypto.js";
import { STUDIO_URL, escapeHtml, layout, notice } from "./html.js";

const publicDir = join(dirname(fileURLToPath(import.meta.url)), "..", "public");
const SESSION_COOKIE = "kiesel_session";
const SESSION_DAYS = 30;
const CODE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TTL_MS = 60 * 60 * 1000;
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 8;

export function createAccountsServer(options = {}) {
  const issuer = options.issuer ?? "http://127.0.0.1:8787";

  return createServer(async (req, res) => {
    try {
      await route(req, res, issuer);
    } catch (error) {
      console.error(error);
      send(res, 500, layout({ title: "Fehler", body: "<h1>Etwas ist schiefgelaufen.</h1><p class=\"lead\">Bitte versuche es gleich noch einmal.</p>" }));
    }
  });
}

async function route(req, res, issuer) {
  const url = new URL(req.url ?? "/", issuer);
  const path = url.pathname;

  if (req.method === "GET" && path === "/styles.css") {
    return sendFile(res, "styles.css", "text/css; charset=utf-8");
  }
  if (req.method === "GET" && path === "/assets/kiesel.svg") {
    return sendFile(res, "assets/kiesel.svg", "image/svg+xml");
  }
  if (req.method === "GET" && path === "/assets/wordmark.svg") {
    return sendFile(res, "assets/wordmark.svg", "image/svg+xml");
  }
  if (req.method === "GET" && path === "/health") {
    return json(res, 200, { ok: true });
  }
  if (req.method === "GET" && path === "/.well-known/openid-configuration") {
    return json(res, 200, {
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      userinfo_endpoint: `${issuer}/oauth/userinfo`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["none"],
      scopes_supported: ["openid", "email", "profile"],
      token_endpoint_auth_methods_supported: ["client_secret_post", "none"],
    });
  }

  if (req.method === "GET" && path === "/") return home(req, res);
  if (req.method === "GET" && path === "/login") return loginForm(req, res, url);
  if (req.method === "POST" && path === "/login") return loginSubmit(req, res);
  if (req.method === "GET" && path === "/register") return registerForm(req, res, url);
  if (req.method === "POST" && path === "/register") return registerSubmit(req, res);
  if (req.method === "GET" && path === "/account") return accountPage(req, res);
  if (req.method === "POST" && path === "/logout") return logout(req, res);
  if (req.method === "GET" && path === "/oauth/authorize") return authorize(req, res, url);
  if (req.method === "POST" && path === "/oauth/authorize") return authorizeSubmit(req, res);
  if (req.method === "POST" && path === "/oauth/token") return token(req, res);
  if (req.method === "GET" && path === "/oauth/userinfo") return userinfo(req, res);

  send(res, 404, layout({ title: "Nicht gefunden", body: "<h1>Seite nicht gefunden.</h1><p class=\"lead\"><a href=\"/\">Zur Startseite</a></p>" }));
}

async function home(req, res) {
  const session = await currentSession(req);
  const body = session
    ? `<h1>Hallo, ${escapeHtml(session.display_name)}.</h1>
       <p class="lead">Du bist mit deinem Kiesel-Konto angemeldet. Dieselbe Anmeldung gilt später auf jeder Kiesel-Website.</p>
       <div class="actions"><a class="button" href="/account">Konto öffnen</a></div>`
    : `<h1>Ein Konto.<br>Alle Kiesel-Seiten.</h1>
       <p class="lead">Melde dich einmal an. Danach kannst du dich auf jeder Kiesel-Studio-Website mit demselben Account anmelden.</p>
       <div class="actions">
         <a class="button" href="/login">Anmelden</a>
         <a class="button secondary" href="/register">Konto erstellen</a>
       </div>`;
  send(res, 200, layout({ title: "Kiesel Account", body }));
}

async function loginForm(req, res, url, error = "") {
  const next = safeNext(url.searchParams.get("next"));
  const body = `<h1>Anmelden</h1>
    <p class="lead">Mit deinem Kiesel-Konto für alle Studio-Websites.</p>
    ${notice("error", error)}
    <form class="card" method="post" action="/login">
      <input type="hidden" name="next" value="${escapeHtml(next)}" />
      <label for="email">E-Mail</label>
      <input id="email" name="email" type="email" autocomplete="username" required />
      <label for="password">Passwort</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />
      <div class="actions"><button type="submit">Anmelden</button></div>
    </form>
    <p class="meta">Noch kein Konto? <a href="/register?next=${encodeURIComponent(next)}">Konto erstellen</a></p>
    <p class="meta studio-link"><a href="${STUDIO_URL}">Zurück zu kieselstudio.com</a></p>`;
  send(res, error ? 401 : 200, layout({ title: "Anmelden", body }));
}

async function loginSubmit(req, res) {
  if (!sameOrigin(req)) return send(res, 403, "Forbidden");
  const form = await readForm(req);
  const email = normalizeEmail(form.email);
  const password = String(form.password ?? "");
  const next = safeNext(form.next);

  if (await tooManyFailures(email)) {
    return loginForm(req, res, new URL(`/login?next=${encodeURIComponent(next)}`, "http://local"), "Zu viele Versuche. Bitte warte ein paar Minuten.");
  }

  const users = await sql("select id, password_hash from users where email_normalized = $1", [email]);
  const user = users[0];
  const ok = user ? await verifyPassword(password, user.password_hash) : false;
  await sql("insert into login_attempts (email_normalized, succeeded) values ($1, $2)", [email || "unknown", ok]);
  if (!ok) {
    return loginForm(req, res, new URL(`/login?next=${encodeURIComponent(next)}`, "http://local"), "E-Mail oder Passwort stimmt nicht.");
  }

  await issueSession(res, user.id);
  redirect(res, next);
}

async function registerForm(req, res, url, error = "") {
  const next = safeNext(url.searchParams.get("next"));
  const body = `<h1>Konto erstellen</h1>
    <p class="lead">Ein Kiesel-Konto für später auf jeder Studio-Website.</p>
    ${notice("error", error)}
    <form class="card" method="post" action="/register">
      <input type="hidden" name="next" value="${escapeHtml(next)}" />
      <label for="name">Name</label>
      <input id="name" name="name" autocomplete="name" required />
      <label for="email">E-Mail</label>
      <input id="email" name="email" type="email" autocomplete="username" required />
      <label for="password">Passwort</label>
      <input id="password" name="password" type="password" autocomplete="new-password" minlength="10" required />
      <p class="meta">Mindestens 10 Zeichen.</p>
      <div class="actions"><button type="submit">Konto erstellen</button></div>
    </form>
    <p class="meta">Schon ein Konto? <a href="/login?next=${encodeURIComponent(next)}">Anmelden</a></p>
    <p class="meta studio-link"><a href="${STUDIO_URL}">Zurück zu kieselstudio.com</a></p>`;
  send(res, error ? 400 : 200, layout({ title: "Konto erstellen", body }));
}

async function registerSubmit(req, res) {
  if (!sameOrigin(req)) return send(res, 403, "Forbidden");
  const form = await readForm(req);
  const name = String(form.name ?? "").trim();
  const email = normalizeEmail(form.email);
  const password = String(form.password ?? "");
  const next = safeNext(form.next);
  const retry = new URL(`/register?next=${encodeURIComponent(next)}`, "http://local");

  if (!isValidName(name) || !isValidEmail(email) || !isValidPassword(password)) {
    return registerForm(req, res, retry, "Bitte Name, gültige E-Mail und ein Passwort mit mindestens 10 Zeichen angeben.");
  }

  try {
    const inserted = await sql(
      `insert into users (public_id, email, email_normalized, display_name, password_hash)
       values ($1, $2, $3, $4, $5)
       returning id`,
      [randomUUID(), email, email, name, await hashPassword(password)],
    );
    await issueSession(res, inserted[0].id);
    redirect(res, next);
  } catch (error) {
    if (String(error?.message ?? error).includes("email_normalized") || error?.code === "23505") {
      return registerForm(req, res, retry, "Für diese E-Mail gibt es schon ein Konto. Bitte melde dich an.");
    }
    throw error;
  }
}

async function accountPage(req, res) {
  const session = await currentSession(req);
  if (!session) return redirect(res, "/login?next=/account");

  const sites = await sql(
    `select c.name, c.id, max(t.created_at) as last_used
     from oauth_tokens t
     join oauth_clients c on c.id = t.client_id
     where t.user_id = $1 and t.revoked_at is null
     group by c.name, c.id
     order by last_used desc`,
    [session.user_id],
  );

  const list = sites.length
    ? `<ul class="list">${sites
        .map((site) => `<li><strong>${escapeHtml(site.name)}</strong><div class="meta">${escapeHtml(site.id)}</div></li>`)
        .join("")}</ul>`
    : `<p class="meta">Noch keine weitere Website verbunden. Sobald eine Kiesel-Seite „Mit Kiesel anmelden“ nutzt, erscheint sie hier.</p>`;

  const body = `<h1>Dein Konto</h1>
    <p class="lead">${escapeHtml(session.display_name)} · ${escapeHtml(session.email)}</p>
    <section class="card">
      <h2>Angemeldete Websites</h2>
      ${list}
    </section>
    <form method="post" action="/logout" class="actions">
      <input type="hidden" name="csrf" value="${escapeHtml(session.csrf_token)}" />
      <button class="secondary" type="submit">Abmelden</button>
    </form>`;
  send(res, 200, layout({ title: "Konto", body, narrow: false }));
}

async function logout(req, res) {
  if (!sameOrigin(req)) return send(res, 403, "Forbidden");
  const session = await currentSession(req);
  const form = await readForm(req);
  if (session && safeEqual(form.csrf ?? "", session.csrf_token)) {
    await sql("delete from sessions where id = $1", [session.id]);
  }
  clearCookie(res, SESSION_COOKIE);
  redirect(res, "/");
}

async function authorize(req, res, url) {
  const parsed = await parseAuthorize(url.searchParams);
  if (parsed.error) return send(res, 400, layout({ title: "Anmeldung nicht möglich", body: `<h1>Anmeldung nicht möglich.</h1><p class="lead">${escapeHtml(parsed.error)}</p>` }));

  const session = await currentSession(req);
  if (!session) {
    return redirect(res, `/login?next=${encodeURIComponent(url.pathname + url.search)}`);
  }

  if (parsed.client.first_party) {
    return finishAuthorize(res, session, parsed);
  }

  const consent = await sql("select scope from oauth_consents where user_id = $1 and client_id = $2", [session.user_id, parsed.client.id]);
  if (consent[0]) return finishAuthorize(res, session, parsed);

  const body = `<h1>${escapeHtml(parsed.client.name)} möchte dein Kiesel-Konto verwenden.</h1>
    <p class="lead">Die Website sieht danach deinen Namen und deine E-Mail.</p>
    <form class="card" method="post" action="/oauth/authorize">
      ${hiddenAuthorize(parsed, session.csrf_token)}
      <div class="actions">
        <button type="submit" name="decision" value="allow">Zulassen</button>
        <button class="secondary" type="submit" name="decision" value="deny">Ablehnen</button>
      </div>
    </form>`;
  send(res, 200, layout({ title: "Zugriff zulassen", body }));
}

async function authorizeSubmit(req, res) {
  if (!sameOrigin(req)) return send(res, 403, "Forbidden");
  const session = await currentSession(req);
  if (!session) return redirect(res, "/login");
  const form = await readForm(req);
  if (!safeEqual(form.csrf ?? "", session.csrf_token)) return send(res, 403, "Forbidden");

  const params = new URLSearchParams({
    client_id: form.client_id ?? "",
    redirect_uri: form.redirect_uri ?? "",
    response_type: "code",
    scope: form.scope ?? "",
    state: form.state ?? "",
    code_challenge: form.code_challenge ?? "",
    code_challenge_method: "S256",
  });
  const parsed = await parseAuthorize(params);
  if (parsed.error) return send(res, 400, layout({ title: "Anmeldung nicht möglich", body: `<h1>Anmeldung nicht möglich.</h1><p class="lead">${escapeHtml(parsed.error)}</p>` }));

  if (form.decision !== "allow") {
    const denied = new URL(parsed.redirectUri);
    denied.searchParams.set("error", "access_denied");
    if (parsed.state) denied.searchParams.set("state", parsed.state);
    return redirect(res, denied.toString());
  }

  await sql(
    `insert into oauth_consents (user_id, client_id, scope)
     values ($1, $2, $3)
     on conflict (user_id, client_id) do update set scope = excluded.scope`,
    [session.user_id, parsed.client.id, parsed.scope],
  );
  return finishAuthorize(res, session, parsed);
}

async function finishAuthorize(res, session, parsed) {
  const code = randomToken();
  await sql(
    `insert into oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, expires_at)
     values ($1, $2, $3, $4, $5, $6, $7)`,
    [sha256(code), parsed.client.id, session.user_id, parsed.redirectUri, parsed.challenge, parsed.scope, new Date(Date.now() + CODE_TTL_MS).toISOString()],
  );
  const next = new URL(parsed.redirectUri);
  next.searchParams.set("code", code);
  if (parsed.state) next.searchParams.set("state", parsed.state);
  redirect(res, next.toString());
}

async function token(req, res) {
  const form = await readForm(req);
  const grant = form.grant_type;
  if (grant === "authorization_code") return tokenFromCode(res, form);
  if (grant === "refresh_token") return tokenFromRefresh(res, form);
  return json(res, 400, { error: "unsupported_grant_type" });
}

async function tokenFromCode(res, form) {
  const client = await loadClient(form.client_id);
  if (!client || !(await clientSecretOk(client, form.client_secret))) {
    return json(res, 401, { error: "invalid_client" });
  }
  const rows = await sql(
    `select * from oauth_codes where code_hash = $1`,
    [sha256(String(form.code ?? ""))],
  );
  const code = rows[0];
  if (!code || code.consumed_at || new Date(code.expires_at).getTime() < Date.now()) {
    return json(res, 400, { error: "invalid_grant" });
  }
  if (code.client_id !== client.id || code.redirect_uri !== form.redirect_uri) {
    return json(res, 400, { error: "invalid_grant" });
  }
  const verifier = String(form.code_verifier ?? "");
  const { pkceChallenge } = await import("./crypto.js");
  if (!verifier || pkceChallenge(verifier) !== code.code_challenge) {
    return json(res, 400, { error: "invalid_grant" });
  }

  await sql("update oauth_codes set consumed_at = now() where id = $1", [code.id]);
  return issueTokens(res, client.id, code.user_id, code.scope);
}

async function tokenFromRefresh(res, form) {
  const client = await loadClient(form.client_id);
  if (!client || !(await clientSecretOk(client, form.client_secret))) {
    return json(res, 401, { error: "invalid_client" });
  }
  const rows = await sql("select * from oauth_tokens where refresh_hash = $1", [sha256(String(form.refresh_token ?? ""))]);
  const current = rows[0];
  if (!current || current.revoked_at || current.client_id !== client.id || new Date(current.refresh_expires_at).getTime() < Date.now()) {
    return json(res, 400, { error: "invalid_grant" });
  }
  await sql("update oauth_tokens set revoked_at = now() where id = $1", [current.id]);
  return issueTokens(res, client.id, current.user_id, current.scope);
}

async function issueTokens(res, clientId, userId, scope) {
  const access = randomToken();
  const refresh = randomToken();
  await sql(
    `insert into oauth_tokens (access_hash, refresh_hash, client_id, user_id, scope, expires_at, refresh_expires_at)
     values ($1, $2, $3, $4, $5, $6, $7)`,
    [
      sha256(access),
      sha256(refresh),
      clientId,
      userId,
      scope,
      new Date(Date.now() + ACCESS_TTL_MS).toISOString(),
      new Date(Date.now() + REFRESH_TTL_MS).toISOString(),
    ],
  );
  return json(res, 200, {
    token_type: "Bearer",
    expires_in: Math.floor(ACCESS_TTL_MS / 1000),
    access_token: access,
    refresh_token: refresh,
    scope,
  });
}

async function userinfo(req, res) {
  const header = req.headers.authorization ?? "";
  const tokenValue = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!tokenValue) return json(res, 401, { error: "invalid_token" });
  const rows = await sql(
    `select u.public_id, u.email, u.display_name, t.scope, t.expires_at, t.revoked_at
     from oauth_tokens t
     join users u on u.id = t.user_id
     where t.access_hash = $1`,
    [sha256(tokenValue)],
  );
  const row = rows[0];
  if (!row || row.revoked_at || new Date(row.expires_at).getTime() < Date.now()) {
    return json(res, 401, { error: "invalid_token" });
  }
  const payload = { sub: row.public_id };
  if (row.scope.split(" ").includes("email")) payload.email = row.email;
  if (row.scope.split(" ").includes("profile")) payload.name = row.display_name;
  return json(res, 200, payload);
}

async function parseAuthorize(params) {
  const client = await loadClient(params.get("client_id"));
  if (!client) return { error: "Unbekannte Website." };
  const redirectUri = params.get("redirect_uri") ?? "";
  if (!client.redirect_uris.includes(redirectUri)) return { error: "Diese Rücksprung-Adresse ist für die Website nicht freigegeben." };
  if ((params.get("response_type") ?? "") !== "code") return { error: "Nur der Authorization-Code-Flow wird unterstützt." };
  if ((params.get("code_challenge_method") ?? "") !== "S256") return { error: "PKCE mit S256 ist erforderlich." };
  const challenge = params.get("code_challenge") ?? "";
  if (!/^[A-Za-z0-9\-_]{43,128}$/.test(challenge)) return { error: "Ungültiger PKCE-Challenge." };
  const scope = normalizeScope(params.get("scope"));
  return {
    client,
    redirectUri,
    challenge,
    scope,
    state: params.get("state") ?? "",
  };
}

function normalizeScope(scope) {
  const allowed = new Set(["openid", "email", "profile"]);
  const parts = String(scope ?? "openid email profile")
    .split(/\s+/)
    .filter((part) => allowed.has(part));
  if (!parts.includes("openid")) parts.unshift("openid");
  return [...new Set(parts)].join(" ");
}

function hiddenAuthorize(parsed, csrf) {
  return `
    <input type="hidden" name="csrf" value="${escapeHtml(csrf)}" />
    <input type="hidden" name="client_id" value="${escapeHtml(parsed.client.id)}" />
    <input type="hidden" name="redirect_uri" value="${escapeHtml(parsed.redirectUri)}" />
    <input type="hidden" name="scope" value="${escapeHtml(parsed.scope)}" />
    <input type="hidden" name="state" value="${escapeHtml(parsed.state)}" />
    <input type="hidden" name="code_challenge" value="${escapeHtml(parsed.challenge)}" />
  `;
}

export async function upsertClient({ id, name, secret, redirectUris, firstParty }) {
  const secretHash = secret ? sha256(secret) : null;
  await sql(
    `insert into oauth_clients (id, name, secret_hash, redirect_uris, first_party)
     values ($1, $2, $3, $4::jsonb, $5)
     on conflict (id) do update set
       name = excluded.name,
       secret_hash = excluded.secret_hash,
       redirect_uris = excluded.redirect_uris,
       first_party = excluded.first_party`,
    [id, name, secretHash, JSON.stringify(redirectUris), firstParty],
  );
}

async function loadClient(id) {
  if (!id) return null;
  const rows = await sql("select id, name, secret_hash, redirect_uris, first_party from oauth_clients where id = $1", [id]);
  const row = rows[0];
  if (!row) return null;
  const redirectUris = Array.isArray(row.redirect_uris) ? row.redirect_uris : JSON.parse(row.redirect_uris);
  return { ...row, redirect_uris: redirectUris };
}

async function clientSecretOk(client, secret) {
  if (!client.secret_hash) return true;
  return typeof secret === "string" && safeEqual(sha256(secret), client.secret_hash);
}

async function tooManyFailures(email) {
  if (!email) return false;
  const since = new Date(Date.now() - LOGIN_WINDOW_MS).toISOString();
  const rows = await sql(
    `select count(*)::int as failures
     from login_attempts
     where email_normalized = $1 and succeeded = false and attempted_at > $2`,
    [email, since],
  );
  return (rows[0]?.failures ?? 0) >= LOGIN_MAX_FAILURES;
}

async function issueSession(res, userId) {
  const token = randomToken();
  const csrf = randomToken(24);
  const expires = new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000);
  await sql(
    "insert into sessions (user_id, token_hash, csrf_token, expires_at) values ($1, $2, $3, $4)",
    [userId, sha256(token), csrf, expires.toISOString()],
  );
  setCookie(res, SESSION_COOKIE, token, expires);
}

async function currentSession(req) {
  const token = readCookie(req, SESSION_COOKIE);
  if (!token) return null;
  const rows = await sql(
    `select s.id, s.user_id, s.csrf_token, s.expires_at, u.email, u.display_name, u.public_id
     from sessions s
     join users u on u.id = s.user_id
     where s.token_hash = $1`,
    [sha256(token)],
  );
  const session = rows[0];
  if (!session || new Date(session.expires_at).getTime() < Date.now()) return null;
  return session;
}

function safeNext(value) {
  const next = String(value ?? "/account");
  if (!next.startsWith("/") || next.startsWith("//") || next.includes("\\")) return "/account";
  return next;
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  const fetchSite = req.headers["sec-fetch-site"];
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") return false;
  // Chrome sends Origin: null on same-origin form posts when Referrer-Policy is no-referrer.
  if (!origin || origin === "null") {
    return fetchSite === "same-origin" || fetchSite === "none" || !fetchSite;
  }
  try {
    return new URL(origin).host === req.headers.host;
  } catch {
    return false;
  }
}

async function readForm(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8");
  const type = req.headers["content-type"] ?? "";
  if (type.includes("application/json")) return JSON.parse(raw || "{}");
  return Object.fromEntries(new URLSearchParams(raw));
}

function readCookie(req, name) {
  const header = req.headers.cookie ?? "";
  for (const part of header.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return decodeURIComponent(rest.join("="));
  }
  return "";
}

function setCookie(res, name, value, expires) {
  const secure = process.env.KIESEL_COOKIE_SECURE === "1" ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Expires=${expires.toUTCString()}${secure}`);
}

function clearCookie(res, name) {
  res.setHeader("Set-Cookie", `${name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

function redirect(res, location) {
  res.writeHead(302, { Location: location, "Cache-Control": "no-store" });
  res.end();
}

function send(res, status, body) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
  });
  res.end(body);
}

function json(res, status, body) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(JSON.stringify(body));
}

async function sendFile(res, name, type) {
  const body = await readFile(join(publicDir, name));
  res.writeHead(200, { "Content-Type": type, "Cache-Control": "public, max-age=300" });
  res.end(body);
}
