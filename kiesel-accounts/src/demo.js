import { createServer } from "node:http";
import { randomToken, pkceChallenge, sha256 } from "./crypto.js";
import { STUDIO_URL, brandMarkup, escapeHtml } from "./html.js";

const STATE_COOKIE = "kiesel_demo_oauth";
const SESSION_COOKIE = "kiesel_demo_session";
const sessions = new Map();

export function createDemoServer(options) {
  const accountsUrl = options.accountsUrl;
  const demoUrl = options.demoUrl;
  const clientId = options.clientId;
  const clientSecret = options.clientSecret;
  const siteName = options.siteName ?? "Kiesel Demo";

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", demoUrl);
      if (req.method === "GET" && url.pathname === "/") return home(req, res, siteName);
      if (req.method === "GET" && url.pathname === "/login") return startLogin(res, { accountsUrl, demoUrl, clientId });
      if (req.method === "GET" && url.pathname === "/callback") {
        return finishLogin(req, res, url, { accountsUrl, demoUrl, clientId, clientSecret });
      }
      if (req.method === "POST" && url.pathname === "/logout") return logout(req, res);
      send(res, 404, page(siteName, "<h1>Nicht gefunden</h1>"));
    } catch (error) {
      console.error(error);
      send(res, 500, page(siteName, "<h1>Fehler</h1>"));
    }
  });
}

function home(req, res, siteName) {
  const session = current(req);
  const body = session
    ? `<h1>Hallo, ${escapeHtml(session.name)}.</h1>
       <p class="lead">Diese Beispiel-Website kennt dich über dein Kiesel-Konto. Spätere Kiesel-Seiten können denselben Weg nutzen.</p>
       <div class="card">
         <p><strong>E-Mail</strong><br>${escapeHtml(session.email)}</p>
         <p class="meta">Konto-ID ${escapeHtml(session.sub)}</p>
       </div>
       <form method="post" action="/logout" class="actions"><button class="secondary" type="submit">Auf dieser Website abmelden</button></form>`
    : `<h1>${escapeHtml(siteName)}</h1>
       <p class="lead">Beispiel für eine spätere Kiesel-Website. Die Anmeldung läuft über das zentrale Kiesel-Konto, nicht über ein eigenes Passwort.</p>
       <div class="actions"><a class="button" href="/login">Mit Kiesel anmelden</a></div>`;
  send(res, 200, page(siteName, body));
}

function startLogin(res, { accountsUrl, demoUrl, clientId }) {
  const verifier = randomToken(48);
  const state = randomToken(24);
  const expires = new Date(Date.now() + 10 * 60 * 1000);
  setCookie(res, STATE_COOKIE, JSON.stringify({ verifier, state }), expires);

  const authorize = new URL("/oauth/authorize", accountsUrl);
  authorize.searchParams.set("client_id", clientId);
  authorize.searchParams.set("redirect_uri", `${demoUrl}/callback`);
  authorize.searchParams.set("response_type", "code");
  authorize.searchParams.set("scope", "openid email profile");
  authorize.searchParams.set("state", state);
  authorize.searchParams.set("code_challenge", pkceChallenge(verifier));
  authorize.searchParams.set("code_challenge_method", "S256");
  redirect(res, authorize.toString());
}

async function finishLogin(req, res, url, { accountsUrl, demoUrl, clientId, clientSecret }) {
  const stored = readJsonCookie(req, STATE_COOKIE);
  clearCookie(res, STATE_COOKIE);
  if (!stored || stored.state !== url.searchParams.get("state")) {
    return send(res, 400, page("Anmeldung", "<h1>Anmeldung abgebrochen.</h1><p class=\"lead\"><a href=\"/\">Zurück</a></p>"));
  }
  if (url.searchParams.get("error")) {
    return send(res, 400, page("Anmeldung", "<h1>Anmeldung nicht erlaubt.</h1><p class=\"lead\"><a href=\"/\">Zurück</a></p>"));
  }
  const code = url.searchParams.get("code");
  if (!code) {
    return send(res, 400, page("Anmeldung", "<h1>Kein Anmeldecode.</h1>"));
  }

  const tokenRes = await fetch(`${accountsUrl}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: `${demoUrl}/callback`,
      client_id: clientId,
      client_secret: clientSecret,
      code_verifier: stored.verifier,
    }),
  });
  if (!tokenRes.ok) {
    return send(res, 400, page("Anmeldung", "<h1>Token konnte nicht geholt werden.</h1>"));
  }
  const tokens = await tokenRes.json();
  const infoRes = await fetch(`${accountsUrl}/oauth/userinfo`, {
    headers: { authorization: `Bearer ${tokens.access_token}` },
  });
  if (!infoRes.ok) {
    return send(res, 400, page("Anmeldung", "<h1>Kontodaten konnten nicht gelesen werden.</h1>"));
  }
  const info = await infoRes.json();
  const sessionId = randomToken();
  sessions.set(sha256(sessionId), {
    sub: info.sub,
    email: info.email ?? "",
    name: info.name ?? "Kiesel-Konto",
  });
  setCookie(res, SESSION_COOKIE, sessionId, new Date(Date.now() + 7 * 24 * 60 * 60 * 1000));
  redirect(res, "/");
}

function logout(req, res) {
  const id = readCookie(req, SESSION_COOKIE);
  if (id) sessions.delete(sha256(id));
  clearCookie(res, SESSION_COOKIE);
  redirect(res, "/");
}

function current(req) {
  const id = readCookie(req, SESSION_COOKIE);
  if (!id) return null;
  return sessions.get(sha256(id)) ?? null;
}

function page(title, body) {
  const accountsOrigin = process.env.KIESEL_ACCOUNTS_URL ?? "http://127.0.0.1:8787";
  return `<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <link rel="icon" href="${escapeHtml(accountsOrigin)}/assets/kiesel.svg" type="image/svg+xml" />
  <link rel="stylesheet" href="${escapeHtml(process.env.KIESEL_ACCOUNTS_PUBLIC_CSS ?? `${accountsOrigin}/styles.css`)}" />
</head>
<body>
  <header class="top">
    ${brandMarkup({ href: STUDIO_URL, assetBase: accountsOrigin })}
    <nav>
      <a href="${STUDIO_URL}">Studio</a>
      <a href="/">Start</a>
    </nav>
  </header>
  <main class="narrow">${body}</main>
  <footer>
    <a href="${STUDIO_URL}">kieselstudio.com</a>
    <span>Mit Kiesel anmelden · ein Konto für alle Studio-Websites</span>
  </footer>
</body>
</html>`;
}

function readCookie(req, name) {
  const header = req.headers.cookie ?? "";
  for (const part of header.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return decodeURIComponent(rest.join("="));
  }
  return "";
}

function readJsonCookie(req, name) {
  try {
    return JSON.parse(readCookie(req, name) || "null");
  } catch {
    return null;
  }
}

function setCookie(res, name, value, expires) {
  res.setHeader("Set-Cookie", `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Expires=${expires.toUTCString()}`);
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
  });
  res.end(body);
}
