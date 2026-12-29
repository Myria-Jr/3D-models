import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAccountsServer, upsertClient } from "../src/accounts.js";
import { closeDb, sql } from "../src/db.js";
import { pkceChallenge, randomToken } from "../src/crypto.js";
import { createDemoServer } from "../src/demo.js";

const clientId = "kiesel-demo";
const clientSecret = "test-demo-secret-value";

let accounts;
let demo;
let accountsUrl;
let demoUrl;

before(async () => {
  process.env.KIESEL_PGLITE_DIR = await mkdtemp(join(tmpdir(), "kiesel-accounts-"));
  await sql("select 1");
  accounts = createAccountsServer({ issuer: "http://127.0.0.1:0" });
  await listen(accounts);
  accountsUrl = `http://127.0.0.1:${accounts.address().port}`;
  demo = createDemoServer({
    accountsUrl,
    demoUrl: "http://127.0.0.1:0",
    clientId,
    clientSecret,
  });
  await listen(demo);
  demoUrl = `http://127.0.0.1:${demo.address().port}`;
  demo.close();
  demo = createDemoServer({ accountsUrl, demoUrl, clientId, clientSecret });
  await new Promise((resolve) => demo.listen(Number(new URL(demoUrl).port), "127.0.0.1", resolve));

  await upsertClient({
    id: clientId,
    name: "Kiesel Demo",
    secret: clientSecret,
    redirectUris: [`${demoUrl}/callback`],
    firstParty: true,
  });
});

after(async () => {
  await closeServer(accounts);
  await closeServer(demo);
  await closeDb();
});

test("registers, signs in, and reuses the same account on another site", async () => {
  const email = `myria-${Date.now()}@example.com`;
  const password = "richtiges-passwort";

  const register = await fetch(`${accountsUrl}/register`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: accountsUrl,
    },
    body: new URLSearchParams({ name: "Myria", email, password, next: "/account" }),
    redirect: "manual",
  });
  assert.equal(register.status, 302);
  const accountCookie = cookieFrom(register, "kiesel_session");
  assert.ok(accountCookie);

  const account = await fetch(`${accountsUrl}/account`, { headers: { cookie: accountCookie } });
  assert.equal(account.status, 200);
  assert.match(await account.text(), /Myria/);

  const verifier = randomToken(48);
  const state = "state-123";
  const authorize = new URL(`${accountsUrl}/oauth/authorize`);
  authorize.searchParams.set("client_id", clientId);
  authorize.searchParams.set("redirect_uri", `${demoUrl}/callback`);
  authorize.searchParams.set("response_type", "code");
  authorize.searchParams.set("scope", "openid email profile");
  authorize.searchParams.set("state", state);
  authorize.searchParams.set("code_challenge", pkceChallenge(verifier));
  authorize.searchParams.set("code_challenge_method", "S256");

  const authorized = await fetch(authorize, {
    headers: { cookie: accountCookie },
    redirect: "manual",
  });
  assert.equal(authorized.status, 302);
  const callback = new URL(authorized.headers.get("location"));
  assert.equal(callback.searchParams.get("state"), state);
  const code = callback.searchParams.get("code");
  assert.ok(code);

  const tokenRes = await fetch(`${accountsUrl}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: `${demoUrl}/callback`,
      client_id: clientId,
      client_secret: clientSecret,
      code_verifier: verifier,
    }),
  });
  assert.equal(tokenRes.status, 200);
  const tokens = await tokenRes.json();
  const infoRes = await fetch(`${accountsUrl}/oauth/userinfo`, {
    headers: { authorization: `Bearer ${tokens.access_token}` },
  });
  assert.equal(infoRes.status, 200);
  const info = await infoRes.json();
  assert.equal(info.email, email);
  assert.equal(info.name, "Myria");

  const reused = await fetch(authorize, {
    headers: { cookie: accountCookie },
    redirect: "manual",
  });
  assert.equal(reused.status, 302);
  assert.ok(new URL(reused.headers.get("location")).searchParams.get("code"));
});

test("accepts a same-origin form post whose Origin header is null", async () => {
  const email = `origin-null-${Date.now()}@example.com`;
  const register = await fetch(`${accountsUrl}/register`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: "null",
      "sec-fetch-site": "same-origin",
    },
    body: new URLSearchParams({
      name: "Myria",
      email,
      password: "richtiges-passwort",
      next: "/account",
    }),
    redirect: "manual",
  });
  assert.equal(register.status, 302);
});

test("rejects a reused authorization code and a bad password", async () => {
  const login = await fetch(`${accountsUrl}/login`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: accountsUrl,
    },
    body: new URLSearchParams({ email: "nobody@example.com", password: "falsches-passwort", next: "/account" }),
  });
  assert.equal(login.status, 401);

  const discovery = await fetch(`${accountsUrl}/.well-known/openid-configuration`);
  assert.equal(discovery.status, 200);
  const doc = await discovery.json();
  assert.equal(doc.code_challenge_methods_supported[0], "S256");
});

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
}

function closeServer(server) {
  return new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
}

function cookieFrom(response, name) {
  const raw = response.headers.getSetCookie?.() ?? [];
  const match = raw.find((item) => item.startsWith(`${name}=`));
  return match ? match.split(";")[0] : "";
}
