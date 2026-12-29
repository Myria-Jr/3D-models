import { createAccountsServer, upsertClient } from "./accounts.js";
import { sql } from "./db.js";
import { createDemoServer } from "./demo.js";
import { randomToken } from "./crypto.js";

const accountsPort = Number(process.env.KIESEL_ACCOUNTS_PORT ?? 8787);
const demoPort = Number(process.env.KIESEL_DEMO_PORT ?? 8788);
const accountsUrl = process.env.KIESEL_ACCOUNTS_URL ?? `http://127.0.0.1:${accountsPort}`;
const demoUrl = process.env.KIESEL_DEMO_URL ?? `http://127.0.0.1:${demoPort}`;
const clientId = "kiesel-demo";
const clientSecret = process.env.KIESEL_DEMO_CLIENT_SECRET?.trim() || randomToken();

await sql("select 1");
await upsertClient({
  id: clientId,
  name: "Kiesel Demo",
  secret: clientSecret,
  redirectUris: [`${demoUrl}/callback`, `http://localhost:${demoPort}/callback`],
  firstParty: true,
});

const accounts = createAccountsServer({ issuer: accountsUrl });
const demo = createDemoServer({
  accountsUrl,
  demoUrl,
  clientId,
  clientSecret,
  siteName: "Kiesel Demo",
});

accounts.listen(accountsPort, "127.0.0.1", () => {
  console.log(`Kiesel Account: ${accountsUrl}`);
});
demo.listen(demoPort, "127.0.0.1", () => {
  console.log(`Kiesel Demo:    ${demoUrl}`);
});
