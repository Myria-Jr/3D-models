import { readdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PGlite } from "@electric-sql/pglite";
import pg from "pg";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const databaseUrl = process.env.DATABASE_URL?.trim() ?? "";
const published = (process.env.CURSOR_APP_ID?.trim() ?? "") !== "";
const cache = globalThis;

export async function sql(text, params = []) {
  if (databaseUrl !== "") {
    cache.kieselPool ??= new pg.Pool({ connectionString: databaseUrl, max: 5 });
    return (await cache.kieselPool.query(text, params)).rows;
  }
  const building =
    process.env.npm_lifecycle_event === "build" || process.env.NEXT_PHASE === "phase-production-build";
  if (published && !building) {
    throw new Error("DATABASE_URL is not set");
  }
  cache.kieselLocal ??= startLocal().catch((error) => {
    cache.kieselLocal = undefined;
    throw error;
  });
  return (await (await cache.kieselLocal).query(text, params)).rows;
}

export async function closeDb() {
  if (cache.kieselPool) {
    await cache.kieselPool.end();
    cache.kieselPool = undefined;
  }
  if (cache.kieselLocal) {
    const db = await cache.kieselLocal;
    await db.close();
    cache.kieselLocal = undefined;
  }
}

async function startLocal() {
  const dataDir = process.env.KIESEL_PGLITE_DIR?.trim() || (process.env.NODE_ENV === "production" ? undefined : join(root, ".pglite"));
  const db = new PGlite(dataDir);
  await db.exec("create table if not exists schema_migrations (name text primary key)");
  const done = new Set((await db.query("select name from schema_migrations")).rows.map((row) => row.name));
  const files = (await readdir(join(root, "migrations")).catch(() => [])).filter((file) => file.endsWith(".sql")).sort();
  for (const file of files.filter((name) => !done.has(name))) {
    const sqlText = await readFile(join(root, "migrations", file), "utf8");
    await db.transaction(async (tx) => {
      await tx.exec(sqlText);
      await tx.query("insert into schema_migrations (name) values ($1)", [file]);
    });
  }
  return db;
}

export async function migratePostgres() {
  if (databaseUrl === "") return;
  const client = new pg.Client({ connectionString: process.env.DATABASE_URL_UNPOOLED?.trim() || databaseUrl });
  await client.connect();
  try {
    await client.query("set lock_timeout = '60s'");
    await client.query("select pg_advisory_lock(7272741)");
    await client.query(
      "create table if not exists schema_migrations (name text primary key, applied_at timestamptz not null default now())",
    );
    const done = new Set((await client.query("select name from schema_migrations")).rows.map((row) => row.name));
    const files = (await readdir(join(root, "migrations"))).filter((file) => file.endsWith(".sql")).sort();
    for (const file of files.filter((name) => !done.has(name))) {
      await client.query("begin");
      try {
        await client.query(await readFile(join(root, "migrations", file), "utf8"));
        await client.query("insert into schema_migrations (name) values ($1)", [file]);
        await client.query("commit");
      } catch (error) {
        await client.query("rollback");
        throw error;
      }
    }
  } finally {
    await client.end();
  }
}
