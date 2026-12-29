import { migratePostgres } from "../src/db.js";

await migratePostgres();
console.log("migrate: done");
