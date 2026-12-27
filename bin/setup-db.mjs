#!/usr/bin/env node
// @aswincloud/auth — one-shot D1 setup for a NEW site.
//
//   npx aswincloud-auth-setup-db <db-name> [--local]
//
// Does the whole dance:
//   1. wrangler d1 create <db-name>      (skips if it already exists)
//   2. prints the d1_databases binding block to paste into wrangler.jsonc
//   3. applies schema.sql to the new database
//
// Each site gets its OWN database — this script never touches another site's.
// Requires wrangler to be installed and logged in (npx wrangler login).

import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SCHEMA = join(__dirname, "..", "schema.sql");

const args = process.argv.slice(2);
const local = args.includes("--local");
const name = args.find((a) => !a.startsWith("--"));

if (!name) {
  console.error("usage: npx aswincloud-auth-setup-db <db-name> [--local]");
  process.exit(1);
}
// A name starting with "-" would be read by wrangler as one of its own flags.
if (name.startsWith("-")) {
  console.error(`invalid database name "${name}": it must not start with "-"`);
  process.exit(1);
}

function wrangler(cmdArgs) {
  return execFileSync("npx", ["wrangler", ...cmdArgs], { encoding: "utf8" });
}

console.log(`\n→ Creating D1 database "${name}" (its own, isolated DB)…`);
let createOut = "";
try {
  createOut = wrangler(["d1", "create", name]);
  console.log(createOut);
} catch (e) {
  const out = (e.stdout || "") + (e.stderr || "");
  if (/already exists/i.test(out)) {
    console.log(`  (database "${name}" already exists — reusing it)`);
  } else {
    console.error(out || e.message);
    process.exit(1);
  }
}

// Surface the binding block. wrangler prints the new database's id on create,
// as TOML (`database_id = "…"`) in older versions and as a JSON snippet
// (`"database_id": "…"`) in newer ones. If the database already existed, ask
// `wrangler d1 list` for it.
function idFromCreateOutput(out) {
  const m = out.match(/database_id"?\s*[=:]\s*"([0-9a-f-]{36})"/i);
  return m ? m[1] : null;
}

function idFromList(dbName) {
  try {
    const out = wrangler(["d1", "list", "--json"]);
    // Tolerate banner lines around the JSON array.
    const list = JSON.parse(out.slice(out.indexOf("["), out.lastIndexOf("]") + 1));
    const hit = Array.isArray(list) ? list.find((d) => d && d.name === dbName) : null;
    const id = hit ? hit.uuid ?? hit.database_id ?? hit.id : null;
    return typeof id === "string" ? id : null;
  } catch {
    return null; // not fatal: the placeholder below tells the user where to look
  }
}

const databaseId = idFromCreateOutput(createOut) ?? idFromList(name);
console.log("\n→ Add this to your wrangler.jsonc:");
console.log(
  JSON.stringify(
    { d1_databases: [{ binding: "DB", database_name: name, database_id: databaseId ?? "<run: npx wrangler d1 list>" }] },
    null,
    2,
  ),
);

console.log(`\n→ Applying auth schema to "${name}"…`);
try {
  wrangler(["d1", "execute", name, local ? "--local" : "--remote", `--file=${SCHEMA}`]);
} catch (e) {
  // Say what failed and how to retry, instead of a Node stack trace.
  console.error((e.stdout || "") + (e.stderr || "") || e.message);
  console.error(`\n✖ Could not apply the schema to "${name}". Fix the error above, then re-run this command (it is safe to repeat).`);
  process.exit(1);
}
console.log("\n✅ Done. This site now has its own users/oauth_identities/otp_codes tables.");
console.log("   Set per-site secrets next: SESSION_SECRET, and any OAuth client ids.");
