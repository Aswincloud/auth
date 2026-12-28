// bin/setup-db.mjs drives `npx wrangler …`. These tests put a stub `npx` first
// on PATH that replays canned wrangler output, so nothing real is contacted.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, chmodSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, delimiter } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("../bin/setup-db.mjs", import.meta.url));
const ID = "0f1e2d3c-4b5a-6978-8695-a4b3c2d1e0f9";
const skip = process.platform === "win32" ? "stub npx is a POSIX shell script" : false;

/** Run the script with a stub npx whose behaviour per wrangler subcommand comes from `stub`. */
function run(args, stub) {
  const dir = mkdtempSync(join(tmpdir(), "setup-db-"));
  const log = join(dir, "calls.log");
  const npx = join(dir, "npx");
  writeFileSync(
    npx,
    `#!/bin/sh
echo "$*" >> "${log}"
case "$2 $3" in
  "d1 create") ${stub.create} ;;
  "d1 list") ${stub.list ?? "exit 1"} ;;
  "d1 execute") ${stub.execute ?? "exit 0"} ;;
esac
`,
  );
  chmodSync(npx, 0o755);
  const r = spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: "utf8",
    env: { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH}` },
  });
  let calls = [];
  try { calls = readFileSync(log, "utf8").trim().split("\n"); } catch { /* no calls made */ }
  return { ...r, calls };
}

const binding = (stdout) => JSON.parse(stdout.slice(stdout.indexOf("{"), stdout.lastIndexOf("}") + 1)).d1_databases[0];

test("setup-db: reads the id from wrangler's JSON snippet (current wrangler)", { skip }, () => {
  const r = run(["site-db"], {
    create: `printf '%s\\n' '✅ Successfully created DB' '{' '  "d1_databases": [' '    {' '      "binding": "DB",' '      "database_name": "site-db",' '      "database_id": "${ID}"' '    }' '  ]' '}'`,
  });
  assert.equal(r.status, 0, r.stderr);
  // The script echoes wrangler's own output first; ours is the last JSON block.
  const ours = r.stdout.slice(r.stdout.indexOf("Add this to your wrangler.jsonc"));
  assert.deepEqual(binding(ours), { binding: "DB", database_name: "site-db", database_id: ID });
  assert.ok(r.calls.some((c) => c.startsWith("wrangler d1 execute site-db --remote --file=")), "schema applied remotely");
});

test("setup-db: still reads the id from the older TOML snippet", { skip }, () => {
  const r = run(["site-db", "--local"], {
    create: `printf '%s\\n' '[[d1_databases]]' 'binding = "DB"' 'database_name = "site-db"' 'database_id = "${ID}"'`,
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(binding(r.stdout.slice(r.stdout.indexOf("Add this"))).database_id, ID);
  assert.ok(r.calls.some((c) => c.startsWith("wrangler d1 execute site-db --local ")));
});

test("setup-db: an existing database gets its id from `wrangler d1 list`", { skip }, () => {
  const r = run(["site-db"], {
    create: `echo "A database with that name already exists" >&2; exit 1`,
    list: `printf '%s\\n' '[{"uuid":"aaaaaaaa-0000-0000-0000-000000000000","name":"other"},{"uuid":"${ID}","name":"site-db"}]'`,
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(binding(r.stdout.slice(r.stdout.indexOf("Add this"))).database_id, ID);
});

test("setup-db: falls back to a pointer when the id can't be found", { skip }, () => {
  const r = run(["site-db"], { create: `echo "A database with that name already exists" >&2; exit 1` });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(binding(r.stdout.slice(r.stdout.indexOf("Add this"))).database_id, "<run: npx wrangler d1 list>");
});

test("setup-db: a failed schema apply exits 1 with the error and no stack trace", { skip }, () => {
  const r = run(["site-db"], {
    create: `echo 'database_id = "${ID}"'`,
    execute: `echo "Authentication error [code: 10000]" >&2; exit 1`,
  });
  assert.equal(r.status, 1);
  assert.ok(r.stderr.includes("Authentication error") && r.stderr.includes("Could not apply the schema"));
  assert.ok(!r.stderr.includes("at "), "no stack trace");
  assert.ok(!r.stdout.includes("Done."));
});

test("setup-db: no name, or a name that looks like a flag, is refused before calling wrangler", { skip }, () => {
  for (const args of [[], ["--local"], ["-x"]]) {
    const r = run(args, { create: "exit 0" });
    assert.equal(r.status, 1, JSON.stringify(args));
    assert.deepEqual(r.calls, []);
  }
});
