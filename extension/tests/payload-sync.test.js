/* lib/payload.js must be an exact copy of the site file docs/js/payload.js. Run: node extension/tests/payload-sync.test.js */
const fs = require("fs"), path = require("path"), assert = require("assert");
const site = path.join(__dirname, "../../docs/js/payload.js"), ext = path.join(__dirname, "../lib/payload.js");
if (!fs.existsSync(site)) { console.log("site copy not present, skipped"); process.exit(0); }
assert.strictEqual(fs.readFileSync(ext, "utf8"), fs.readFileSync(site, "utf8"), "extension/lib/payload.js differs from docs/js/payload.js: run sh extension/package.sh");
require(ext); const P = globalThis.KPayload;
assert.strictEqual(P.analyze("Hello world").verdict, "No known signs");
assert.ok(!/\bsafe\b/i.test(P.analyze("Hello world").note.replace(/does not prove the content is safe/, "")), "must never say safe");
console.log("payload copy in sync and says no known signs, never safe");
