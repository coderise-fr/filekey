// Build guard for the main app's Content-Security-Policy. The CSP in vercel.json allows index.html's
// inline <script> by its sha256 hash (not 'unsafe-inline'). That hash is maintained by hand in
// vercel.json, so if the inline script ever changes without the hash being updated, the browser would
// silently BLOCK the script in production. Vercel reads vercel.json BEFORE running the build, so we
// can't auto-rewrite it here — instead this fails the build loudly on any drift, turning a silent
// runtime breakage into a caught-at-build error. Wired into `build:web`; run alone via `bun run web/check-csp.ts`.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const webDir = dirname(fileURLToPath(import.meta.url));
const root = join(webDir, "..");

function die(msg: string): never {
  console.error(`\n[check-csp] ${msg}\n`);
  process.exit(1);
}

// 1) Every inline <script> in index.html (those WITHOUT a src attribute), with its expected CSP hash.
const html = readFileSync(join(webDir, "index.html"), "utf8");
const inlineRe = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi;
const expected = new Set<string>();
for (let m: RegExpExecArray | null; (m = inlineRe.exec(html)); ) {
  expected.add("sha256-" + createHash("sha256").update(m[1]!).digest("base64"));
}

// 2) The script-src hashes the deployed CSP actually allows (the one CSP block that pins scripts).
const vercel = JSON.parse(readFileSync(join(root, "vercel.json"), "utf8")) as {
  headers?: { headers?: { key: string; value: string }[] }[];
};
const cspValues = (vercel.headers ?? [])
  .flatMap((b) => b.headers ?? [])
  .filter((h) => h.key === "Content-Security-Policy" && /script-src/.test(h.value))
  .map((h) => h.value);
if (cspValues.length !== 1) {
  die(`expected exactly one Content-Security-Policy with a script-src in vercel.json, found ${cspValues.length}`);
}
const scriptSrc = cspValues[0]!.match(/script-src([^;]*)/)?.[1] ?? "";
const allowed = new Set([...scriptSrc.matchAll(/'(sha256-[A-Za-z0-9+/=]+)'/g)].map((x) => x[1]!));

// 3) Reconcile. Every inline script must be allowed, and there must be no stale hashes left behind.
const missing = [...expected].filter((h) => !allowed.has(h));
const stale = [...allowed].filter((h) => !expected.has(h));
if (missing.length || stale.length) {
  const lines = ["vercel.json script-src is out of sync with index.html's inline <script>(s)."];
  if (missing.length) lines.push(`  Missing (add to script-src): ${missing.map((h) => `'${h}'`).join(" ")}`);
  if (stale.length) lines.push(`  Stale (remove from script-src): ${stale.map((h) => `'${h}'`).join(" ")}`);
  lines.push(`  Expected exactly: ${[...expected].map((h) => `'${h}'`).join(" ")}`);
  die(lines.join("\n"));
}

console.log(`[check-csp] OK — ${expected.size} inline script hash(es) match vercel.json script-src.`);
