// Registrable-domain (eTLD+1) resolution shared by the WebAuthn provider (webauthn.ts), the app
// (app.ts) and the offline recover tool (recover.ts), so all three agree on the namespace a file was
// encrypted under.
//
// Why this matters (security): the namespace / WebAuthn rp.id MUST be the deployment's *registrable
// domain*, not a public suffix. The old "last two labels" heuristic was wrong for multi-label public
// suffixes — e.g. app.example.co.uk -> "co.uk", app.example.github.io -> "github.io" — which would make
// the rp.id a namespace SHARED by unrelated owners, so a neighbouring sub-site could derive the same
// passkey identity. Browsers also reject an rp.id equal to a public suffix outright.
//
// The robust fix is an explicit per-deployment RP-ID (see resolveRpId / the <meta name="filekey-rp-id">
// tag). This module's registrableDomain() is the unconfigured fallback: it computes eTLD+1 using a
// curated (non-exhaustive) public-suffix set and REFUSES to return a bare public suffix.
import { validateCanonicalRpId, FileKeyError } from "../src/index.js";

// Multi-label public suffixes (eTLDs) under which a naive "last two labels" guess is wrong/dangerous.
// NOT the full Public Suffix List — just the common ones plus popular static-hosting platforms where
// each subdomain belongs to a different owner. The explicit RP-ID config is the real fix; this is a
// safety net so an unconfigured deployment on one of these fails loudly instead of sharing a namespace.
const MULTI_LABEL_PUBLIC_SUFFIXES = new Set<string>([
  // ccTLD registry suffixes
  "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "ac.uk", "gov.uk", "nhs.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
  "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
  "co.jp", "or.jp", "ne.jp", "go.jp", "ac.jp",
  "com.br", "net.br", "org.br", "gov.br",
  "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in",
  "com.cn", "net.cn", "org.cn", "gov.cn",
  "co.za", "org.za", "web.za",
  "com.mx", "com.ar", "com.tr", "com.sg", "com.hk", "com.tw", "com.my", "com.ua", "com.pl", "com.ru",
  "co.kr", "or.kr", "co.il", "co.id", "com.ph", "com.vn", "com.sa", "com.eg",
  // static-hosting platforms (each subdomain = a different owner)
  "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app",
  "firebaseapp.com", "herokuapp.com", "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com",
  "glitch.me", "surge.sh", "onrender.com", "fly.dev", "appspot.com", "ghost.io", "wordpress.com",
]);

function publicSuffixError(host: string): FileKeyError {
  return new FileKeyError(
    `cannot derive a safe RP-ID: "${host}" sits directly on a public suffix, which unrelated sites ` +
      `share. Pin this deployment's registrable domain with <meta name="filekey-rp-id" content="...">.`,
    "rpid_public_suffix",
  );
}

/**
 * The registrable domain (eTLD+1) for `host`, refusing to return a bare public suffix. `localhost`
 * passes through unchanged (dev). Throws FileKeyError("rpid_public_suffix") when the host sits directly
 * on a (known) public suffix and no registrable domain can be derived.
 */
export function registrableDomain(host: string): string {
  host = host.trim().toLowerCase().replace(/\.$/, "");
  if (host === "localhost") return host;
  const parts = host.split(".");
  if (parts.length <= 2) {
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(host)) throw publicSuffixError(host);
    return host; // single-label TLD apex, e.g. example.com / filekey.app
  }
  const lastTwo = parts.slice(-2).join(".");
  if (!MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) return lastTwo;
  // Last two labels are themselves a public suffix → the registrable domain needs one more label
  // (e.g. app.example.co.uk -> example.co.uk). Refuse if even that is a public suffix.
  const lastThree = parts.slice(-3).join(".");
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastThree)) throw publicSuffixError(host);
  return lastThree;
}

/**
 * Resolve the canonical RP-ID (namespace) for a deployment.
 *
 * When `configured` is given (e.g. from <meta name="filekey-rp-id">), it is the source of truth: it is
 * validated, and the current `host` must be that RP-ID or a subdomain of it (membership) — otherwise we
 * refuse rather than derive an identity for a namespace this page has no business serving. When it is
 * absent, fall back to {@link registrableDomain}.
 */
export function resolveRpId(host: string, configured?: string | null): string {
  host = host.trim().toLowerCase().replace(/\.$/, "");
  if (configured && configured.trim()) {
    const rp = configured.trim().toLowerCase().replace(/\.$/, "");
    validateCanonicalRpId(rp); // throws FileKeyError on a malformed RP-ID
    const member = host === rp || host.endsWith("." + rp) || host === "localhost";
    if (!member) {
      throw new FileKeyError(
        `host "${host}" is not the configured RP-ID "${rp}" nor a subdomain of it`,
        "rpid_host_mismatch",
      );
    }
    return rp;
  }
  return registrableDomain(host);
}
