// Filename hardening shared by the app (app.ts) and the offline recover tool (recover.ts), so both
// neutralize a hostile filename the same way. A .filekey file's stored filename is chosen by whoever
// encrypted it — for a shared/received file that is the SENDER, i.e. an untrusted party — so at
// decryption it must not be able to (a) disguise its extension on screen or (b) land on disk under a
// dangerous name.

// Deceptive invisible characters with no legitimate place in a *displayed* filename:
//   - bidi overrides / embeddings / isolates (U+202A-202E, U+2066-2069): reorder text so a name like
//     "photo<RLO>gpj.exe" renders as "photo.jpg" while the bytes on disk stay ".exe" — the classic
//     right-to-left-override extension spoof.
//   - zero-width / invisible formatters: ZWSP (U+200B), WORD JOINER (U+2060), ZWNBSP/BOM (U+FEFF),
//     SOFT HYPHEN (U+00AD). These pad or split an extension invisibly.
// Deliberately NOT stripped: U+200E/200F (LRM/RLM), which legitimate RTL filenames rely on, and
// U+200C/200D (ZWNJ/ZWJ), which are load-bearing in emoji sequences (e.g. family emoji) and in
// Arabic/Persian/Indic text — removing them would silently corrupt real, benign names.
const DECEPTIVE_CHARS = /[\u202a-\u202e\u2066-\u2069\u200b\u2060\ufeff\u00ad]/g;

/** Remove deceptive bidi/invisible characters. Use for display; pair with {@link safeSaveName} for saving. */
export function stripDeceptiveChars(name: string): string {
  return name.replace(DECEPTIVE_CHARS, "");
}

// Windows reserved device names (case-insensitive), bare or with any extension: CON, PRN, AUX, NUL,
// COM1-9, LPT1-9. Saving a file under one of these can fail or hit the device instead of a file.
const WIN_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

/**
 * Turn an untrusted filename into one safe to hand to a download link / native save picker:
 *   - deceptive chars removed (see {@link stripDeceptiveChars}),
 *   - path separators (/ \) and C0 control bytes stripped (no traversal, no control injection),
 *   - trailing dots and spaces removed — Windows silently drops them, which can re-expose a hidden
 *     extension (e.g. "invoice.pdf.exe ." saving as "invoice.pdf.exe"),
 *   - Windows reserved device names defused with a leading underscore,
 *   - length-capped, with a non-empty fallback.
 */
export function safeSaveName(name: string, fallback = "filekey-output"): string {
  let s = stripDeceptiveChars(name)
    .replace(/[/\\]/g, "_")
    .replace(/[\x00-\x1f]/g, "")
    .replace(/[ .]+$/g, "")
    .trim();
  if (WIN_RESERVED.test(s)) s = "_" + s;
  s = s.slice(0, 200).replace(/[ .]+$/g, ""); // re-trim in case the 200-char cap landed on a dot/space
  return s || fallback;
}

