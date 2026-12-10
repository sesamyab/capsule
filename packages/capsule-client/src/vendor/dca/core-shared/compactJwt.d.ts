// Sesamy-owned declaration for a vendored DCA client entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

/** Decodes (does not verify) a compact JWS. Throws a DcaError `bad_jwt` on a malformed token. */
export function decodeCompactJwt(token: unknown): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  parts: [string, string, string];
};
