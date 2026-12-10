// Sesamy-owned declaration for a vendored DCA publisher entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

/** The base publisher's view of one generation: period-key derivation and nothing else. */
export function periodKeySupplyFor(generation: {
  periodKey: (accessGroup: string, t: string) => Promise<Uint8Array>;
}): { derive: (accessGroup: string, t: string) => Promise<Uint8Array> };
