// Sesamy-owned declaration for a vendored DCA client entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

/** Reads the one `dca-data` carrier (and optional `dca-sealed-content`) under a root. */
export class MarkupDeliveryReader {
  /** Throws a DcaError `bad_page` when the root carries no, or more than one, `dca-data` block. */
  constructor(root: { querySelectorAll(selector: string): unknown });
  /** The parsed, unauthenticated dca-data. */
  readonly dcaData: unknown;
  readonly publisherOrigin: string;
  extract(contentName: string): string | null;
}
