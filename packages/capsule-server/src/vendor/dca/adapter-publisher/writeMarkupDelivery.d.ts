// Sesamy-owned declaration for a vendored DCA publisher entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

import type { Render } from '../integration-publisher/createPublisher.js';

/** The `.dca-data` and `.dca-sealed-content` script elements for one render. */
export function writeMarkupDelivery(render: Pick<Render, 'dcaData' | 'sealedContent'>): string;

/** One inert JSON script element with the given class token. */
export function inertJsonScript(className: string, value: unknown): string;
