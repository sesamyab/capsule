// Sesamy-owned declaration for a vendored DCA client entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

/** adapter-client/PeriodKeyCache.js CacheStorage: localStorage and IndexedDB are the shapes it was cut for. */
export interface CacheStorage {
  get(key: string): string | undefined | Promise<string | undefined>;
  set(key: string, value: string): void | Promise<void>;
  keys(): string[] | Promise<string[]>;
  remove(key: string): void | Promise<void>;
}

/** The client's period-key cache; with no storage it is an in-memory Map. */
export class PeriodKeyCache {
  constructor(config?: { storage?: CacheStorage; namespace?: string; maxEntries?: number });
  /** Everything held; reads the whole store, refusing one it cannot parse (DcaError `bad_storage`). */
  entries(): Promise<unknown[]>;
  /** Retire memory, then erase this cache's storage namespace. */
  clearReaderContext(): Promise<void>;
}
