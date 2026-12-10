// Sesamy-owned declaration for a vendored DCA publisher entry (not upstream).
//
// The upstream files carry `// @ts-check`; this file declares only the surface
// we import, from the JSDoc in the .js beside it, so TypeScript stops here and
// the vendored JavaScript stays byte-identical to upstream. Members whose
// structure upstream leaves open are typed `unknown` rather than guessed.

export const MAX_POSITIONS_PER_WINDOW: number;
export const CHAIN_KEY_CONSTRUCTION: string;

/** core-shared/chainKeyConstruction.js ChainCoordinate */
export interface ChainCoordinate {
  t: string;
  windowStart: number;
  position: number;
  startT: string;
  terminalT: string;
}

export interface PeriodFamilyGenerationConfig {
  /** The independently provisioned 32-byte key-derivation secret, copied on the way in. */
  keyDerivationSecret: Uint8Array;
  /** The complete wire pair. */
  geometry: { chainsPerDay: number; periodMinutes: number };
  /** Retain derived keys for reuse; default true. Output bytes are the same either way. */
  cache?: boolean;
  /** Construction profile; default `dca-construction-chain-keys`. */
  construction?: string;
}

/** One immutable derivation generation. Sesamy uses only `periodKey` (canonical period keys). */
export interface PeriodFamilyGeneration {
  readonly geometry: Readonly<{ chainsPerDay: number; periodMinutes: number }>;
  readonly constructionProfile: unknown;
  coordinateFor(t: string): ChainCoordinate;
  /** The canonical period key at one coordinate. */
  periodKey(accessGroup: string, t: string): Promise<Uint8Array>;
  chainCapability(
    accessGroup: string,
    t: string
  ): Promise<{ t: string; windowStart: number; position: number; key: Uint8Array }>;
  expansion(
    accessGroup: string,
    t: string
  ): Promise<readonly Readonly<{ t: string; position: number; key: Uint8Array }>[]>;
}

export function periodFamilyGeneration(config: PeriodFamilyGenerationConfig): PeriodFamilyGeneration;
