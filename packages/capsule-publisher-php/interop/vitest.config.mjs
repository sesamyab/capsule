// The PHP <-> JS round trip, run with @sesamy/capsule's vitest and jsdom:
//   pnpm --filter @sesamy/capsule exec vitest run --config ../capsule-publisher-php/interop/vitest.config.mjs
import { fileURLToPath } from "node:url";

export default {
    root: fileURLToPath(new URL(".", import.meta.url)),
    test: {
        environment: "jsdom",
        globals: true,
        include: ["*.test.ts"],
        setupFiles: [fileURLToPath(new URL("../../capsule-client/src/__tests__/setup.ts", import.meta.url))],
        testTimeout: 30000,
    },
};
