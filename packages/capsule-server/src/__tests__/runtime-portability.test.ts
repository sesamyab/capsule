/**
 * The library (everything under src/ except the Node-only CLI and the tests)
 * runs on Node 20+, Cloudflare Workers and browsers: no `node:` imports, no
 * `require`, and `process` / `Buffer` only behind a `typeof` guard.
 */

import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const SRC = fileURLToPath(new URL("..", import.meta.url));

function sourceFiles(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) return name === "__tests__" ? [] : sourceFiles(path);
        return /\.(ts|js)$/.test(name) && !name.endsWith(".d.ts") ? [path] : [];
    });
}

/** Source lines with comments blanked out, so a mention in prose does not count. */
function codeLines(text: string): string[] {
    return text
        .replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\n]/g, " "))
        .split("\n")
        .map((line) => line.replace(/(^|[^:"'`])\/\/.*$/, "$1"));
}

function violations(text: string, name: string): string[] {
    const lines = codeLines(text);
    const found: string[] = [];
    lines.forEach((line, index) => {
        const at = `${name}:${index + 1}`;
        if (/from\s+["']node:|import\(\s*["']node:|\brequire\(/.test(line)) found.push(`${at} imports a Node module`);
        for (const global of ["process", "Buffer"]) {
            if (!new RegExp(`\\b${global}\\b`).test(line)) continue;
            const guard = new RegExp(`typeof ${global} !== "undefined"`);
            const guarded = lines.slice(Math.max(0, index - 2), index + 1).some((candidate) => guard.test(candidate));
            if (!guarded) found.push(`${at} uses ${global} without a typeof guard`);
        }
    });
    return found;
}

describe("runtime portability", () => {
    const files = sourceFiles(SRC).filter((path) => relative(SRC, path) !== "cli.ts");

    it("scans the library sources, vendored code included", () => {
        const names = files.map((path) => relative(SRC, path));
        expect(names).toContain("dca-publisher.ts");
        expect(names).toContain("web-crypto.ts");
        expect(names).toContain(join("vendor", "dca", "core-publisher", "Sealer.js"));
    });

    it("no Node-only module or unguarded Node global", () => {
        expect(files.flatMap((path) => violations(readFileSync(path, "utf8"), relative(SRC, path)))).toEqual([]);
    });

    it("the scan catches what it looks for", () => {
        expect(violations('import { readFileSync } from "node:fs";', "a.ts")).toEqual(["a.ts:1 imports a Node module"]);
        expect(violations('const fs = require("fs");', "a.ts")).toEqual(["a.ts:1 imports a Node module"]);
        expect(violations("const env = process.env.X;", "a.ts")).toEqual(["a.ts:1 uses process without a typeof guard"]);
        expect(violations("const b = Buffer.from(y);", "a.ts")).toEqual(["a.ts:1 uses Buffer without a typeof guard"]);
        expect(violations('if (typeof Buffer !== "undefined") {\n    return Buffer.from(y);\n}', "a.ts")).toEqual([]);
        expect(violations("// Buffer and process in a comment\n/* node:fs */", "a.ts")).toEqual([]);
    });
});
