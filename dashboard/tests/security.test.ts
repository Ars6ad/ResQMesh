import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else if (/\.(ts|tsx|js|jsx|html)$/.test(entry.name)) out.push(full);
  }
  return out;
}

function stripComments(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1");
}

describe("Dashboard static security hygiene", () => {
  it("contains zero hardcoded synthetic private keys or unsafe DOM sinks in src/", () => {
    const files = walkFiles(SRC_DIR);
    expect(files.length).toBeGreaterThan(5);

    const codeOnlyPatterns: Array<[string, RegExp]> = [
      ["dangerouslySetInnerHTML", /dangerouslySetInnerHTML/],
      ["innerHTML assignment", /\.innerHTML\s*=/],
      ["outerHTML assignment", /\.outerHTML\s*=/],
      ["document.write", /document\.write\s*\(/],
      ["eval()", /\beval\s*\(/],
      ["localStorage persistence", /\blocalStorage\b/],
      ["sessionStorage persistence", /\bsessionStorage\b/],
      ["indexedDB persistence", /\bindexedDB\b/],
    ];

    const fullTextSecretPatterns: Array<[string, RegExp]> = [
      ["hardcoded vector root seed", /1111111111111111111111111111111111111111111111111111111111111111/],
      ["hardcoded vector sign seed", /2222222222222222222222222222222222222222222222222222222222222222/],
      ["hardcoded vector enc priv", /3333333333333333333333333333333333333333333333333333333333333333/],
      ["hardcoded vector device seed", /4444444444444444444444444444444444444444444444444444444444444444/],
      ["hardcoded practice sign seed", /5555555555555555555555555555555555555555555555555555555555555555/],
    ];

    for (const file of files) {
      const raw = fs.readFileSync(file, "utf-8");
      const code = stripComments(raw);
      const rel = path.relative(SRC_DIR, file);
      for (const [label, regex] of codeOnlyPatterns) {
        expect(regex.test(code), `${label} found in ${rel}`).toBe(false);
      }
      for (const [label, regex] of fullTextSecretPatterns) {
        expect(regex.test(raw), `${label} found in ${rel}`).toBe(false);
      }
    }
  });
});
