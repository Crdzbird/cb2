/** Checks out/: every link of every page leads to a file, and every fragment to an element. */
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "out");
const pages = readdirSync(OUT, { recursive: true }).filter((name) => name.endsWith(".html"));
const ids = new Map();
const idsOf = (file) => {
    if (!ids.has(file)) ids.set(file, new Set([...readFileSync(file, "utf8").matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
    return ids.get(file);
};
const problems = [];
let count = 0;
for (const page of pages) {
    const file = join(OUT, page);
    for (const [, link] of readFileSync(file, "utf8").matchAll(/\s(?:href|src)="([^"]+)"/g)) {
        if (/^(https?:|mailto:|data:)/.test(link)) continue;
        count += 1;
        const [path, hash] = link.split("#");
        let target = path ? resolve(dirname(file), path) : file;
        if (existsSync(target) && statSync(target).isDirectory()) target = join(target, "index.html");
        if (!target.startsWith(OUT) || !existsSync(target)) problems.push(`${page}: ${link} leads nowhere`);
        else if (hash && target.endsWith(".html") && !idsOf(target).has(decodeURIComponent(hash))) problems.push(`${page}: ${relative(OUT, target)} has no #${hash}`);
    }
}
problems.forEach((problem) => console.error(problem));
console.log(`${pages.length} pages, ${count} links, ${problems.length} problems`);
process.exitCode = problems.length ? 1 : 0;
