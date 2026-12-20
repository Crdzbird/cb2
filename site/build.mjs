/**
 * Builds the site into out/: the front page, the code sandbox, the
 * documentation made from the Markdown files of the repository, the
 * JavaScript packages the sandboxes run, and the playground of web/.
 */
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import hljs from "highlight.js";
import { Marked } from "marked";
import { ADDRESS, GROUPS, PAGES, RELEASED, REPOSITORY } from "./pages.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const OUT = join(HERE, "out");
const VERSION = readFileSync(join(ROOT, "VERSION"), "utf8").trim();

const CSP = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'">`;

const escape = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const plain = (html) => html.replace(/<[^>]+>/g, "").replace(/&quot;/g, "\"").replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

/** The anchor GitHub gives a heading, so that links written for it work here. */
function anchors() {
    const seen = new Map();
    return (text) => {
        const base = text.trim().toLowerCase().replace(/[^\p{L}\p{N}\p{M}\p{Pc} -]/gu, "").replace(/ /g, "-");
        const count = seen.get(base) ?? 0;
        seen.set(base, count + 1);
        return count ? `${base}-${count}` : base;
    };
}

function template(name, values) {
    const text = readFileSync(join(HERE, "src", name), "utf8");
    return text.replace(/\{\{(\w+)\}\}/g, (_, key) => {
        if (!(key in values)) throw new Error(`${name} asks for ${key}`);
        return values[key];
    });
}

const brace = `<svg viewBox="0 0 280 800" aria-hidden="true"><path d="M240 60H210Q140 60 140 130V330Q140 400 50 400Q140 400 140 470V670Q140 740 210 740H240"/></svg>`;

function header(base, current) {
    const link = (href, name, key, kind = "") =>
        `<a href="${href}"${kind ? ` class="${kind}"` : ""}${key === current ? " aria-current=\"page\"" : ""}>${name}</a>`;
    return `<header class="top"><div class="wrap"><a class="mark" href="${base || "./"}" aria-label="cb2, the front page">${brace}cb2</a>
<nav aria-label="Main">${link(`${base}sandbox.html`, "Sandbox", "sandbox")}${link(`${base}oauth.html`, "OAuth", "oauth", "wide")}${link(`${base}docs/guide.html`, "Documentation", "docs")}${link(`${base}index.html#languages`, "Languages", "", "wide")}${link(REPOSITORY, "GitHub", "")}</nav></div></header>`;
}

function footer(base) {
    const list = (title, links) =>
        `<div><h2>${title}</h2><ul>${links.map(([name, href]) => `<li><a href="${href}">${name}</a></li>`).join("")}</ul></div>`;
    const doc = (slug) => `${base}docs/${slug}.html`;
    return `<footer class="foot"><div class="wrap">
<div class="foot-mark" aria-hidden="true"><span>c</span><span>b</span><span>2</span><span>}</span></div>
<div class="foot-cols">
${list("Try it", [["Sandbox", `${base}index.html#sandbox`], ["Write code", `${base}sandbox.html`], ["OAuth step by step", `${base}oauth.html`], ["Playground", `${base}playground/`]])}
${list("Learn", [["Guide", doc("guide")], ["Moving from JWT", doc("from-jwt")], ["OAuth and JWT", doc("oauth")], ["Security", doc("security")], ["Specification", doc("spec")]])}
${list("Use", GROUPS[1].pages.slice(0, 6).map((p) => [p.title, doc(p.slug)]))}
${list("Take part", [["Source code", REPOSITORY], ["Report a problem", `${REPOSITORY}/issues`], ["What changed", doc("changelog")], ["Licence", `${REPOSITORY}/blob/main/LICENSE`]])}
</div>
<p class="foot-end">cb2 ${VERSION}. Open source under the MIT licence. This site keeps nothing about you and loads nothing from anyone else.</p>
</div></footer>`;
}

/** Where a link in a Markdown file leads on the site: another page, or the file on GitHub. */
function destination(href, file) {
    if (href.startsWith("#")) return href;
    if (href.startsWith(ADDRESS)) return href.replace(ADDRESS, "../");
    const inside = href.match(/^https:\/\/github\.com\/Crdzbird\/cb2(?:\/(?:blob|tree)\/main\/([^#]+)|(?=#readme))(#.*)?$/);
    if (/^(https?|mailto):/.test(href) && !inside) return href;
    const [path, hash = ""] = inside ? [inside[1] ?? "README.md", inside[2] === "#readme" ? "" : inside[2]?.slice(1)] : href.split("#");
    const target = posix.normalize(inside ? path : posix.join(posix.dirname(file), path)).replace(/\/$/, "");
    const page = PAGES.find((p) => p.file === target || p.file === `${target}/README.md`);
    if (page) return `${page.slug}.html${hash && `#${hash}`}`;
    const kind = /\.[a-z]+$|LICENSE|VERSION/.test(target) ? "blob" : "tree";
    return `${REPOSITORY}/${kind}/main/${target}${hash && `#${hash}`}`;
}

function render(page) {
    const anchor = anchors();
    const contents = [];
    const marked = new Marked({
        gfm: true,
        renderer: {
            heading({ tokens, depth }) {
                const html = this.parser.parseInline(tokens);
                const id = anchor(plain(html));
                if (depth === 2) contents.push(`<li><a href="#${id}">${html.replace(/<\/?a[^>]*>/g, "")}</a></li>`);
                return `<h${depth} id="${id}">${html}</h${depth}>\n`;
            },
            link({ href, tokens }) {
                return `<a href="${escape(destination(href, page.file))}">${this.parser.parseInline(tokens)}</a>`;
            },
            image({ href, text }) {
                const name = posix.basename(href);
                mkdirSync(join(OUT, "docs/images"), { recursive: true });
                cpSync(join(ROOT, posix.dirname(page.file), href), join(OUT, "docs/images", name));
                return `<img src="images/${escape(name)}" alt="${escape(text)}">`;
            },
            code({ text, lang }) {
                const known = lang && hljs.getLanguage(lang);
                const html = known ? hljs.highlight(text, { language: lang }).value : escape(text);
                return `<div class="code"><pre tabindex="0"><code>${html}</code></pre></div>\n`;
            },
            table(token) {
                const cell = (c, tag) => `<${tag}${c.align ? ` align="${c.align}"` : ""}>${this.parser.parseInline(c.tokens)}</${tag}>`;
                const row = (cells, tag) => `<tr>${cells.map((c) => cell(c, tag)).join("")}</tr>`;
                return `<div class="table"><table><thead>${row(token.header, "th")}</thead><tbody>${token.rows.map((r) => row(r, "td")).join("")}</tbody></table></div>\n`;
            },
            html() {
                throw new Error(`${page.file} has HTML in it`);
            },
        },
    });
    const content = marked.parse(readFileSync(join(ROOT, page.file), "utf8"));
    const first = plain(content.match(/<p>([\s\S]*?)<\/p>/)?.[1] ?? page.title).replace(/\s+/g, " ");
    return { content, contents: `<ul>${contents.join("")}</ul>`, description: escape(first.slice(0, 155)) };
}

function menu(current) {
    return GROUPS.map((group) => `<h2>${group.title}</h2><ul>${group.pages.map((p) =>
        `<li><a href="${p.slug}.html"${p === current ? " aria-current=\"page\"" : ""}>${p.title}</a></li>`).join("")}</ul>`).join("");
}

function languages() {
    const rows = GROUPS[1].pages.map((p) =>
        `<li data-reveal><a href="docs/${p.slug}.html"><span>${p.title}</span><code>${escape(p.install)}</code><span>${p.runs}</span></a></li>`);
    rows.push(`<li data-reveal><a href="docs/overview.html#install"><span>C++</span><code>#include &lt;cb2/cb2.hpp&gt;</code><span>Headers for C++20</span></a></li>`);
    return rows.join("");
}

const STARTS = [
    ["JavaScript", "js", "js", "Quick start in Node"],
    ["Python", "python", "python", "Quick start"],
    ["Java", "java", "java", "Quick start in Java"],
    ["Kotlin", "java", "kotlin", "Quick start in Kotlin"],
    ["C#", "dotnet", "csharp", "Use"],
    ["Go", "go", "go", "Quick start"],
    ["Rust", "rust", "rust", "Quick start"],
    ["PHP", "php", "php", "Quick start"],
    ["Swift", "swift", "swift", "Quick start"],
    ["Dart", "dart", "dart", "Quick start"],
    ["C", "c", "c", "Quick start"],
    ["C++", "..", "cpp", "Quick start"],
];

/** The first program under a heading of a README, which is the one its tests or examples run. */
function program(folder, language, heading) {
    const tokens = new Marked().lexer(readFileSync(join(ROOT, "bindings", folder, "README.md"), "utf8"));
    const at = tokens.findIndex((t) => t.type === "heading" && t.text === heading);
    const code = at < 0 ? undefined : tokens.slice(at).find((t) => t.type === "code");
    if (!code) throw new Error(`${folder}/README.md has no program under "${heading}"`);
    return hljs.highlight(code.text, { language }).value;
}

const startNames = STARTS.map(([name], i) =>
    `<button type="button" role="tab" id="tab-${i}" aria-controls="start-${i}" aria-selected="${i === 0}"${i ? " tabindex=\"-1\"" : ""}>${name}</button>`).join("");
const starts = STARTS.map(([, folder, language, heading], i) =>
    `<pre role="tabpanel" id="start-${i}" aria-labelledby="tab-${i}" tabindex="0"${i ? " hidden" : ""}><code>${program(folder, language, heading)}</code></pre>`).join("\n");

const STATUS = RELEASED
    ? `The current version is ${VERSION}.`
    : `Version ${VERSION} is nearly ready and is not on the package registries yet, so these commands do not work today. Until then, each page says how to build the package from the source code.`;

rmSync(OUT, { recursive: true, force: true });
mkdirSync(join(OUT, "docs"), { recursive: true });
mkdirSync(join(OUT, "fonts"));
for (const folder of ["css", "js"]) cpSync(join(HERE, "src", folder), join(OUT, folder), { recursive: true });
cpSync(join(HERE, "src/icon.svg"), join(OUT, "icon.svg"));
const font = join(HERE, "node_modules/@fontsource-variable/hanken-grotesk");
cpSync(join(font, "files/hanken-grotesk-latin-wght-normal.woff2"), join(OUT, "fonts/hanken-grotesk-latin-wght-normal.woff2"));
cpSync(join(font, "LICENSE"), join(OUT, "fonts/LICENSE.txt"));
for (const folder of ["src", "dist"]) cpSync(join(ROOT, "bindings/js", folder), join(OUT, "lib", folder), { recursive: true });
cpSync(join(HERE, "node_modules/jose/dist/webapi"), join(OUT, "lib/jose"), { recursive: true });
cpSync(join(HERE, "node_modules/jose/LICENSE.md"), join(OUT, "lib/jose/LICENSE.md"));
mkdirSync(join(OUT, "lib/oauth"), { recursive: true });
for (const name of readdirSync(join(ROOT, "oauth/js/src"))) {
    const source = readFileSync(join(ROOT, "oauth/js/src", name), "utf8");
    writeFileSync(join(OUT, "lib/oauth", name), source.replace(/from "jose"/g, "from \"../jose/index.js\""));
}
for (const item of ["index.html", "style.css", "app.js", "load.js", "demo", "dist"])
    cpSync(join(ROOT, "web", item), join(OUT, "playground", item), { recursive: true });

const shared = { csp: CSP };
writeFileSync(join(OUT, "index.html"), template("index.html", { ...shared, header: header("", "home"), footer: footer(""), languages: languages(), startNames, starts, status: STATUS }));
writeFileSync(join(OUT, "sandbox.html"), template("sandbox.html", { ...shared, header: header("", "sandbox"), footer: footer("") }));
writeFileSync(join(OUT, "oauth.html"), template("oauth.html", { ...shared, header: header("", "oauth"), footer: footer("") }));
for (const page of PAGES) {
    writeFileSync(join(OUT, "docs", `${page.slug}.html`), template("doc.html", {
        ...shared,
        ...render(page),
        title: page.title,
        slug: page.slug,
        source: `${REPOSITORY}/blob/main/${page.file}`,
        header: header("../", "docs"),
        footer: footer("../"),
        menu: menu(page),
    }));
}
writeFileSync(join(OUT, "sitemap.xml"), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${
    ["", "sandbox.html", "oauth.html", "playground/", ...PAGES.map((p) => `docs/${p.slug}.html`)].map((p) => `<url><loc>${ADDRESS}${p}</loc></url>`).join("\n")}\n</urlset>\n`);
console.log(`site/out: ${PAGES.length + 4} pages`);
