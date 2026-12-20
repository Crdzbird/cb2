import { load } from "../lib/src/cb2.js";
import { Bench } from "./bench.js";
import { revealOnScroll } from "./reveal.js";

const MICROSECONDS_PER_REQUEST = 1.74;
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const $ = (id) => document.getElementById(id);

/** Types the token into the hero, the parts coloured like in the sandbox. */
function typeToken(token) {
    const box = $("hero-token");
    const header = document.createElement("b");
    header.textContent = token.slice(0, 10);
    const rest = document.createTextNode("");
    box.replaceChildren(header, rest);
    let shown = calm ? token.length : 0;
    const step = () => {
        shown += 9;
        rest.data = token.slice(10, 10 + shown);
        if (shown < token.length) requestAnimationFrame(step);
    };
    step();
}

function hero(cb2) {
    const end = new Date(Date.now() + 3600_000);
    const key = cb2.LocalKey.generate().clearKeyId();
    $("hero-exp").textContent = `today at ${end.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
    const token = cb2.Token.seal(key, { iss: "https://issuer.example", sub: "user-1", aud: "api", exp: end.toISOString() });
    $("hero-note").textContent = "Sealed, all of that becomes this one line. Your browser made it just now.";
    typeToken(token);
}

function quantum() {
    const lever = $("lever");
    const show = () => {
        $("quantum").dataset.broken = String(lever.checked);
        $("quantum-title").textContent = lever.checked ? "Then, cb2 still holds" : "Today, one signature holds";
        $("quantum-text").textContent = lever.checked
            ? "Anyone could now forge a token signed with Ed25519 alone. A cb2 token carries a second signature, ML-DSA-65, and is refused unless both are right."
            : "Most tokens are signed with Ed25519, ECDSA or RSA. No one can forge those today. A large enough quantum computer could.";
    };
    lever.addEventListener("change", show);
    show();
}

function workload() {
    const rate = $("rate");
    const show = () => {
        const requests = Number((10 ** (rate.value / 10)).toPrecision(2));
        const percent = (requests * MICROSECONDS_PER_REQUEST) / 1e4;
        $("rate-value").textContent = Math.round(requests).toLocaleString("en");
        $("cores").textContent = percent < 0.01 ? percent.toFixed(4) : percent < 10 ? percent.toFixed(2) : percent.toFixed(1);
    };
    rate.addEventListener("input", show);
    show();
}

function starts() {
    const tabs = [...document.querySelectorAll("[role=tab]")];
    const choose = (chosen) => tabs.forEach((tab) => {
        const selected = tab === chosen;
        tab.setAttribute("aria-selected", String(selected));
        tab.tabIndex = selected ? 0 : -1;
        $(tab.getAttribute("aria-controls")).hidden = !selected;
    });
    tabs.forEach((tab, at) => {
        tab.addEventListener("click", () => choose(tab));
        tab.addEventListener("keydown", (event) => {
            const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
            if (!step) return;
            const next = tabs[(at + step + tabs.length) % tabs.length];
            choose(next);
            next.focus();
        });
    });
}

revealOnScroll();
starts();
quantum();
workload();
try {
    const cb2 = await load();
    hero(cb2);
    new Bench(cb2, $("tool"));
} catch (error) {
    $("token").textContent = "The library could not start in this browser. It needs WebAssembly with exceptions: Safari 15.4, Chrome 95 or Firefox 100, or newer.";
    $("why").textContent = String(error.message ?? error);
}
