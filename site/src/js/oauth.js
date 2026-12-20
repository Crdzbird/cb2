import { load } from "../lib/src/cb2.js";
import * as jose from "../lib/jose/index.js";
import * as oauth from "../lib/oauth/index.js";
import { actorsOf, REASONS, stories, WAYS } from "./oauth-story.js";

const byId = (id) => document.getElementById(id);
const make = (tag, name, text = "") => Object.assign(document.createElement(tag), { className: name, textContent: text });
let tell;
let way = document.querySelector("[name=way]:checked").value;
let actors = [];
let latest = 0;

function show(step, button) {
    document.querySelectorAll("#steps button").forEach((other) => other.setAttribute("aria-pressed", String(other === button)));
    const detail = byId("detail");
    detail.dataset.ok = String(!step.refused);
    byId("detail-who").textContent = `${actors[step.from]} to ${actors[step.to]}`;
    byId("detail-name").textContent = step.refused ? "Refused" : step.name;
    byId("detail-why").textContent = step.refused ? REASONS[step.refused] : step.why;
    const parts = [
        ["The reason, for your log", step.refused !== "inactive" && step.refused],
        ["The code", step.code],
        ["What is sent", step.text ?? step.token],
        [step.token ? "What is inside" : "What comes back", step.claims && JSON.stringify(step.claims, null, 2)],
    ].filter(([, text]) => text);
    byId("detail-parts").replaceChildren(...parts.flatMap(([name, text]) => [make("h4", "", name), make("pre", "", text)]));
}

/** A step is a bar from one column to another, and a button that shows what is in it. */
function bar(step) {
    const [left, right] = [Math.min(step.from, step.to), Math.max(step.from, step.to)];
    const button = make("button", `step ${step.to > step.from ? "there" : "back"} ${step.refused ? "bad" : step.kind ?? "plain"}`, step.name);
    button.type = "button";
    button.setAttribute("aria-label", `${actors[step.from]} to ${actors[step.to]}: ${step.name}`);
    button.dataset.left = left;
    button.dataset.span = right - left;
    button.addEventListener("click", () => show(step, button));
    const item = make("li", "");
    item.append(button);
    return item;
}

async function play(twist) {
    const turn = ++latest;
    const steps = await tell(way, twist);
    if (turn !== latest) return;
    const { twists } = WAYS[way];
    actors = actorsOf(way, twist);
    byId("stage").dataset.actors = actors.length;
    byId("actors").replaceChildren(...actors.map((name) => make("li", "", name)));
    byId("steps").replaceChildren(...steps.map(bar));
    byId("twists").replaceChildren(...Object.entries(twists).map(([key, name]) => {
        const button = make("button", "", name);
        button.type = "button";
        button.dataset.twist = key;
        button.setAttribute("aria-pressed", String(key === twist));
        button.addEventListener("click", () => play(key));
        return button;
    }));
    const bad = steps.findIndex((step) => step.refused);
    const chosen = bad >= 0 ? bad : steps.findIndex((step) => step.code);
    show(steps[chosen], byId("steps").children[chosen].firstChild);
}

document.querySelectorAll("[name=way]").forEach((input) => input.addEventListener("change", () => {
    way = input.value;
    play("none");
}));
try {
    tell = await stories({ cb2: await load(), oauth, jose });
    await play("none");
} catch {
    byId("detail-name").textContent = "This browser could not load the library";
    byId("detail-why").textContent = "It needs WebAssembly and the Web Crypto API. The examples to run on your own computer are in the documentation.";
}
