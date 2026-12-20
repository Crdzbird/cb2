import { EXAMPLES } from "./examples.js";

const LIMIT_MS = 10_000;
const code = document.getElementById("code");
const output = document.getElementById("output");
let worker;
let timer;

function line(text, name = "") {
    output.append(Object.assign(document.createElement("div"), { textContent: text, className: name }));
    output.scrollTop = output.scrollHeight;
}

function stop() {
    clearTimeout(timer);
    worker?.terminate();
    worker = undefined;
}

function run() {
    stop();
    output.replaceChildren();
    worker = new Worker(new URL("./runner.js", import.meta.url), { type: "module" });
    timer = setTimeout(() => {
        stop();
        line("Stopped after ten seconds.", "bad");
    }, LIMIT_MS);
    const answers = {
        ready: () => {},
        print: (text) => line(text),
        error: (text) => {
            line(text, "bad");
            stop();
        },
        done: () => {
            line("Finished.", "done");
            stop();
        },
    };
    worker.addEventListener("message", ({ data }) => answers[data.kind](data.text));
    worker.addEventListener("error", () => answers.error("This browser could not start the worker."));
    worker.postMessage(code.value);
}

function choose(title) {
    code.value = EXAMPLES[title];
    document.querySelectorAll("#examples button").forEach((button) =>
        button.setAttribute("aria-pressed", String(button.textContent === title)));
    run();
}

for (const title of Object.keys(EXAMPLES)) {
    const button = Object.assign(document.createElement("button"), { type: "button", textContent: title });
    button.addEventListener("click", () => choose(title));
    document.getElementById("examples").append(button);
}
document.getElementById("run").addEventListener("click", run);
code.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || !(event.ctrlKey || event.metaKey)) return;
    event.preventDefault();
    run();
});
choose(Object.keys(EXAMPLES)[0]);
