/**
 * Runs one program of the code sandbox in a worker of its own. Messages out:
 * { kind: "ready" | "print" | "error" | "done", text }.
 */
import { load } from "../lib/src/cb2.js";

const AsyncFunction = (async () => {}).constructor;

function text(value) {
    if (typeof value === "string") return value;
    if (value instanceof Uint8Array) return `${value.length} bytes: ${[...value].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
    return JSON.stringify(value, null, 2) ?? String(value);
}

const say = (kind, message = "") => postMessage({ kind, text: message });

addEventListener("message", async ({ data }) => {
    try {
        await new AsyncFunction("cb2", "print", `"use strict";\n${data}`)(await cb2, (...values) => say("print", values.map(text).join(" ")));
        say("done");
    } catch (error) {
        say("error", error?.constructor?.name === "Cb2Error" ? `cb2 refused: ${error.name}` : `${error?.name ?? "Error"}: ${error?.message ?? error}`);
    }
});

const cb2 = load();
cb2.then(() => say("ready"), (error) => say("error", `The library could not start: ${error.message ?? error}`));
