const menu = document.querySelector(".menu");
const narrow = matchMedia("(max-width: 60em)");
const fit = () => {
    menu.open = !narrow.matches;
};
narrow.addEventListener("change", fit);
fit();

for (const block of document.querySelectorAll(".prose pre")) {
    const button = Object.assign(document.createElement("button"), { type: "button", className: "copy", textContent: "Copy" });
    button.addEventListener("click", async () => {
        await navigator.clipboard.writeText(block.querySelector("code").textContent);
        button.textContent = "Copied";
        setTimeout(() => {
            button.textContent = "Copy";
        }, 1600);
    });
    block.parentElement.append(button);
}
