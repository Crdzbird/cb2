/** Shows each [data-reveal] element once, when it enters the screen. */
export function revealOnScroll() {
    const targets = document.querySelectorAll("[data-reveal]");
    const observer = new IntersectionObserver((entries) => {
        for (const entry of entries.filter((e) => e.isIntersecting)) {
            entry.target.classList.add("is-in");
            observer.unobserve(entry.target);
        }
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.05 });
    targets.forEach((target) => observer.observe(target));
}
