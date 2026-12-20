#!/usr/bin/env python3
"""Draws the pictures of docs/OAUTH.md into docs/images: who sends what to whom."""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent.parent / "docs" / "images"
WIDTH, TOP, STEP = 820, 96, 62
JWT, CB2, PLAIN = "#ffd48a", "#a1ffcb", "#e7e7e7"

PICTURES = {
    "oauth-exchange": (
        "Way 1. The app signs in at the login provider and gets a JWT, swaps it at your server for a cb2 token, "
        "and calls the orders service with that.",
        ["The app", "Login provider", "Your server", "Orders service"],
        [
            (0, 1, "ana signs in", PLAIN),
            (1, 0, "JWT", JWT),
            (0, 2, "JWT, to swap for orders", JWT),
            (2, 0, "cb2 token for orders", CB2),
            (0, 3, "show my orders, with the cb2 token", CB2),
            (3, 0, "the orders of ana", PLAIN),
        ],
    ),
    "oauth-issue": (
        "Way 2. The app signs in at your login server, gets a cb2 token and calls the orders service, "
        "which asks your login server whether the token is good.",
        ["The app", "Your login server", "Orders service"],
        [
            (0, 1, "ben signs in", PLAIN),
            (1, 0, "cb2 token for orders", CB2),
            (0, 2, "show my orders, with the cb2 token", CB2),
            (2, 1, "is this token good?", CB2),
            (1, 2, "yes: ben may read", PLAIN),
            (2, 0, "the orders of ben", PLAIN),
        ],
    ),
    "oauth-hand-out": (
        "Way 3. The orders service swaps its cb2 token at your server for a JWT and calls the partner with that.",
        ["Orders service", "Your server", "The partner"],
        [
            (0, 1, "cb2 token, to swap", CB2),
            (1, 0, "JWT for the partner", JWT),
            (0, 2, "ship this, with the JWT", JWT),
            (2, 0, "done", PLAIN),
        ],
    ),
}


def draw(title: str, actors: list[str], steps: list[tuple[int, int, str, str]]) -> str:
    height = TOP + STEP * len(steps) + 14
    gap = WIDTH / len(actors)
    middle = [round(gap * (at + 0.5)) for at in range(len(actors))]
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" role="img" aria-label="{escape(title)}">',
        "<style>text{font-family:system-ui,sans-serif;font-size:16px;fill:#232323;text-anchor:middle}.a{font-weight:600}</style>",
        f'<rect width="{WIDTH}" height="{height}" fill="#fff"/>',
    ]
    for x, actor in zip(middle, actors):
        parts.append(f'<path d="M{x} 60V{height - 14}" stroke="#b9b9b9" stroke-width="2"/>')
        parts.append(f'<rect x="{x - 78}" y="16" width="156" height="44" fill="#232323"/>')
        parts.append(f'<text class="a" x="{x}" y="44" style="fill:#fff">{escape(actor)}</text>')
    for row, (start, end, label, colour) in enumerate(steps):
        y = TOP + row * STEP
        left, right = sorted((middle[start] + (6 if end > start else -6), middle[end] + (-6 if end > start else 6)))
        tip = (
            f"M{left} {y}H{right - 16}L{right} {y + 20}L{right - 16} {y + 40}H{left}Z"
            if end > start
            else f"M{right} {y}H{left + 16}L{left} {y + 20}L{left + 16} {y + 40}H{right}Z"
        )
        parts.append(f'<path d="{tip}" fill="{colour}"/>')
        parts.append(f'<text x="{(left + right) // 2}" y="{y + 26}">{escape(label)}</text>')
    return "\n".join([*parts, "</svg>\n"])


def main() -> None:
    OUT.mkdir(exist_ok=True)
    for name, picture in PICTURES.items():
        (OUT / f"{name}.svg").write_text(draw(*picture))


if __name__ == "__main__":
    main()
