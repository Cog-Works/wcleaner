#!/usr/bin/env python3
"""Draw the Sunrise halftone artwork used by the website.

    python design/sunrise.py            # every picture
    python design/sunrise.py hero dark  # one picture

Needs numpy and Pillow 11.3 or newer (for AVIF). Files go to website/assets/.
All measurements are in CSS pixels; pictures are saved at twice that size.
"""

from pathlib import Path
import sys

import numpy as np
from PIL import Image

OUT = Path(__file__).resolve().parents[1] / "website" / "assets"
SCALE = 2
DOT = 4  # distance between dots
SAMPLES = 3  # antialiasing samples per pixel, in each direction

# name: width, height, top of the sun, radius of the sun, length of the glow
SIZES = {
    "hero": (1536, 960, 656, 896, 173),
    "hero-wide": (2560, 960, 656, 896, 173),
    "hero-phone": (768, 820, 590, 430, 150),
    "end": (2560, 680, 170, 896, 95),
    "end-phone": (768, 600, 104, 430, 75),
}


def rgb(value):
    return np.array([int(value[i : i + 2], 16) for i in (0, 2, 4)], np.float32)


# background, middle of the glow, outer glow, horizon, strength of the grid
THEMES = {
    "dark": (rgb("101115"), rgb("F2662C"), rgb("B8390C"), rgb("FFA26E"), 0.16),
    "light": (rgb("F5F7FA"), rgb("FF8450"), rgb("FFB48C"), rgb("FF8450"), 0.20),
}
GRID = rgb("8A90A8")


def smoothstep(start, end, value):
    t = np.clip((value - start) / (end - start), 0, 1)
    return t * t * (3 - 2 * t)


def dot_order():
    """Rank every sample in one dot cell, from the centre of the dot outwards."""
    n = DOT * SCALE * SAMPLES
    angle = (np.arange(n) + 0.5) / n * 2 * np.pi
    u, v = np.meshgrid(angle, angle)
    spot = (2 + np.cos(u) + np.cos(v)).round(5)
    _, inverse, count = np.unique(spot, return_inverse=True, return_counts=True)
    rank = (np.cumsum(count) - count / 2) / n**2
    return rank[inverse].reshape(n, n).astype(np.float32)


def screen(tone, order):
    """Turn a 0 to 1 tone into dots whose size follows the tone."""
    height, width = tone.shape
    cell = DOT * SCALE
    hits = np.zeros((height, width), np.uint8)
    for i in range(SAMPLES):
        for j in range(SAMPLES):
            tile = order[i::SAMPLES, j::SAMPLES]
            hits += tone > np.tile(tile, (height // cell, width // cell))
    return (hits / np.float32(SAMPLES**2))[..., None]


def draw(name, theme):
    width, height, top, radius, glow = SIZES[name]
    background, middle, outer, horizon, grid = THEMES[theme]
    size = radius / 896
    x = ((np.arange(width * SCALE, dtype=np.float32) + 0.5) / SCALE - width / 2)[None]
    y = ((np.arange(height * SCALE, dtype=np.float32) + 0.5) / SCALE)[:, None]
    distance = np.hypot(x, y - (top + radius))

    above = np.exp(-np.clip(distance - radius, 0, None) / glow) * 0.93
    below = np.exp(-np.clip(radius - distance, 0, None) / (38 * max(size, 0.7))) * 0.6
    tone = np.where(distance >= radius, above, below)
    tone *= 1 - 0.55 * smoothstep(320 * size, 832 * size, np.abs(x))
    if name.startswith("end"):
        tone *= smoothstep(0, 90, y)

    order = dot_order()
    faint = screen(np.full(tone.shape, 0.10, np.float32), order) * grid
    image = background + (GRID - background) * faint

    to_middle = np.clip((distance - radius + 6) / (190 * size), 0, 1)[..., None]
    to_outer = np.clip((distance - radius) / (glow * 2.2), 0, 1)[..., None]
    ink = horizon * (1 - to_middle) + middle * to_middle
    ink = ink * (1 - to_outer) + outer * to_outer
    image += (ink - image) * screen(tone, order)

    path = OUT / f"sunrise-{name}-{theme}.avif"
    pixels = np.clip(image + 0.5, 0, 255).astype("uint8")
    Image.fromarray(pixels).save(path, quality=70, subsampling="4:4:4", speed=4)
    print(f"{path.name}: {path.stat().st_size // 1024} KB")


if __name__ == "__main__":
    if len(sys.argv) not in (1, 3):
        sys.exit(__doc__)
    names = [sys.argv[1]] if len(sys.argv) == 3 else SIZES
    themes = [sys.argv[2]] if len(sys.argv) == 3 else THEMES
    for picture in names:
        for mode in themes:
            draw(picture, mode)
