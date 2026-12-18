"""Render a session recorded by record.py as an animated terminal GIF.

usage: python docs/demo/render.py CAST.json OUT.gif TITLE

Needs Pillow and a monospace TTF (DejaVu Sans Mono, Consolas or Cascadia Mono).
"""

import json
import os
import sys
import textwrap

from PIL import Image, ImageDraw, ImageFont

COLS, ROWS = 96, 24
FONT_SIZE, PAD, BAR = 15, 14, 30
BG, BAR_BG = (24, 26, 33), (40, 43, 54)
FG, DIM, PROMPT = (214, 218, 226), (122, 130, 150), (98, 200, 140)
RED, GREEN, YELLOW = (240, 113, 120), (98, 200, 140), (230, 192, 110)
FONTS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "C:/Windows/Fonts/consola.ttf",
    "C:/Windows/Fonts/CascadiaMono.ttf",
]


def colour(line):
    low = line.lower()
    if line.startswith(("PASS", "ALLOW", "ok:", "hello from")):
        return GREEN
    if line.startswith(("DENY", "FAIL")) or any(w in low for w in (
            "x-warden-reason", "403", "could not", "couldn't", "mismatch", "refused connect4=1",
            "refused connect4=4")):
        return RED
    if line.startswith(("warden-guard:", "--")):
        return YELLOW
    return FG


def main():
    cast, out, title = sys.argv[1], sys.argv[2], sys.argv[3]
    font = ImageFont.truetype(next(f for f in FONTS if os.path.exists(f)), FONT_SIZE)
    cw = font.getbbox("M")[2]
    lh = FONT_SIZE + 5
    w, h = PAD * 2 + cw * COLS, BAR + PAD * 2 + lh * ROWS
    screen = []  # (prefix, text, colour)
    frames, durations = [], []

    def frame(ms):
        img = Image.new("RGB", (w, h), BG)
        d = ImageDraw.Draw(img)
        d.rectangle([0, 0, w, BAR], fill=BAR_BG)
        for i, c in enumerate([(237, 106, 94), (245, 191, 79), (98, 197, 84)]):
            d.ellipse([14 + i * 20, 10, 26 + i * 20, 22], fill=c)
        d.text((w // 2, BAR // 2), title, font=font, fill=DIM, anchor="mm")
        for row, (prefix, text, col) in enumerate(screen[-ROWS:]):
            y = BAR + PAD + row * lh
            x = PAD
            if prefix:
                d.text((x, y), prefix, font=font, fill=PROMPT)
                x += cw * len(prefix)
            d.text((x, y), text, font=font, fill=col)
        frames.append(img.quantize(colors=48, dither=Image.Dither.NONE))
        durations.append(ms)

    def add(prefix, text, col):
        width = COLS - len(prefix)
        parts = textwrap.wrap(text, width, break_long_words=True, break_on_hyphens=False) or [""]
        screen.append((prefix, parts[0], col))
        screen.extend(("", p, col) for p in parts[1:])

    frame(600)
    for step in json.load(open(cast, encoding="utf-8")):
        cmd = step["cmd"]
        comment = cmd.startswith("#")
        col = DIM if comment else FG
        # type the command a few characters at a time
        base = len(screen)
        for n in range(0, len(cmd) + 1, 4 if comment else 3):
            del screen[base:]
            add("$ ", cmd[:n], col)
            frame(35)
        del screen[base:]
        add("$ ", cmd, col)
        frame(250 if comment else 450)
        for line in step["out"].splitlines():
            add("", line, colour(line))
            frame(70)
        if step["out"]:
            frame(1300)
    frame(3000)
    frames[0].save(out, save_all=True, append_images=frames[1:], duration=durations, loop=0,
                   optimize=True, disposal=1)
    print(f"{out}: {len(frames)} frames, {os.path.getsize(out) // 1024} KB")


main()
