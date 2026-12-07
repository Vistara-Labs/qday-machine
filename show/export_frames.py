#!/usr/bin/env python3
"""Turn an asciinema cast into PNG frames a Remotion composition can play.

Usage: export_frames.py recording.cast frames/ --fps 1
Writes frames/frame_00000.png ... and frames/manifest.json.
"""

import json
import sys
from pathlib import Path

import pyte
from PIL import Image, ImageDraw, ImageFont


COLORS = {
    "black": (0, 0, 0),
    "red": (220, 50, 47),
    "green": (40, 180, 99),
    "yellow": (214, 180, 40),
    "blue": (70, 130, 180),
    "magenta": (180, 80, 180),
    "cyan": (40, 180, 180),
    "white": (230, 230, 230),
    "brightblack": (80, 80, 80),
    "brightred": (255, 80, 80),
    "brightgreen": (80, 255, 120),
    "brightyellow": (255, 230, 80),
    "brightblue": (120, 170, 255),
    "brightmagenta": (230, 120, 230),
    "brightcyan": (120, 255, 255),
    "brightwhite": (255, 255, 255),
    "default": (230, 230, 230),
}


def color_of(name, default):
    if not name or name == "default":
        return default
    return COLORS.get(str(name), default)


def render(screen, font, cw, ch):
    img = Image.new("RGB", (screen.columns * cw, screen.lines * ch), (0, 0, 0))
    draw = ImageDraw.Draw(img)
    for y, line in enumerate(screen.display):
        x = 0
        # pyte stores styled chars on screen.buffer
        row = screen.buffer[y] if y < len(screen.buffer) else {}
        for x, chru in enumerate(line):
            cell = row.get(x)
            fg = COLORS["white"]
            bg = (0, 0, 0)
            if cell is not None:
                fg = color_of(cell.fg, fg)
                bg = color_of(cell.bg, (0, 0, 0))
                if cell.reverse:
                    fg, bg = bg, fg
                chru = cell.data or " "
            if bg != (0, 0, 0):
                draw.rectangle([x * cw, y * ch, (x + 1) * cw, (y + 1) * ch], fill=bg)
            if chru and chru != " ":
                draw.text((x * cw, y * ch), chru, font=font, fill=fg)
    return img


def main():
    if len(sys.argv) < 3:
        print("usage: export_frames.py recording.cast outdir [--fps 1]", file=sys.stderr)
        return 2
    src = Path(sys.argv[1])
    out = Path(sys.argv[2])
    fps = 1
    if "--fps" in sys.argv:
        fps = float(sys.argv[sys.argv.index("--fps") + 1])
    out.mkdir(parents=True, exist_ok=True)
    lines = src.read_text(errors="replace").splitlines()
    header = json.loads(lines[0])
    cols = int(header.get("width") or 180)
    rows = int(header.get("height") or 48)
    screen = pyte.Screen(cols, rows)
    stream = pyte.Stream(screen)
    font = load_font()
    cw, ch = 8, 16
    events = []
    for line in lines[1:]:
        if not line.strip():
            continue
        ev = json.loads(line)
        if isinstance(ev, list) and len(ev) >= 3 and ev[1] == "o":
            events.append((float(ev[0]), ev[2]))
    if not events:
        print("no output events", file=sys.stderr)
        return 1
    duration = events[-1][0]
    manifest = {"fps": fps, "width": cols * cw, "height": rows * ch, "cast": src.name, "frames": []}
    step = 1.0 / fps
    t = 0.0
    idx = 0
    ei = 0
    n = 0
    while t <= duration + 1e-6:
        while ei < len(events) and events[ei][0] <= t:
            stream.feed(events[ei][1])
            ei += 1
        img = render(screen, font, cw, ch)
        name = f"frame_{n:05d}.png"
        img.save(out / name, optimize=True)
        manifest["frames"].append({"file": name, "t": round(t, 3)})
        n += 1
        t += step
        idx += 1
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {n} frames to {out}")
    return 0


# Monospace fonts to try, in order. QDAY_FONT overrides. DejaVu is the Debian
# path; Menlo ships with macOS, so frames can be cut on a Mac too.
FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
    "/Library/Fonts/DejaVuSansMono.ttf",
]


def load_font():
    import os

    paths = [os.environ["QDAY_FONT"]] if os.environ.get("QDAY_FONT") else []
    for path in paths + FONT_CANDIDATES:
        try:
            return ImageFont.truetype(path, 12)
        except OSError:
            continue
    print("no monospace TrueType font found; set QDAY_FONT", file=sys.stderr)
    raise SystemExit(1)


if __name__ == "__main__":
    raise SystemExit(main())
