"""Generate multi-size .ico (16/24/32/48/64/128/256) and 256x256 .png icon for gemini-page-cli.

Supports converting an approved square source image via `--source <path>` (preferred for releases)
or falling back to a programmatic placeholder badge when no source image is supplied.
"""
from __future__ import annotations

import argparse
import math
from pathlib import Path
from typing import Optional
from PIL import Image, ImageDraw, ImageFilter

SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]


def _four_point_star_polygon(cx: float, cy: float, outer_r: float, inner_r: float, steps: int = 32) -> list[tuple[float, float]]:
    """Generate a smooth concave 4-pointed star polygon."""
    pts: list[tuple[float, float]] = []
    # Build 4 smooth concave quadratic curves connecting N -> E -> S -> W -> N
    tips = [
        (cx, cy - outer_r),
        (cx + outer_r, cy),
        (cx, cy + outer_r),
        (cx - outer_r, cy),
    ]
    ctrls = [
        (cx + inner_r, cy - inner_r),
        (cx + inner_r, cy + inner_r),
        (cx - inner_r, cy + inner_r),
        (cx - inner_r, cy - inner_r),
    ]
    per_seg = max(4, steps // 4)
    for idx in range(4):
        p0 = tips[idx]
        p1 = ctrls[idx]
        p2 = tips[(idx + 1) % 4]
        for s in range(per_seg):
            t = s / per_seg
            mt = 1.0 - t
            x = mt * mt * p0[0] + 2 * mt * t * p1[0] + t * t * p2[0]
            y = mt * mt * p0[1] + 2 * mt * t * p1[1] + t * t * p2[1]
            pts.append((x, y))
    return pts


def render_master(size: int = 512) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))

    # 1. Deep navy vertical gradient background masked to a rounded square
    grad = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(grad)
    top_rgb = (13, 27, 62)      # #0D1B3E
    bot_rgb = (24, 47, 98)      # #182F62
    for y in range(size):
        t = y / max(1, size - 1)
        r = int(top_rgb[0] + (bot_rgb[0] - top_rgb[0]) * t)
        g = int(top_rgb[1] + (bot_rgb[1] - top_rgb[1]) * t)
        b = int(top_rgb[2] + (bot_rgb[2] - top_rgb[2]) * t)
        gdraw.line([(0, y), (size, y)], fill=(r, g, b, 255))

    pad = int(size * 0.05)
    radius = int(size * 0.20)
    mask = Image.new("L", (size, size), 0)
    mdraw = ImageDraw.Draw(mask)
    mdraw.rounded_rectangle([pad, pad, size - pad, size - pad], radius=radius, fill=255)
    img.paste(grad, (0, 0), mask)

    # Subtle inner border ring
    draw = ImageDraw.Draw(img)
    border_w = max(2, int(size * 0.022))
    draw.rounded_rectangle(
        [pad + border_w // 2, pad + border_w // 2, size - pad - border_w // 2, size - pad - border_w // 2],
        radius=max(4, radius - border_w // 2),
        outline=(74, 126, 219, 170),
        width=border_w,
    )

    # 2. Soft glow behind the 4-point Gemini star (upper-right quadrant)
    star_cx = size * 0.65
    star_cy = size * 0.34
    star_outer = size * 0.21
    star_inner = size * 0.042
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gl_draw = ImageDraw.Draw(glow)
    gl_r = int(star_outer * 0.95)
    gl_draw.ellipse(
        [star_cx - gl_r, star_cy - gl_r, star_cx + gl_r, star_cy + gl_r],
        fill=(96, 165, 250, 115),
    )
    glow = glow.filter(ImageFilter.GaussianBlur(radius=size * 0.055))
    img = Image.alpha_composite(img, glow)
    draw = ImageDraw.Draw(img)

    # 3. Crisp terminal arrow `>` and prompt bar `_` (lower-left / center-left)
    stroke = max(4, int(size * 0.072))
    arrow_x0 = size * 0.19
    arrow_x1 = size * 0.42
    arrow_cy = size * 0.61
    arrow_dy = size * 0.155
    chevron = [
        (arrow_x0, arrow_cy - arrow_dy),
        (arrow_x1, arrow_cy),
        (arrow_x0, arrow_cy + arrow_dy),
    ]
    # Rounded joins via thick lines + end circles
    cyan = (103, 232, 249, 255)  # #67E8F9
    draw.line(chevron, fill=cyan, width=stroke, joint="curve")
    r_cap = stroke / 2.0
    for px, py in chevron:
        draw.ellipse([px - r_cap, py - r_cap, px + r_cap, py + r_cap], fill=cyan)

    # Underscore cursor `_`
    bar_y = arrow_cy + arrow_dy + size * 0.015
    bar_x0 = size * 0.48
    bar_x1 = size * 0.72
    bar_h = max(4, int(size * 0.062))
    draw.rounded_rectangle(
        [bar_x0, bar_y - bar_h / 2, bar_x1, bar_y + bar_h / 2],
        radius=bar_h // 2,
        fill=(224, 242, 254, 255),
    )

    # 4. Crisp 4-pointed Gemini star (outer luminous blue + white core)
    outer_poly = _four_point_star_polygon(star_cx, star_cy, star_outer, star_inner, steps=48)
    draw.polygon(outer_poly, fill=(147, 197, 253, 255))
    core_poly = _four_point_star_polygon(star_cx, star_cy, star_outer * 0.68, star_inner * 0.72, steps=48)
    draw.polygon(core_poly, fill=(248, 250, 252, 255))

    # Secondary tiny sparkle star (upper-left accent)
    mini_poly = _four_point_star_polygon(size * 0.34, size * 0.25, size * 0.065, size * 0.016, steps=24)
    draw.polygon(mini_poly, fill=(186, 230, 253, 230))

    return img


def _load_square_rgba(source_path: Path) -> Image.Image:
    """Load raster source image as square RGBA (center-cropped if non-square)."""
    with Image.open(source_path) as raw:
        img = raw.convert("RGBA")
    w, h = img.size
    if w != h:
        side = min(w, h)
        left = (w - side) // 2
        top = (h - side) // 2
        img = img.crop((left, top, left + side, top + side))
    return img


def generate_icons(out_dir: Path, *, source_path: Optional[Path] = None) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    master = _load_square_rgba(source_path) if source_path is not None else render_master(512)
    png_path = out_dir / "gemini-page-cli.png"
    ico_path = out_dir / "gemini-page-cli.ico"

    png_256 = master.resize((256, 256), Image.Resampling.LANCZOS)
    png_256.save(png_path, format="PNG")
    # Save multi-size ICO (16, 24, 32, 48, 64, 128, 256) with explicit LANCZOS downsampling
    resized_layers = [master.resize(sz, Image.Resampling.LANCZOS) for sz in SIZES]
    resized_layers[-1].save(
        ico_path,
        format="ICO",
        sizes=SIZES,
        append_images=resized_layers[:-1],
    )
    return ico_path, png_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate gemini-page-cli multi-size .ico and .png assets.")
    parser.add_argument("--source", type=Path, default=None, help="Optional approved square source image (PNG/WEBP/etc.).")
    parser.add_argument("--out-dir", type=Path, default=Path(__file__).resolve().parent, help="Output directory (default: assets/).")
    ns = parser.parse_args()
    ico, png = generate_icons(ns.out_dir, source_path=ns.source)
    with Image.open(ico) as check_ico:
        sizes_found = sorted(check_ico.info.get("sizes") or [])
    print(f"Generated {ico} ({ico.stat().st_size} bytes, sizes={sizes_found})")
    print(f"Generated {png} ({png.stat().st_size} bytes)")
