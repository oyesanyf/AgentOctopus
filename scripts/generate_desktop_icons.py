#!/usr/bin/env python3
r"""Deterministic Desktop Icon Asset Builder for AgentOctopus.

Converts a master high-resolution PNG into verified multi-resolution native OS icon assets:
- assets/icons/agent_octopus.png      (512x512 RGBA PNG, rounded-square silhouette)
- assets/icons/agent_octopus_256.png  (256x256 RGBA PNG)
- assets/icons/agent_octopus_128.png  (128x128 RGBA PNG)
- assets/icons/agent_octopus.ico      (Windows multi-size ICO: 16, 24, 32, 48, 64, 128, 256 px)
- assets/icons/agent_octopus.icns     (macOS multi-size ICNS: ic07 128, ic08 256, ic09 512, ic10 1024 px)

Explicit UTF-8 I/O, zero OS PATH or Registry mutations.
"""

from __future__ import annotations

import argparse
import io
import struct
import sys
from pathlib import Path
from typing import List, Tuple

from PIL import Image, ImageDraw


ICO_SIZES: Tuple[int, ...] = (16, 24, 32, 48, 64, 128, 256)
ICNS_ENTRIES: Tuple[Tuple[bytes, int], ...] = (
    (b"ic07", 128),
    (b"ic08", 256),
    (b"ic09", 512),
    (b"ic10", 1024),
)


def apply_rounded_icon_mask(img: Image.Image, corner_ratio: float = 0.22) -> Image.Image:
    """Applies a smooth anti-aliased rounded-square alpha mask with clean zero-halo outer corners."""
    rgba = img.convert("RGBA")
    size = min(rgba.size)
    if rgba.size != (size, size):
        left = (rgba.width - size) // 2
        top = (rgba.height - size) // 2
        rgba = rgba.crop((left, top, left + size, top + size))

    # Trim 1.2% outer edge before masking so JPEG corner antialiasing never leaves white fringe
    inset = max(2, int(round(size * 0.012)))
    rgba = rgba.crop((inset, inset, size - inset, size - inset)).resize(
        (size, size), Image.Resampling.LANCZOS
    )

    # Supersample mask 2x for crisp edges on all desktop DPI scales
    ss = size * 2
    radius = int(round(ss * corner_ratio))
    mask_hi = Image.new("L", (ss, ss), 0)
    draw = ImageDraw.Draw(mask_hi)
    draw.rounded_rectangle([(0, 0), (ss - 1, ss - 1)], radius=radius, fill=255)
    mask = mask_hi.resize((size, size), Image.Resampling.LANCZOS)

    out = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    out.paste(rgba, (0, 0), mask)
    return out


def encode_png_bytes(img: Image.Image, size: int) -> bytes:
    resized = img.resize((size, size), Image.Resampling.LANCZOS)
    buf = io.BytesIO()
    resized.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def build_ico_bytes(master: Image.Image, sizes: Tuple[int, ...] = ICO_SIZES) -> bytes:
    """Builds a standards-compliant Windows ICO containing PNG-compressed RGBA frames."""
    frames: List[Tuple[int, bytes]] = [(sz, encode_png_bytes(master, sz)) for sz in sizes]
    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    dir_entries = bytearray()
    payload = bytearray()
    for sz, png_data in frames:
        dim = 0 if sz >= 256 else sz
        dir_entries.extend(
            struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_data), offset)
        )
        payload.extend(png_data)
        offset += len(png_data)
    return header + bytes(dir_entries) + bytes(payload)


def build_icns_bytes(master: Image.Image) -> bytes:
    """Builds a standards-compliant macOS ICNS container (ic07..ic10)."""
    chunks = bytearray()
    for ostype, sz in ICNS_ENTRIES:
        png_data = encode_png_bytes(master, sz)
        chunks.extend(ostype)
        chunks.extend(struct.pack(">I", 8 + len(png_data)))
        chunks.extend(png_data)
    total_len = 8 + len(chunks)
    return b"icns" + struct.pack(">I", total_len) + bytes(chunks)


def validate_generated_assets(out_dir: Path) -> None:
    ico_bytes = (out_dir / "agent_octopus.ico").read_bytes()
    reserved, icon_type, count = struct.unpack("<HHH", ico_bytes[:6])
    assert reserved == 0 and icon_type == 1, f"Invalid ICO header: {reserved}, {icon_type}"
    assert count == len(ICO_SIZES), f"Expected {len(ICO_SIZES)} ICO frames, found {count}"

    icns_bytes = (out_dir / "agent_octopus.icns").read_bytes()
    assert icns_bytes[:4] == b"icns", "Invalid ICNS magic header"
    declared_len = struct.unpack(">I", icns_bytes[4:8])[0]
    assert declared_len == len(icns_bytes), f"ICNS length mismatch: {declared_len} != {len(icns_bytes)}"

    for name, expected_dim in (
        ("agent_octopus.png", 512),
        ("agent_octopus_256.png", 256),
        ("agent_octopus_128.png", 128),
    ):
        with Image.open(out_dir / name) as im:
            assert im.size == (expected_dim, expected_dim), f"{name} size mismatch: {im.size}"
            assert im.mode == "RGBA", f"{name} expected RGBA mode, got {im.mode}"


def generate_icons(source_png: Path, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    with Image.open(source_png) as raw:
        master = apply_rounded_icon_mask(raw)
        if master.width < 1024:
            master = master.resize((1024, 1024), Image.Resampling.LANCZOS)

    (out_dir / "agent_octopus.png").write_bytes(encode_png_bytes(master, 512))
    (out_dir / "agent_octopus_256.png").write_bytes(encode_png_bytes(master, 256))
    (out_dir / "agent_octopus_128.png").write_bytes(encode_png_bytes(master, 128))
    (out_dir / "agent_octopus.ico").write_bytes(build_ico_bytes(master))
    (out_dir / "agent_octopus.icns").write_bytes(build_icns_bytes(master))

    validate_generated_assets(out_dir)
    print(f"[+] Verified multi-resolution desktop icons written to {out_dir}")
    for fname in (
        "agent_octopus.ico",
        "agent_octopus.icns",
        "agent_octopus.png",
        "agent_octopus_256.png",
        "agent_octopus_128.png",
    ):
        p = out_dir / fname
        print(f"    - {fname:<24} ({p.stat().st_size:,} bytes)")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build AgentOctopus desktop icons (.ico/.icns/.png).")
    parser.add_argument("--source", type=Path, required=True, help="Master high-res PNG artwork.")
    parser.add_argument("--out-dir", type=Path, default=Path("assets/icons"), help="Output directory.")
    args = parser.parse_args(argv)
    generate_icons(args.source, args.out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
