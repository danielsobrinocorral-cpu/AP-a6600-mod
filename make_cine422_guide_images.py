#!/usr/bin/env python3
"""Render 4 crisp, pixel-accurate, typo-free PNG walkthrough mockups for Sony a6600 Cine422."""
from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

OUT_DIR = Path(r"C:\Users\danie\.gemini\antigravity\brain\d681d013-0cec-4110-8fed-7e7f46afd9aa")
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Fonts (Windows standard Segoe UI / Consolas fallback)
def font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    candidates = []
    if mono:
        candidates = [r"C:\Windows\Fonts\consolab.ttf" if bold else r"C:\Windows\Fonts\consola.ttf"]
    elif bold:
        candidates = [r"C:\Windows\Fonts\segoeuib.ttf", r"C:\Windows\Fonts\arialbd.ttf"]
    else:
        candidates = [r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\arial.ttf"]
    for p in candidates:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()

BG = (18, 22, 29)
CARD = (29, 35, 45)
CARD_BORDER = (58, 68, 84)
SONY_BG = (24, 24, 26)
SONY_ROW_BG = (38, 38, 41)
SONY_HDR = (16, 16, 18)
ORANGE = (255, 122, 0)
WHITE = (245, 247, 250)
MUTED = (168, 178, 194)
GREEN = (56, 200, 120)
GREEN_BG = (20, 58, 39)
AMBER = (245, 185, 66)
AMBER_BG = (66, 50, 18)
RED = (240, 92, 92)
BLUE = (96, 176, 255)


def badge(d: ImageDraw.ImageDraw, xy: tuple[int, int], text: str, fg=AMBER, bg=AMBER_BG, border=AMBER) -> None:
    f = font(15, bold=True)
    bbox = d.textbbox((0, 0), text, font=f)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    x, y = xy
    d.rounded_rectangle([x, y, x + tw + 28, y + th + 20], radius=14, fill=bg, outline=border, width=2)
    d.text((x + 14, y + 10 - bbox[1]), text, font=f, fill=fg)


def draw_wrapped(d: ImageDraw.ImageDraw, x: int, y: int, text: str, f: ImageFont.FreeTypeFont, fill, max_w: int, line_gap: int = 6) -> int:
    words = text.split()
    lines, cur = [], ""
    for w in words:
        test = (cur + " " + w).strip()
        if d.textbbox((0, 0), test, font=f)[2] <= max_w:
            cur = test
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    for ln in lines:
        d.text((x, y), ln, font=f, fill=fill)
        y += d.textbbox((0, 0), "Ag", font=f)[3] + line_gap
    return y


def make_01_usb_flow() -> Path:
    W, H = 1440, 760
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    d.text((48, 36), "Step 1: Loading Cine422 Into Camera RAM (~15 Seconds)", font=font(34, True), fill=WHITE)
    d.text((48, 84), "Exact sequence you will see on your a6600 screen and in chat — nothing should surprise you.", font=font(20), fill=MUTED)
    badge(d, (W - 260, 38), "ILLUSTRATIVE GUIDE")

    steps = [
        ("1", "PLUG IN & ON", ORANGE, "Camera screen shows:", "USB Mode\nMass Storage", "Camera ON, awake,\nplugged into PC via USB.\nDon't touch any buttons.", "0 s"),
        ("2", "BRIEF SWITCH", BLUE, "Screen may go dim/dark:", "Service Mode\n(054C:0336)", "COMPLETELY NORMAL!\nThe camera disconnects and\nreconnects briefly on USB.", "~3.5 s"),
        ("3", "RAM TRANSFER", BLUE, "Sending over USB:", "17 KB trigger +\n7 tiny chunks\n(100 KB total)", "Trigger is deleted right away.\nAll mod files stay in /tmp_bt\n(RAM). /setting untouched.", "~11 s"),
        ("4", "DONE — UNPLUG", GREEN, "Chat reports:", "LAUNCH_EXIT=0\nUnplug USB", "Wait ~5 seconds after\nunplugging, then press MENU\nto find the new Mods tab.", "~16 s"),
    ]

    cw, ch, gap = 308, 430, 36
    x0, y0 = 48, 148
    for i, (num, title, col, sublbl, screen_txt, desc, timing) in enumerate(steps):
        x = x0 + i * (cw + gap)
        d.rounded_rectangle([x, y0, x + cw, y0 + ch], radius=16, fill=CARD, outline=col, width=2)
        # Number circle
        d.ellipse([x + 20, y0 + 20, x + 64, y0 + 64], fill=col)
        d.text((x + 34, y0 + 24), num, font=font(26, True), fill=(15, 18, 24))
        d.text((x + 78, y0 + 29), title, font=font(22, True), fill=WHITE)
        # Timing pill
        d.text((x + 22, y0 + 78), f"Timing: {timing}", font=font(16, True), fill=col)
        # Mini camera LCD screen
        sx1, sy1, sx2, sy2 = x + 22, y0 + 114, x + cw - 22, y0 + 258
        d.rounded_rectangle([sx1, sy1, sx2, sy2], radius=10, fill=SONY_BG, outline=(95, 102, 115), width=2)
        d.text((sx1 + 14, sy1 + 12), sublbl, font=font(14), fill=MUTED)
        st_lines = screen_txt.split("\n")
        ly = sy1 + 48 if len(st_lines) <= 2 else sy1 + 38
        for ln in st_lines:
            tw = d.textbbox((0, 0), ln, font=font(21, True))[2]
            d.text(((sx1 + sx2 - tw) // 2, ly), ln, font=font(21, True), fill=WHITE if i < 3 else GREEN)
            ly += 30
        # Explanation text
        dy = y0 + 280
        for ln in desc.split("\n"):
            d.text((x + 22, dy), ln, font=font(17), fill=(216, 222, 232))
            dy += 28
        # Arrow to next card
        if i < 3:
            ax1 = x + cw + 4
            ax2 = x + cw + gap - 6
            ay = y0 + ch // 2
            d.line([(ax1, ay), (ax2 - 8, ay)], fill=ORANGE, width=4)
            d.polygon([(ax2, ay), (ax2 - 12, ay - 9), (ax2 - 12, ay + 9)], fill=ORANGE)

    # Bottom RAM-only banner
    bx1, by1, bx2, by2 = 48, 610, W - 48, 720
    d.rounded_rectangle([bx1, by1, bx2, by2], radius=14, fill=GREEN_BG, outline=GREEN, width=2)
    d.text((bx1 + 26, by1 + 18), "RAM-ONLY GUARANTEE (VERIFIED ON YOUR a6600 IN PHASE 1):", font=font(20, True), fill=GREEN)
    d.text((bx1 + 26, by1 + 52), "The camera's /setting & /etc/ld.so.preload stay untouched (SHA-256 matched before & after). The tiny 17 KB trigger is briefly placed in", font=font(17), fill=WHITE)
    d.text((bx1 + 26, by1 + 76), "/tmp/jiritsu/libJit.so for ~0.2 seconds and immediately deleted. Pull the battery for ~10 seconds to wipe RAM 100% back to stock.", font=font(17), fill=WHITE)

    out = OUT_DIR / "01_cine422_usb_flow.png"
    img.save(out)
    return out


def draw_sony_bezel(d: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int, title: str, tab_highlight: int = 6, footer: str = "MENU Back    ● Enter") -> tuple[int, int, int, int]:
    # Outer bezel
    d.rounded_rectangle([x, y, x + w, y + h], radius=16, fill=(10, 10, 12), outline=(85, 92, 105), width=3)
    sx, sy, sw, sh = x + 16, y + 16, w - 32, h - 32
    d.rectangle([sx, sy, sx + sw, sy + sh], fill=SONY_BG)
    # Tab bar (7 tabs)
    tb_h = 56
    d.rectangle([sx, sy, sx + sw, sy + tb_h], fill=SONY_HDR)
    tab_labels = ["1", "2", "Net", "Play", "Set", "My", "Mods"]
    tw = sw // 7
    for i, lbl in enumerate(tab_labels):
        tx = sx + i * tw
        if i == tab_highlight:
            d.rectangle([tx + 2, sy + 2, tx + tw - 2, sy + tb_h - 4], fill=(64, 40, 18))
            d.rectangle([tx + 2, sy + tb_h - 6, tx + tw - 2, sy + tb_h], fill=ORANGE)
            col = WHITE
        else:
            d.rectangle([tx + 2, sy + 4, tx + tw - 2, sy + tb_h - 6], fill=(30, 30, 34))
            col = (125, 130, 140)
        f = font(18 if i == 6 else 16, bold=(i == tab_highlight))
        bb = d.textbbox((0, 0), lbl, font=f)
        d.text((tx + (tw - (bb[2] - bb[0])) // 2, sy + 16), lbl, font=f, fill=col)
    # Title bar
    ty = sy + tb_h + 2
    d.rectangle([sx, ty, sx + sw, ty + 46], fill=(42, 42, 46))
    d.line([(sx, ty), (sx + sw, ty)], fill=ORANGE, width=2)
    d.text((sx + 20, ty + 10), title, font=font(22, True), fill=WHITE)
    # Footer
    d.rectangle([sx, sy + sh - 38, sx + sw, sy + sh], fill=SONY_HDR)
    d.text((sx + 18, sy + sh - 29), footer, font=font(15), fill=MUTED)
    return sx, ty + 48, sw, (sy + sh - 40) - (ty + 48)


def draw_menu_rows(d: ImageDraw.ImageDraw, rx: int, ry: int, rw: int, rh: int, rows: list[tuple[str, str, int, object]]) -> None:
    """rows: (left_label, right_value, selected_bool, value_color_override)"""
    row_h = rh // 6
    for i in range(6):
        y = ry + i * row_h
        if i < len(rows):
            lbl, val, sel, vcol = rows[i]
            bg = ORANGE if sel else (SONY_ROW_BG if i % 2 == 0 else (33, 33, 36))
            d.rectangle([rx + 6, y + 3, rx + rw - 6, y + row_h - 3], fill=bg)
            d.text((rx + 24, y + (row_h - 24) // 2 - 2), lbl, font=font(21, bold=sel), fill=WHITE)
            if val:
                vf = font(21, bold=True)
                vw = d.textbbox((0, 0), val, font=vf)[2]
                fill_c = WHITE if sel else (vcol if vcol else (225, 228, 235))
                d.text((rx + rw - 28 - vw, y + (row_h - 24) // 2 - 2), val, font=vf, fill=fill_c)
        else:
            d.rectangle([rx + 6, y + 3, rx + rw - 6, y + row_h - 3], fill=(28, 28, 30))


def make_02_mods_tab() -> Path:
    W, H = 1280, 740
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    d.text((48, 34), "Step 2: Open MENU → New 7th Tab (Mods)", font=font(34, True), fill=WHITE)
    d.text((48, 80), "After unplugging USB and waiting ~5 seconds, press MENU. You should see ONLY Cine422 here.", font=font(20), fill=MUTED)
    badge(d, (W - 265, 36), "ILLUSTRATIVE MOCKUP")

    rx, ry, rw, rh = draw_sony_bezel(d, 70, 150, 740, 500, "Mods", tab_highlight=6, footer="MENU Back     Wheel / D-Pad Select     Center Button Open")
    draw_menu_rows(d, rx, ry, rw, rh, [
        ("Cine422", "OFF", 1, None),
    ])

    # Callouts on the right
    cx = 860
    # Pointer to 7th tab
    d.line([(812, 194), (cx - 10, 194)], fill=ORANGE, width=3)
    d.polygon([(804, 194), (818, 186), (818, 202)], fill=ORANGE)
    d.rounded_rectangle([cx, 155, W - 44, 260], radius=12, fill=CARD, outline=ORANGE, width=2)
    d.text((cx + 18, 170), "New 7th Tab: Mods", font=font(20, True), fill=ORANGE)
    draw_wrapped(d, cx + 18, 200, "Right after My Menu. Same tab spot where Hello A6600 appeared in Phase 1.", font(16), WHITE, W - cx - 80, 4)

    # Pointer to Cine422 row
    d.line([(790, 300), (cx - 10, 345)], fill=BLUE, width=3)
    d.polygon([(784, 298), (798, 294), (794, 309)], fill=BLUE)
    d.rounded_rectangle([cx, 295, W - 44, 430], radius=12, fill=CARD, outline=BLUE, width=2)
    d.text((cx + 18, 310), "Only 1 Mod Loaded", font=font(20, True), fill=BLUE)
    draw_wrapped(d, cx + 18, 340, "Press the center button on Cine422 to open its settings menu (starts OFF — nothing is changed yet!).", font(16), WHITE, W - cx - 80, 4)

    # Safety note
    d.rounded_rectangle([cx, 465, W - 44, 625], radius=12, fill=GREEN_BG, outline=GREEN, width=2)
    d.text((cx + 18, 480), "Expected & Normal", font=font(20, True), fill=GREEN)
    draw_wrapped(d, cx + 18, 512, "Rows 2–6 are empty because this is an isolated Cine422-only test. No BitrateBoost, no OpenGate4K.", font(16), WHITE, W - cx - 80, 5)
    d.text((cx + 18, 588), "Don't see it? Keep battery in & tell me!", font=font(16, True), fill=GREEN)

    out = OUT_DIR / "02_mods_tab_cine422.png"
    img.save(out)
    return out


def make_03_submenu_compare() -> Path:
    W, H = 1480, 820
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    d.text((48, 34), "Step 3: Inside Cine422 — Exact Defaults vs. Gentle First Test", font=font(33, True), fill=WHITE)
    d.text((48, 80), "IMPORTANT: When you first open Cine422, it defaults to 200 Mbps & Soft 50% — change rows 3–6 BEFORE turning Mod Status ON!", font=font(19), fill=AMBER)
    badge(d, (W - 265, 36), "EXACT MENU LABELS")

    # Left: Defaults
    d.text((54, 134), "A. What You Will See First (Defaults)", font=font(22, True), fill=AMBER)
    rx1, ry1, rw1, rh1 = draw_sony_bezel(d, 48, 174, 632, 468, "Cine422", tab_highlight=6, footer="Scroll to rows 3–6 first before turning ON")
    draw_menu_rows(d, rx1, ry1, rw1, rh1, [
        ("< Back", "", 0, None),
        ("Mod Status", "OFF", 0, AMBER),
        ("Video Mode", "4K 10b 420", 1, None),
        ("4K Bitrate", "200 Mbps", 0, AMBER),
        ("GOP", "Short no-B", 0, AMBER),
        ("Debayer", "Soft 50%", 0, AMBER),
    ])

    d.rounded_rectangle([48, 664, 680, 772], radius=12, fill=AMBER_BG, outline=AMBER, width=2)
    d.text((68, 680), "Do NOT flip Mod Status ON yet!", font=font(19, True), fill=AMBER)
    draw_wrapped(d, 68, 710, "Defaults are more aggressive (10-bit, 200 Mbps, Soft 50% Debayer). We'll test those second — start with Screen B first.", font(16), WHITE, 592, 4)

    # Center arrow
    d.line([(696, 408), (776, 408)], fill=ORANGE, width=6)
    d.polygon([(788, 408), (766, 392), (766, 424)], fill=ORANGE)
    d.text((696, 366), "Set first", font=font(17, True), fill=ORANGE)

    # Right: Recommended gentle test
    d.text((806, 134), "B. Recommended First Test (Then Turn ON)", font=font(22, True), fill=GREEN)
    rx2, ry2, rw2, rh2 = draw_sony_bezel(d, 800, 174, 632, 468, "Cine422", tab_highlight=6, footer="Press MENU twice to exit & start recording")
    draw_menu_rows(d, rx2, ry2, rw2, rh2, [
        ("< Back", "", 0, None),
        ("Mod Status", "ON", 1, GREEN),
        ("Video Mode", "4K 8b 422", 0, GREEN),
        ("4K Bitrate", "Stock 100M", 0, GREEN),
        ("GOP", "Stock", 0, GREEN),
        ("Debayer", "Stock", 0, GREEN),
    ])

    d.rounded_rectangle([800, 664, 1432, 772], radius=12, fill=GREEN_BG, outline=GREEN, width=2)
    d.text((820, 680), "Why start here? Safest & easiest to play back!", font=font(19, True), fill=GREEN)
    draw_wrapped(d, 820, 710, "Gives real 4:2:2 color (double color detail), works on any V30 card, plays in free editors, and leaves Debayer/GOP untouched.", font(16), WHITE, 592, 4)

    out = OUT_DIR / "03_cine422_submenu_compare.png"
    img.save(out)
    return out


def make_04_test_and_reset() -> Path:
    W, H = 1440, 620
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    d.text((48, 34), "Step 4: Test Clip, What's Normal, and How to Reset 100%", font=font(33, True), fill=WHITE)
    badge(d, (W - 265, 36), "ILLUSTRATIVE GUIDE")

    cards = [
        ("A. Record a Short Test Clip", GREEN, [
            "1. Switch camera dial to Movie mode.",
            "2. Confirm 4K 24p / 25p / 30p (XAVC S 4K).",
            "3. Record a 5–10 second test clip.",
            "4. Press Play to verify it plays smoothly.",
            "",
            "Next (optional, if clip 1 is clean):",
            "• Try Video Mode → 4K 10b 422 I",
            "• Try 4K Bitrate → 150 or 200 Mbps",
            "  (V30 card: stay ≤150M; V60+: 200M+)",
        ]),
        ("B. Normal vs. Warning Signs", AMBER, [
            "NORMAL:",
            "• Camera feels totally normal & snappy.",
            "• 4K 10b clips may not open in free Resolve",
            "  (use Shutter Encoder or Studio / Premiere).",
            "• If you change Debayer → Soft 50%, exit",
            "  & re-enter Movie mode once to reload.",
            "",
            "IF CARD WARNING / STOP HAPPENS:",
            "• Just lower 4K Bitrate one step (e.g. 150M).",
        ]),
        ("C. Undo / Return 100% to Stock", BLUE, [
            "Quick soft disable (instant):",
            "• MENU → Mods → Cine422 →",
            "  set Mod Status back to OFF.",
            "  (Restores stock memory immediately.)",
            "",
            "Full clean wipe back to factory stock:",
            "1. Turn camera off & unplug USB.",
            "2. Pull the battery out for ~10 seconds.",
            "3. Put battery back in → Mods tab is gone!",
        ]),
    ]

    cw, ch, gap = 428, 446, 30
    x0, y0 = 48, 122
    for i, (title, col, lines) in enumerate(cards):
        x = x0 + i * (cw + gap)
        d.rounded_rectangle([x, y0, x + cw, y0 + ch], radius=16, fill=CARD, outline=col, width=2)
        d.rounded_rectangle([x + 2, y0 + 2, x + cw - 2, y0 + 58], radius=14, fill=(38, 46, 60))
        d.rectangle([x + 2, y0 + 38, x + cw - 2, y0 + 58], fill=(38, 46, 60))
        d.rounded_rectangle([x, y0, x + cw, y0 + ch], radius=16, fill=None, outline=col, width=2)
        d.text((x + 22, y0 + 18), title, font=font(21, True), fill=col)
        ly = y0 + 82
        for ln in lines:
            if not ln:
                ly += 12
                continue
            is_hdr = ln.endswith(":") and ln.isupper()
            d.text((x + 22, ly), ln, font=font(17, bold=is_hdr), fill=col if is_hdr else WHITE)
            ly += 33

    out = OUT_DIR / "04_cine422_test_and_reset.png"
    img.save(out)
    return out


def main() -> None:
    paths = [
        make_01_usb_flow(),
        make_02_mods_tab(),
        make_03_submenu_compare(),
        make_04_test_and_reset(),
    ]
    for p in paths:
        print(f"WROTE {p} ({p.stat().st_size} B)")


if __name__ == "__main__":
    main()
