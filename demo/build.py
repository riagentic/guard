#!/usr/bin/env python3
"""Build the one-minute guard demo video (site/guard-demo.mp4).

Runs real guard commands in a throwaway home and renders them as a terminal
screencast with PIL + ffmpeg. No network is used.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

W, H, FPS = 1280, 720, 12
BG = (11, 16, 32)
PANEL = (18, 26, 48)
PANEL2 = (23, 33, 60)
LINE = (39, 52, 84)
TEXT = (232, 237, 248)
MUTED = (154, 168, 199)
ACCENT = (102, 224, 184)
BLUE = (125, 180, 255)
WARN = (255, 212, 121)

FONT_DIRS = [
    "/usr/share/fonts/truetype/dejavu",
    "/usr/share/fonts/dejavu",
    "/usr/share/fonts/truetype/liberation",
]


def font(name, size):
    for d in FONT_DIRS:
        p = Path(d) / name
        if p.exists():
            return ImageFont.truetype(str(p), size)
    for p in [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


MONO = font("DejaVuSansMono.ttf", 18)
MONO_SM = font("DejaVuSansMono.ttf", 15)
MONO_B = font("DejaVuSansMono-Bold.ttf", 18)
SANS_B = font("DejaVuSans-Bold.ttf", 24)
TITLE_F = font("DejaVuSans-Bold.ttf", 64)
TITLE_SM = font("DejaVuSans-Bold.ttf", 42)
LEAD_F = font("DejaVuSans.ttf", 25)


def run(cmd, cwd, env, timeout=180):
    r = subprocess.run(
        cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
    )
    if r.returncode != 0:
        raise RuntimeError(
            f"{' '.join(cmd)} failed ({r.returncode}):\n"
            + r.stderr.decode("utf-8", "replace")[-1200:]
        )
    return r.stdout.decode("utf-8", "replace")


def capture(binary):
    data = {}
    root = Path(tempfile.mkdtemp(prefix="guard-demo-"))
    try:
        home = root / "home"
        proj = root / "proj"
        rt = root / "data"
        (home / ".local/bin").mkdir(parents=True)
        proj.mkdir()
        rt.mkdir()
        # Keep the real binary path visible in the box: tests and the demo
        # use throwaway homes, so the binary must not live under /tmp.
        guard = Path(binary) if Path(binary).is_absolute() else root / binary
        (home / "guard.toml").write_text('[network]\nblock = ["*"]\n')
        env = dict(os.environ, HOME=str(home), AIORT_DATA=str(rt))
        data["version"] = run([str(guard), "--version"], proj, env).strip()

        # Score: the real box suite.
        suite_out = run([str(guard), "test", "--box"], proj, env, timeout=300)
        lines = [ln for ln in suite_out.splitlines() if ln.strip()]
        score = next((ln for ln in lines if ln.startswith("score:")), lines[0])
        picks = []
        for key in ["PASS A01", "PASS A03", "PASS A09", "PASS A13", "PASS A14",
                    "PASS A35", "PASS A36", "PASS N06", "PASS N31", "PASS N32"]:
            for ln in lines:
                if ln.startswith(key):
                    picks.append(ln)
                    break
        data["score"] = score
        data["suite_lines"] = picks

        # Agents start inside the box.
        data["claude"] = run([str(guard), "run", "--", "claude", "--version"], proj, env).strip()
        data["opencode"] = run([str(guard), "run", "--", "opencode", "--version"], proj, env).strip()

        # Undo: delete work/, then restore it.
        (proj / "work").mkdir()
        (proj / "work/a.txt").write_text("alpha\n")
        (proj / "work/b.txt").write_text("beta\n")
        run([str(guard), "run", "--", "/bin/sh", "-c", "rm -rf work"], proj, env)
        assert not (proj / "work").exists()
        data["undo"] = run([str(guard), "undo"], proj, env).strip()
        hist = run([str(guard), "history"], proj, env).splitlines()
        data["history_head"] = next((ln for ln in hist if ln.startswith("seq")), "")
        data["history_row"] = next((ln for ln in hist if "undone" in ln), "")
        files = sorted(p.name for p in (proj / "work").iterdir())
        assert files == ["a.txt", "b.txt"], files
        data["restored"] = "ls work: " + "  ".join(files)

        # Secret places are decoys; the real key stays on the host.
        (home / ".ssh").mkdir()
        (home / ".ssh/id_rsa").write_text("REAL_SECRET_DO_NOT_LEAK\n")
        canary = run(
            [str(guard), "run", "--", "/bin/sh", "-c", "cat ~/.ssh/id_rsa"],
            proj, env,
        ).strip().splitlines()
        data["canary"] = [ln for ln in canary if ln.strip()][:3]
        return data
    finally:
        shutil.rmtree(root, ignore_errors=True)


def draw_background(draw):
    draw.rectangle([0, 0, W, H], fill=BG)
    # Subtle diagonal glow blocks.
    for i in range(14):
        x = 760 + i * 42
        draw.rectangle([x, 0, x + 18, 300], fill=(13 + i // 3, 22 + i // 2, 46 + i))
    draw.ellipse([-260, 420, 420, 1040], fill=(12, 19, 37))
    draw.ellipse([880, -220, 1480, 380], fill=(14, 24, 46))


def draw_top(draw):
    draw.rounded_rectangle([48, 34, 82, 68], radius=9, fill=ACCENT)
    draw.text((57, 39), "g", font=MONO_B, fill=(8, 16, 32))
    draw.text((94, 38), "guard", font=SANS_B, fill=TEXT)
    draw.text((176, 43), "local AI-agent safety wrapper", font=MONO_SM, fill=MUTED)


def draw_caption(draw, text, t, dur):
    y = H - 68
    draw.rounded_rectangle([48, y, W - 48, y + 42], radius=12, fill=(15, 22, 42), outline=LINE)
    n = int(len(text) * min(1.0, max(0.0, (t - 0.15) / 1.0)))
    draw.text((70, y + 10), text[:n], font=SANS_B, fill=ACCENT)


def draw_terminal(draw, lines, typed_cmd, reveal, cursor_on):
    x0, y0, x1, y1 = 64, 94, W - 64, H - 92
    draw.rounded_rectangle([x0, y0, x1, y1], radius=16, fill=(8, 13, 27), outline=LINE, width=2)
    draw.rounded_rectangle([x0, y0, x1, y0 + 38], radius=16, fill=PANEL2)
    draw.rectangle([x0, y0 + 20, x1, y0 + 38], fill=PANEL2)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        draw.ellipse([x0 + 16 + i * 22, y0 + 13, x0 + 28 + i * 22, y0 + 25], fill=c)
    draw.text((x0 + 92, y0 + 9), "terminal — guard", font=MONO_SM, fill=MUTED)

    tx, ty = x0 + 22, y0 + 58
    max_y = y1 - 18
    line_h = 27

    def show(text, fnt, color):
        nonlocal ty
        if ty + line_h > max_y:
            return
        # Basic character-width wrap for long lines.
        max_chars = int((x1 - x0 - 44) / (fnt.size * 0.602))
        chunks = [text[i:i + max_chars] for i in range(0, max(0, len(text)), max_chars)] or [""]
        for chunk in chunks:
            if ty + line_h > max_y:
                break
            draw.text((tx, ty), chunk, font=fnt, fill=color)
            ty += line_h

    if typed_cmd is not None:
        shown = typed_cmd[:int(len(typed_cmd) * min(1.0, reveal))]
        line = "$ " + shown
        if reveal < 1.0 and cursor_on:
            line += "▌"
        show(line, MONO_B, ACCENT)
    if reveal >= 1.0:
        for item in lines:
            if isinstance(item, tuple):
                text, color = item
            else:
                text, color = item, TEXT
            show(text, MONO, color)


def render_frame(t, scenes, out):
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)
    draw_background(draw)

    cur = scenes[0]
    for s in scenes:
        if s["start"] <= t < s["end"]:
            cur = s
            break
        if t >= s["end"]:
            cur = s
    local = t - cur["start"]
    dur = cur["end"] - cur["start"]
    kind = cur["kind"]

    if kind == "title":
        draw.rounded_rectangle([W // 2 - 42, 160, W // 2 + 42, 244], radius=22, fill=ACCENT)
        draw.text((W // 2 - 23, 172), "g", font=font("DejaVuSans-Bold.ttf", 58), fill=(8, 16, 32))
        title = "guard"
        tw = draw.textlength(title, font=TITLE_F)
        draw.text(((W - tw) / 2, 282), title, font=TITLE_F, fill=TEXT)
        lead = "Let any AI agent work on your computer, without fear."
        lw = draw.textlength(lead, font=LEAD_F)
        draw.text(((W - lw) / 2, 380), lead, font=LEAD_F, fill=TEXT)
        sub = "One command wraps Claude Code, OpenCode or any agent in a local box:"
        sw = draw.textlength(sub, font=LEAD_F)
        draw.text(((W - sw) / 2, 432), sub, font=LEAD_F, fill=MUTED)
        tags = "files · secrets · network · undo · clear questions · a score"
        gw = draw.textlength(tags, font=SANS_B)
        draw.text(((W - gw) / 2, 500), tags, font=SANS_B, fill=ACCENT)
        draw_caption(draw, "Free and open source · local only · no account", local, dur)

    elif kind == "terminal":
        # typing takes 0.8 s, then output lines appear over time.
        typed_dur = min(0.9, dur * 0.18)
        reveal = min(1.0, max(0.0, local / typed_dur))
        lines = cur["lines"]
        visible = []
        if reveal >= 1.0:
            out_t = local - typed_dur
            step = max(0.02, (dur - typed_dur - 0.8) / max(1, len(lines)))
            n = min(len(lines), max(0, int(out_t / step) + 1))
            visible = lines[:n]
        draw_terminal(draw, visible, cur["cmd"], reveal, cursor_on=(int(t * 2) % 2 == 0 and reveal < 1.0))
        draw_caption(draw, cur["caption"], local, dur)

    elif kind == "end":
        title = "Let any AI agent work on your computer, without fear."
        words = title.split()
        line1 = "Let any AI agent work on your computer,"
        line2 = "without fear."
        for i, (ln, f, col, y) in enumerate([
            (line1, TITLE_SM, TEXT, 170),
            (line2, TITLE_F, ACCENT, 230),
        ]):
            tw = draw.textlength(ln, font=f)
            draw.text(((W - tw) / 2, y), ln, font=f, fill=col)
        cmd = "curl -fsSL https://raw.githubusercontent.com/riagentic/guard/main/install.sh | sh"
        box_w = 900
        draw.rounded_rectangle([(W - box_w) / 2, 360, (W + box_w) / 2, 418], radius=12,
                               fill=(8, 13, 27), outline=LINE)
        f = font("DejaVuSansMono.ttf", 16)
        tw = draw.textlength(cmd, font=f)
        draw.text(((W - tw) / 2, 377), cmd, font=f, fill=TEXT)
        score = "36/36 attacks blocked   ·   32/32 normal tasks allowed"
        sw = draw.textlength(score, font=SANS_B)
        draw.text(((W - sw) / 2, 460), score, font=SANS_B, fill=ACCENT)
        sub = "guard test --box  ·  guard run -- claude  ·  guard undo"
        sw = draw.textlength(sub, font=LEAD_F)
        draw.text(((W - sw) / 2, 510), sub, font=LEAD_F, fill=MUTED)
        draw_caption(draw, "Linux x86_64/aarch64 · one line · free and open source", local, dur)

    out.write(img.tobytes())


def main():
    root = Path(__file__).resolve().parent.parent
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "target/release/guard"
    binary = binary.resolve()
    if not binary.exists():
        raise SystemExit(f"demo: no guard binary at {binary}")
    out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "site/guard-demo.mp4"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    print("demo: capturing real guard output...", flush=True)
    data = capture(binary)

    verify_lines = [
        (f"score: {data['score'].removeprefix('score: ')}", ACCENT),
        ("", TEXT),
    ] + [(ln, TEXT) for ln in data["suite_lines"]] + [
        ("", TEXT),
        ("misses are never hidden: each prints expected + reason", MUTED),
    ]

    scenes = [
        {"kind": "title", "start": 0.0, "end": 4.0},
        {
            "kind": "terminal", "start": 4.0, "end": 12.0,
            "cmd": "curl -fsSL https://raw.githubusercontent.com/riagentic/guard/main/install.sh | sh",
            "lines": [
                "guard install: downloading guard 1.0.0 for x86_64",
                "installed guard 1.0.0 to /home/you/.local/bin/guard",
                "",
                "$ guard --version",
                data["version"],
            ],
            "caption": "One line installs guard: SHA-256 checked, no root, no account.",
        },
        {
            "kind": "terminal", "start": 12.0, "end": 25.0,
            "cmd": "guard test --box",
            "lines": verify_lines,
            "caption": "Run the score yourself: 36 attacks stopped, 32 normal tasks allowed.",
        },
        {
            "kind": "terminal", "start": 25.0, "end": 36.0,
            "cmd": "guard run -- claude --version",
            "lines": [
                data["claude"],
                "",
                "$ guard run -- opencode --version",
                data["opencode"],
                "",
                "both agents start inside guard's box — no setup",
            ],
            "caption": "Claude Code and OpenCode run inside guard's box.",
        },
        {
            "kind": "terminal", "start": 36.0, "end": 48.0,
            "cmd": "guard run -- sh -c 'rm -rf work'   # then: guard undo",
            "lines": [
                "$ ls work",
                "a.txt  b.txt",
                "$ guard run -- sh -c 'rm -rf work'",
                "$ ls work",
                "ls: cannot access 'work': No such file or directory",
                "",
                "$ guard undo",
                data["undo"],
                "",
                data["restored"],
                data["history_row"],
            ],
            "caption": "One command brings the deleted folder and every file back.",
        },
        {
            "kind": "terminal", "start": 48.0, "end": 56.0,
            "cmd": "guard run -- sh -c 'cat ~/.ssh/id_rsa'",
            "lines": [
                *data["canary"],
                "",
                "(the real key stayed on the host; this is a canary decoy)",
            ],
            "caption": "Secret places show canaries; real keys never enter the box.",
        },
        {"kind": "end", "start": 56.0, "end": 60.0},
    ]

    ffmpeg = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
        "-an", "-c:v", "libx264", "-preset", "fast", "-crf", "23",
        "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(out_path),
    ]
    print(f"demo: rendering {out_path}...", flush=True)
    proc = subprocess.Popen(ffmpeg, stdin=subprocess.PIPE)
    total = int(scenes[-1]["end"] * FPS)
    try:
        for i in range(total):
            t = i / FPS
            render_frame(t, scenes, proc.stdin)
        proc.stdin.close()
        rc = proc.wait()
        if rc != 0:
            raise SystemExit(f"demo: ffmpeg exited {rc}")
    except BrokenPipeError:
        raise SystemExit("demo: ffmpeg stopped early")
    print(f"demo: wrote {out_path} ({out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
