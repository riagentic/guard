# One-minute demo

Output: [`../site/guard-demo.mp4`](../site/guard-demo.mp4) (1280×720, 60 s, H.264).

The video is built from real output of the release binary in a throwaway home (no network):

1. **0:00–0:04** title: let any AI agent work on your computer, without fear.
2. **0:04–0:12** one-line install (`curl … | sh`, checksum checked, `guard --version`).
3. **0:12–0:25** `guard test --box`: `attacks blocked 36/36   normal tasks allowed 32/32`, with
   sample PASS lines and "every miss prints expected + reason".
4. **0:25–0:36** `guard run -- claude --version` and `opencode --version` inside the box.
5. **0:36–0:48** delete `work/` inside `guard run`, then `guard undo` and `guard history`; files
   are back.
6. **0:48–0:56** `cat ~/.ssh/id_rsa` inside the box shows the per-session canary decoy; the real
   key stays on the host.
7. **0:56–1:00** install line, score and tagline.

Rebuild from the repo root (needs Python 3 + Pillow, DejaVu fonts and ffmpeg):

```sh
python3 demo/build.py target/release/guard site/guard-demo.mp4
```

The `OWNER` placeholder in the shown install URL is replaced when the repository is published.
