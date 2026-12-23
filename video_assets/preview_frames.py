import json
import sys
from pathlib import Path

import make_video as mv

p = Path(__file__).resolve().parent
timeline = json.loads((p / "timeline.json").read_text(encoding="utf-8"))
scenes = timeline["scenes"]
total = timeline["info"]["total"]
out = p / "previews"
out.mkdir(exist_ok=True)
times = [2.0, 25.0, 42.0, 58.0, 74.0, 102.0, 126.0, 149.0, 200.0, 225.0, 244.0, 264.0]
for t in times:
    sc = next((s for s in scenes if s["start"] <= t < s["end"]), scenes[-1])
    cap = mv.caption_at(sc, t)
    frame = mv.render_frame(sc, cap, t, total)
    fp = out / f"preview_{t:05.1f}.png"
    frame.save(fp)
    print(fp.name, sc["id"], cap["id"] if cap else "-")
