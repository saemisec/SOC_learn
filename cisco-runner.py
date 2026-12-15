#!/usr/bin/env python3
"""cisco-runner.py (v4) -- run the chapter prompts of a handbook repo unattended through Claude Code headless mode.

No API key: it uses the account you are already logged in with (`claude -p`, or `npx @anthropic-ai/claude-code -p`).
Works for both repos (Cisco in Action and SOC in Action). Put this script in the repo root, next to the prompts file.

Repo layout it expects (nothing else is needed):
    <root>/cisco-in-action-prompts-en.md      (or soc-in-action-prompts-en.md)
    <root>/cisco-syllabus.md                  (or soc-syllabus.md)
    <root>/CCNA-01/CCNA-01-physical-layer.md  one folder per chapter, named by the chapter ID
    <root>/CCNA-19/CCNA-19-snmp.md, CCNA-19-ansible-playbook.yml ...
A folder named <ID>-<anything> is accepted too. Flat <ID>-*.md files in the root count as chapters as well.
A chapter is DONE when its folder holds an .md file and its run was not cut off.

    python cisco-runner.py --list              # show the queue, change nothing
    python cisco-runner.py                     # run every pending chapter, in queue order (Fable first)
    python cisco-runner.py ENCOR-06            # one chapter
    python cisco-runner.py ENCOR               # every chapter of a section
    python cisco-runner.py --review ENCOR-02   # review a chapter with Fable (addition 9, prompt A; Cisco file only)
    python cisco-runner-seq.py                 # no queue: every chapter without a folder, first to last

Files the runner creates in the root: CHAPTER_QUEUE.md (ticks, like TRIGGER_QUEUE.md) and tmp\\chapter-runner\\
(logs, running markers, pause file). The Project Instruction is not written to any file: it is sent at the top of every run.
Queue ticks (cisco-runner.py): [ ] pending, [>] running, [x] done, [skip], [hold]. First run ticks chapters that already have
a folder or were struck (~~) in the prompts file, then removes the ~~ marks (.bak kept). Order: Fable first, Opus next,
a T-shoot chapter after the Opus chapters of its own section. Sections follow --section-order. Edit the queue by hand freely.
Isolation: by default only the repo's own settings load (--setting-sources project,local --strict-mcp-config); your global
~/.claude is ignored. Use --no-isolate to turn that off. A CLAUDE.md inside the repo root, if you have one, still loads.
Sounds (Windows, same wavs as auto-trigger.ps1): start, done, fail, waiting for a limit, all done. --no-sound turns them off.
After every chapter the script waits --cooldown seconds (default 60) before the next one.
Effort: Fable medium, Opus high (EFFORT_DEFAULT), or one level for all with --effort.
Limits: if Claude Code is already limited when you start, or a limit stops a run, the script stays in a loop, tests with a
tiny request every 15 minutes (--limit-wait) and carries on by itself, with no time limit unless --limit-max-hours is set. Usage counts against your subscription limits, not API billing.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

# ---- editable settings -------------------------------------------------------
# Check the exact ids with /model inside Claude Code. The aliases "opus" and "sonnet" also work with --model.
MODELS = {
    "fable": "claude-fable-5-2",
    "opus": "claude-opus-5-5",
    "sonnet": "claude-sonnet-5-5",
    "haiku": "claude-haiku-5-5",
}
DEFAULT_MODEL = "opus"   # used for chapters whose prompts file declares no model (e.g. the CCNA chapters)
# Default effort per model (used when --effort is not given). Models not listed get no --effort flag.
EFFORT_DEFAULT = {"fable": "medium", "opus": "high"}
ALLOWED_TOOLS = "Read,Write,Edit,Glob,Grep,WebSearch,WebFetch"
RESULT_GRACE_SECS = 120   # after the result event, kill the process if it has not exited
# -----------------------------------------------------------------------------


class Chapter:
    def __init__(self, cid, struck):
        self.id = cid
        self.struck = struck
        self.prompt = None
        self.model = None
        self.fallback = None

    @property
    def web_required(self):
        return bool(self.prompt) and "web search: required" in self.prompt.lower()

    @property
    def tshoot(self):
        return bool(self.prompt) and "T-shoot" in self.prompt


def parse_prompts(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    instruction = review_prompt = None
    chapters = []
    section_struck = False
    in_instr = False
    cur = None
    i = 0
    while i < len(lines):
        s = lines[i].strip().lstrip("‏‎")
        m = re.match(r"^(~~\s*)?##\s+(~~)?(.*)$", s)
        if m:
            section_struck = bool(m.group(1) or m.group(2))
            in_instr = "Project Instruction" in m.group(3)
            cur = None
            i += 1
            continue
        m = re.match(r"^(~~)?\s*###\s+(~~)?\s*([A-Z][A-Z0-9]*-\d+)\s*(~~)?\s*$", s)
        if m:
            cur = Chapter(m.group(3), section_struck or bool(m.group(1) or m.group(2) or m.group(4)))
            chapters.append(cur)
            i += 1
            continue
        if s.startswith("###"):
            cur = None
        fm = re.match(r"^(`{3,})", s)
        if fm:
            close = re.compile("`{%d,}" % len(fm.group(1)))
            body = []
            i += 1
            while i < len(lines) and not close.fullmatch(lines[i].strip()):
                body.append(lines[i])
                i += 1
            text = "\n".join(body)
            if in_instr and instruction is None:
                instruction = text
            elif text.startswith("Review chapter"):
                review_prompt = text
            elif cur is not None and cur.prompt is None:
                cur.prompt = text
            i += 1
            continue
        if cur is not None:
            mm = re.search(r"مدل پیش(?:.فرض|نهادی)\s*:\s*(Fable|Opus)", s)
            if mm:
                cur.model = mm.group(1).lower()
                if re.search(r"جایگزین\s*:\s*Opus", s):
                    cur.fallback = "opus"   # the prompts file names Opus as the fallback for this chapter
        i += 1
    chapters = [c for c in chapters if c.prompt]
    return instruction, review_prompt, chapters


def chapter_dir(root, cid):
    """The chapter's folder: <ID> or <ID>-<anything>, or None."""
    exact = root / cid
    if exact.is_dir():
        return exact
    hits = sorted(d for d in root.glob(f"{cid}-*") if d.is_dir())
    return hits[0] if hits else None


def chapter_files(root, cid):
    """Top-level files of the chapter folder, plus flat <ID>-* files in the root (older layout)."""
    files = []
    d = chapter_dir(root, cid)
    if d:
        files += [p for p in sorted(d.iterdir()) if p.is_file() and p.suffix != ".bak"]
    files += [p for p in sorted(root.glob(f"{cid}-*")) if p.is_file() and p.suffix != ".bak"]
    return files


def existing_output(root, cid):
    return [p for p in chapter_files(root, cid) if p.suffix == ".md"]


def adopt_flat(root, cid, since):
    """If a session wrote its files flat in the root, move them into the chapter folder."""
    moved = []
    for p in sorted(root.glob(f"{cid}-*")):
        if p.is_file() and p.suffix != ".bak" and p.stat().st_mtime >= since - 1:
            d = chapter_dir(root, cid) or (root / cid)
            d.mkdir(exist_ok=True)
            shutil.move(str(p), str(d / p.name))
            moved.append(p.name)
    return moved


STATUS_MARK = {"pending": " ", "running": ">", "done": "x", "skip": "skip", "hold": "hold"}
MARK_STATUS = {v: k for k, v in STATUS_MARK.items()}
QUEUE_LINE = re.compile(r"^\s*-\s*\[(\s|>|x|skip|hold)\]\s*`([A-Z][A-Z0-9]*-\d+)`(.*)$")


def load_queue(path):
    items = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = QUEUE_LINE.match(line)
        if not m:
            continue
        note = re.search(r"<!--\s*(.*?)\s*-->", m.group(3))
        model = re.search(r"\[model=([^\]]+)\]", m.group(3))
        items.append({"status": MARK_STATUS[m.group(1).strip() or " "], "id": m.group(2),
                      "model": model.group(1) if model else DEFAULT_MODEL, "note": note.group(1) if note else ""})
    return items


def write_queue(path, items):
    lines = ["# CHAPTER_QUEUE -- managed by cisco-runner.py",
             "# [ ] pending   [>] running   [x] done   [skip]   [hold]   | order = run order, edit freely", ""]
    for it in items:
        note = f"  <!-- {it['note']} -->" if it.get("note") else ""
        lines.append(f"- [{STATUS_MARK[it['status']]}] `{it['id']}` [model={it['model']}]{note}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def plan_order(pending, section_order):
    """Fable first; Opus next; a T-shoot chapter after the Opus chapters of its own section."""
    def prefix(c):
        return c.id.rsplit("-", 1)[0]
    opus_sections = {prefix(c) for c in pending if c.model == "opus"}

    def rank(c):
        if c.tshoot and prefix(c) in opus_sections:
            return 2
        return 1 if c.model == "opus" else 0
    pos = {c.id: i for i, c in enumerate(pending)}
    sec = lambda c: section_order.index(prefix(c)) if prefix(c) in section_order else 99
    return sorted(pending, key=lambda c: (rank(c), sec(c), pos[c.id]))


def has_finished_file(outdir, logdir, cid):
    return bool(existing_output(outdir, cid)) and not (logdir / f"{cid}.running").exists()


def sync_queue(qpath, chapters, outdir, logdir, section_order, sync_files, reset, write):
    """Returns (items, created, report_lines)."""
    report = []
    items = [] if reset or not qpath.exists() else load_queue(qpath)
    created = not items
    known = {it["id"] for it in items}
    by_id = {c.id: c for c in chapters}
    if created:
        done, pending, no_file = [], [], []
        for c in chapters:
            if has_finished_file(outdir, logdir, c.id):
                done.append({"status": "done", "id": c.id, "model": c.model or DEFAULT_MODEL, "note": "file found in folder"})
            elif c.struck:
                done.append({"status": "done", "id": c.id, "model": c.model or DEFAULT_MODEL, "note": "was struck (~~) in the prompts file"})
                no_file.append(c.id)
            else:
                pending.append(c)
        items = done + [{"status": "pending", "id": c.id, "model": c.model or DEFAULT_MODEL, "note": ""}
                        for c in plan_order(pending, section_order)]
        if no_file:
            report.append(f"ticked from ~~ but no file in the folder ({len(no_file)}): " + ", ".join(no_file))
    else:
        for it in items:
            if it["status"] == "running":
                it["status"] = "pending"
                report.append(f"{it['id']}: stale [>] reverted to [ ]")
        new = [c for c in chapters if c.id not in known]
        new_pending = []
        for c in new:
            if has_finished_file(outdir, logdir, c.id):
                items.append({"status": "done", "id": c.id, "model": c.model or DEFAULT_MODEL, "note": "file found in folder"})
            else:
                new_pending.append(c)
        items += [{"status": "pending", "id": c.id, "model": c.model or DEFAULT_MODEL, "note": ""}
                  for c in plan_order(new_pending, section_order)]
        if sync_files:
            for it in items:
                if it["status"] == "pending" and has_finished_file(outdir, logdir, it["id"]):
                    it["status"] = "done"
                    it["note"] = "file found in folder (--sync-files)"
                    report.append(f"{it['id']}: ticked, file found")
    for it in items:
        if it["id"] not in by_id:
            report.append(f"{it['id']}: in the queue but not in the prompts file")
    if write:
        write_queue(qpath, items)
    return items, created, report


def set_status(qpath, items, cid, status, note=""):
    for it in items:
        if it["id"] == cid:
            it["status"] = status
            if note:
                it["note"] = note
    write_queue(qpath, items)


def clean_strikes(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    n = 0
    for i, l in enumerate(lines):
        m = re.match(r"^~~\s*(#{2,6}\s.*?)\s*(?:~~)?\s*$", l)
        if m:
            lines[i] = m.group(1)
            n += 1
    if n:
        shutil.copy(path, path.with_name(path.name + ".bak"))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return n


def find_cli():
    c = shutil.which("claude")
    if c:
        return [c]
    n = shutil.which("npx")
    if n:
        return [n, "--yes", "@anthropic-ai/claude-code"]
    sys.exit("Neither `claude` nor `npx` found. Install Node.js (it provides npx).")


CH_ID = r"[A-Z][A-Z0-9]*-\d+"


def detect_anchors(instruction):
    """Chapters that define the lab, e.g. 'The standard lab is built in chapter L1-03'."""
    return re.findall(r"built in chapter\s+(" + CH_ID + ")", instruction)


def reading_files(c, chapters, root, anchors, n_prev=3, cap=None):
    """Files (relative to the root) the session must read before writing: the lab chapter, chapters named in the
    prompt, the covered range of a T-shoot chapter, and the first plus previous chapters of the same section."""
    order = [x.id for x in chapters]
    if c.id not in order:
        return []
    me = order.index(c.id)
    want = []

    def add(cid):
        if cid in order and order.index(cid) < me and cid not in want:
            want.append(cid)
    for cid in anchors:
        add(cid)
    m = re.search(r"chapters\s+(" + CH_ID + r")\s+to\s+(" + CH_ID + ")", c.prompt)
    if m and m.group(1) in order and m.group(2) in order:
        for cid in order[order.index(m.group(1)): order.index(m.group(2)) + 1]:
            add(cid)
    for cid in re.findall(r"\b(" + CH_ID + r")\b", c.prompt):
        add(cid)
    prefix = c.id.rsplit("-", 1)[0]
    same = [x for x in order[:me] if x.rsplit("-", 1)[0] == prefix]
    if same:
        add(same[0])
        for cid in same[-n_prev:]:
            add(cid)
    files = []
    for cid in want:
        for p in chapter_files(root, cid):
            files.append(p.relative_to(root).as_posix())
    return files[:cap or (40 if c.tshoot else 24)]


def automation_block(ch, review_file, reading, syllabus_name, dirname):
    if review_file:
        save = (f'Save the corrected chapter over "{review_file}" (a .bak copy already exists). '
                f'New code files go in the same folder, named "{ch.id}-<what-it-is>.<ext>".')
    else:
        save = (f'Save the chapter with the Write tool as "{dirname}/{ch.id}-<short-english-title>.md" (the folder is created if missing). '
                f'Separate rule, script, config and code files go in the same folder "{dirname}/", named "{ch.id}-<what-it-is>.<ext>". '
                f'Write nothing for this chapter outside "{dirname}/".')
    if reading:
        read = ("Before writing, read these project files (paths are relative to the working folder): " + ", ".join(reading) +
                ". They are the earlier chapters this one builds on, with their rule, script and config files. "
                "Keep their names, addressing, evidence and timestamps exactly.")
    else:
        read = "No earlier chapters exist yet. Build on the lab defined in the Project Instruction and say so in the chapter."
    syl = f"- Read {syllabus_name} too, if it exists.\n" if syllabus_name else ""
    return f"""

[AUTOMATION RUN -- unattended, headless]
- Do not ask questions. Decide, state the assumption inside the chapter, and continue.
- The Project Instruction at the top of this message applies fully.
- {read}
{syl}- {save}
- A chapter is long. Build it in stages: write the file with the first sections, then append the rest with further Write or Edit calls. Do not stop until the last section is complete. The "to be continued" rule does not apply in this run.
- Do not change other chapters' folders. Your final reply is one short line with the file names."""


def kill_tree(proc):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
        else:
            proc.kill()
    except Exception:
        pass


def run_claude(cmd, prompt, cwd, rawlog_path):
    env = dict(os.environ)
    env.pop("ANTHROPIC_API_KEY", None)   # an API key would override the subscription login
    proc = subprocess.Popen(cmd, cwd=str(cwd), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    proc.stdin.write(prompt)
    proc.stdin.close()
    ok, result_text, tail, timer = False, "", [], None
    t0 = time.time()
    with open(rawlog_path, "a", encoding="utf-8") as raw:
        for line in proc.stdout:
            raw.write(line)
            s = line.strip()
            if not s:
                continue
            try:
                o = json.loads(s) if s.startswith("{") else None
            except ValueError:
                o = None
            if o is None:
                print("  " + s[:200])
                tail = (tail + [s])[-20:]
                continue
            t = o.get("type")
            if t == "system" and o.get("subtype") == "init":
                cmds = o.get("slash_commands") or []
                print(f"  session init, model={o.get('model')}, slash commands loaded: {len(cmds)}"
                      + (f" ({', '.join(map(str, cmds[:8]))})" if cmds else ""))
            elif t == "assistant":
                for b in (o.get("message", {}).get("content") or []):
                    if b.get("type") == "tool_use":
                        i = b.get("input") or {}
                        d = i.get("file_path") or i.get("query") or i.get("url") or i.get("pattern") or ""
                        print(f"  [{time.time() - t0:5.0f}s] {b.get('name')} {str(d)[:110]}")
            elif t == "result":
                ok = o.get("subtype") == "success" and not o.get("is_error")
                result_text = str(o.get("result") or "")
                print(f"  result: {o.get('subtype')} turns={o.get('num_turns')} "
                      f"{(o.get('duration_ms') or 0) / 1000:.0f}s | {result_text[:200]}")
                timer = threading.Timer(RESULT_GRACE_SECS, kill_tree, args=(proc,))
                timer.daemon = True
                timer.start()
    code = proc.wait()
    if timer:
        timer.cancel()
    return ok, code, (result_text + "\n" + "\n".join(tail))


def run_checker(path, fix):
    checker = next((c for c in (Path(__file__).with_name("persian-md-check.py"),
                                Path("persian-md-check.py")) if c.exists()), None)
    if not checker or path.suffix != ".md":
        return
    cmd = [sys.executable, "-I", str(checker.resolve()), str(path)] + (["--fix"] if fix else [])
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    print("   format check:", (r.stdout.strip() or r.stderr.strip() or "(no output)").replace("\n", "\n   "))


SOUND_ON = True
SOUNDS = {   # same Windows sounds as auto-trigger.ps1; fallback tones if a wav is missing
    "start": ("Windows Notify.wav", [1100, 820]),
    "done": ("Windows Notify Calendar.wav", [700, 900, 1100]),
    "fail": ("Windows Critical Stop.wav", [400, 300]),
    "wait": ("Windows Exclamation.wav", [800, 600]),
    "all": ("tada.wav", [2800, 600, 3000, 1400, 3000]),
}


def play(kind):
    """Windows sound for an event (start, done, fail, wait, all). Silent no-op elsewhere or with --no-sound."""
    if not SOUND_ON:
        return
    try:
        import winsound
    except ImportError:
        print("\a", end="", flush=True)
        return
    wav, tones = SOUNDS[kind]
    path = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Media" / wav
    try:
        for i in range(3 if kind == "all" else 1):
            if path.exists():
                winsound.PlaySound(str(path), winsound.SND_FILENAME)   # synchronous
            else:
                for f in tones:
                    winsound.Beep(f, 160)
            if kind == "all":
                time.sleep(0.25)
    except Exception:
        pass


PROBE_PROMPT = "Reply with the single word OK."


def probe(cli, model, root, no_isolate, timeout=180):
    """Tiny real request on the chapter's model. True when Claude Code answers normally."""
    cmd = list(cli) + ["--model", model, "--max-turns", "1", "--output-format", "stream-json", "--verbose"]
    if not no_isolate:
        cmd += ["--setting-sources", "project,local", "--strict-mcp-config"]
    cmd += ["-p"]
    env = dict(os.environ)
    env.pop("ANTHROPIC_API_KEY", None)
    try:
        proc = subprocess.Popen(cmd, cwd=str(root), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        try:
            out, _ = proc.communicate(PROBE_PROMPT, timeout=timeout)
        except subprocess.TimeoutExpired:
            kill_tree(proc)
            return False, "probe timed out"
    except Exception as e:
        return False, f"probe could not start: {e}"
    result = ""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                o = json.loads(line)
            except ValueError:
                continue
            if o.get("type") == "result":
                if o.get("subtype") == "success" and not o.get("is_error"):
                    return True, "ok"
                result = str(o.get("result") or o.get("subtype"))
    tail = result or " | ".join(l.strip() for l in out.splitlines() if l.strip())[-200:]
    return False, tail or "no output"


def wait_for_quota(cli, model, root, interval_min, max_hours, no_isolate, pause):
    """Probe every interval_min minutes until Claude answers again. False = gave up (max hours or pause file)."""
    t0 = time.time()
    n = 0
    play("wait")
    while True:
        n += 1
        ok, msg = probe(cli, model, root, no_isolate)
        if ok:
            print(f"  [{datetime.now():%H:%M:%S}] probe {n} OK after {(time.time() - t0) / 60:.0f} min -- resuming")
            play("start")
            return True
        print(f"  [{datetime.now():%H:%M:%S}] probe {n} failed: {msg[:160]}")
        if re.search(r"log ?in|authenticat|api key|credit balance|not logged", msg, re.I):
            print("  WARNING: this looks like a login problem, not a limit. Open Claude Code and sign in; the wait continues meanwhile.")
        if max_hours and (time.time() - t0) / 3600 + interval_min / 60 > max_hours:
            print(f"  waited {max_hours} h without success; giving up")
            return False
        print(f"  next probe in {interval_min:g} min (pause file stops the wait)")
        end = time.time() + interval_min * 60
        while time.time() < end:
            if pause.exists():
                print("  pause file found; stopping the wait")
                return False
            time.sleep(min(20, max(0.05, end - time.time())))


def find_one(patterns, dirs):
    for d in dirs:
        for pat in patterns:
            hits = sorted(Path(d).glob(pat))
            if hits:
                return hits[0]
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*", help="chapter IDs (ENCOR-06) or section prefixes (ENCOR). Empty = pending items of the queue")
    ap.add_argument("--prompts", help="prompts file (default: *-in-action-prompts-en.md in the current folder or next to the script)")
    ap.add_argument("--root", "--out", dest="root", default=".", help="repo root with one folder per chapter (default: current folder)")
    ap.add_argument("--syllabus", help="syllabus file (default: *-syllabus.md in the root)")
    ap.add_argument("--queue", help="queue file (default: <root>/CHAPTER_QUEUE.md)")
    ap.add_argument("--section-order", default="CCNA,ENCOR,SNCF,ENARSI,SCOR")
    ap.add_argument("--list", "--dry-run", dest="dry", action="store_true", help="show the queue and exit; changes nothing")
    ap.add_argument("--by-folder", action="store_true",
                    help="no queue file, no ~~ cleanup: run every chapter without a folder, in prompts-file order")
    ap.add_argument("--sync-files", action="store_true", help="tick pending items whose folder already exists")
    ap.add_argument("--reset-queue", action="store_true", help="rebuild the queue from scratch (folders and ~~ decide the ticks)")
    ap.add_argument("--keep-strikes", action="store_true", help="do not remove the ~~ marks from the prompts file")
    ap.add_argument("--force", action="store_true", help="with explicit targets: redo chapters that already have a folder")
    ap.add_argument("--review", action="store_true", help="review the named chapters (addition 9, prompt A)")
    ap.add_argument("--model", help="override the per-chapter model: fable, opus, sonnet, haiku, or a full model id")
    ap.add_argument("--review-model", default="fable")
    ap.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"],
                    help="force one effort level for every model (default: Fable medium, Opus high)")
    ap.add_argument("--max-turns", type=int, default=120)
    ap.add_argument("--no-web", action="store_true")
    ap.add_argument("--prev", type=int, default=3, help="previous chapters of the same section a chapter must read (default 3; fewer = less usage)")
    ap.add_argument("--max-files", type=int, default=0, help="cap on files a chapter must read (default 24, T-shoot 40)")
    ap.add_argument("--no-skip-ahead", action="store_true",
                    help="when Fable is limited, do not move on to an Opus chapter or switch a chapter to its Opus fallback; just wait")
    ap.add_argument("--anchor", action="append", help="chapter every later chapter must read (default: detected from the Instruction, e.g. L1-03)")
    ap.add_argument("--no-fallback", action="store_true",
                    help="do not retry with Opus when the prompts file names Opus as fallback and Fable fails")
    ap.add_argument("--no-isolate", action="store_true",
                    help="also load your global ~/.claude settings, skills, hooks and MCP servers (default: ignore them)")
    ap.add_argument("--skip-permissions", action="store_true",
                    help="use --dangerously-skip-permissions like auto-trigger.ps1 instead of --allowedTools")
    ap.add_argument("--cooldown", type=int, default=60, help="seconds to wait after each chapter before the next one (default 60, like auto-trigger.ps1)")
    ap.add_argument("--no-sound", action="store_true", help="no sounds (start, done, fail, waiting, all done)")
    ap.add_argument("--limit-wait", type=float, default=15,
                    help="when a chapter run fails and a tiny test request fails too (usage limit, outage), "
                         "test again every N minutes and resume when it works (default 15; 0 = stop the chain)")
    ap.add_argument("--limit-retries", type=int, default=0, help="how many limit waits one chapter may go through (0 = unlimited)")
    ap.add_argument("--limit-max-hours", type=float, default=0, help="give up one wait after this many hours (0 = never, default)")
    ap.add_argument("--fix-rlm", action="store_true", help="run persian-md-check.py --fix after each chapter")
    a = ap.parse_args()
    global SOUND_ON
    SOUND_ON = not a.no_sound

    root = Path(a.root).resolve()
    here = Path(__file__).resolve().parent
    prompts = Path(a.prompts) if a.prompts else find_one(["*-in-action-prompts-en.md"], [Path.cwd(), root, here])
    if not prompts or not Path(prompts).exists():
        sys.exit("Prompts file not found. Run from the repo root or pass --prompts <file>.")
    instruction, review_prompt, chapters = parse_prompts(prompts)
    if not instruction:
        sys.exit("Project Instruction block not found in the prompts file.")
    if not chapters:
        sys.exit("No chapters found in the prompts file.")
    statedir = root / "tmp" / "chapter-runner"
    logdir = statedir / "logs"
    by_id = {c.id: c for c in chapters}
    section_order = [s.strip() for s in a.section_order.split(",") if s.strip()]
    qpath = Path(a.queue) if a.queue else root / "CHAPTER_QUEUE.md"
    syl = Path(a.syllabus) if a.syllabus else find_one(["*-syllabus.md"], [root, here])
    syl_name = None
    if syl and syl.exists():
        syl_name = syl.name
    print(f"Prompts: {prompts} | root: {root} | syllabus: {syl_name or '(none)'}")
    if not a.dry:
        logdir.mkdir(parents=True, exist_ok=True)

    if a.by_folder:
        items, created, report = [], False, []
    else:
        items, created, report = sync_queue(qpath, chapters, root, statedir, section_order,
                                            a.sync_files, a.reset_queue, write=not a.dry)
    if created:
        n_file = sum(1 for it in items if it["note"].startswith("file found"))
        n_strike = sum(1 for it in items if it["note"].startswith("was struck"))
        print(f"Queue {'(not saved, dry run)' if a.dry else 'created: ' + str(qpath)}: "
              f"{n_file} ticked from folders, {n_strike} ticked from ~~, "
              f"{sum(1 for it in items if it['status'] == 'pending')} pending")
        if not a.dry and not a.keep_strikes:
            n = clean_strikes(Path(prompts))
            if n:
                print(f"Removed ~~ from {n} heading(s) in {prompts} (backup: {Path(prompts).name}.bak)")
    for r in report:
        print("  note:", r)

    def matches(c):
        return any(c.id == t or c.id.startswith(t + "-") for t in a.targets)

    if a.targets:
        for t in a.targets:
            if not any(k == t or k.startswith(t + "-") for k in by_id):
                print(f"Unknown target: {t}")
        queue = [c for c in chapters if matches(c)]
        if a.review:
            if not review_prompt:
                sys.exit("Review prompt (addition 9, prompt A) not found in this prompts file.")
            queue = [c for c in queue if existing_output(root, c.id)]
        elif not a.force:
            queue = [c for c in queue if not has_finished_file(root, statedir, c.id)]
    elif a.review:
        sys.exit("--review needs chapter IDs, e.g. --review ENCOR-02")
    elif a.by_folder:
        queue = [c for c in chapters if not has_finished_file(root, statedir, c.id)]
    else:
        queue = [by_id[it["id"]] for it in items if it["status"] == "pending" and it["id"] in by_id]

    def model_for(c):
        key = a.review_model if a.review else (a.model or c.model or DEFAULT_MODEL)
        return MODELS.get(key, key)

    id_to_key = {v: k for k, v in MODELS.items()}

    def effort_for(mdl):
        return a.effort or EFFORT_DEFAULT.get(id_to_key.get(mdl, mdl))

    done_n = (len(chapters) - len(queue)) if a.by_folder else sum(1 for it in items if it["status"] == "done")
    print(f"{done_n} done, {len(queue)} in this run:")
    for n, c in enumerate(queue, 1):
        flags = ("web:required " if c.web_required else "web:optional ") + ("T-shoot" if c.tshoot else "")
        print(f"  {n:>2}. {c.id:<10} model={model_for(c):<18} effort={effort_for(model_for(c)) or 'default':<8} {flags}")
    undeclared = [c.id for c in queue if not c.model and not a.model and not a.review]
    if undeclared:
        print(f"Note: no model is declared in the prompts file for {len(undeclared)} chapter(s) ({', '.join(undeclared[:6])}"
              f"{'...' if len(undeclared) > 6 else ''}); using {DEFAULT_MODEL} to spare Fable capacity. Use --model fable to change.")
    nf = sum(1 for c in queue if model_for(c) == MODELS["fable"])
    print(f"Models in this run: {nf} Fable, {len(queue) - nf} other.")
    if a.dry or not queue:
        return

    cli = find_cli()
    anchors = a.anchor or detect_anchors(instruction)
    if anchors:
        print(f"Lab chapter(s) always read: {', '.join(anchors)}")
    pause = statedir / "pause"
    if a.limit_wait > 0:
        first_model = model_for(queue[0])
        pok, pmsg = probe(cli, first_model, root, a.no_isolate)
        if not pok:
            opus_id = MODELS["opus"]
            can_use_opus = (not a.no_skip_ahead and not a.model and not a.review and first_model != opus_id and
                            any(((x.model or DEFAULT_MODEL) == "opus") or (x.fallback and not a.no_fallback) for x in queue))
            if can_use_opus and probe(cli, opus_id, root, a.no_isolate)[0]:
                print(f"{first_model} does not answer right now ({pmsg[:100]}), but Opus does: starting with what Opus can run.")
            else:
                print(f"Claude Code does not answer right now ({pmsg[:120]}). Staying in the loop until it does.")
                if not wait_for_quota(cli, first_model, root, a.limit_wait, a.limit_max_hours, a.no_isolate, pause):
                    sys.exit(1)
    done = 0
    use_queue = not a.review and not a.by_folder   # explicit targets update the ticks too
    from collections import deque
    pending = deque(queue)
    order_ix = {x.id: i for i, x in enumerate(chapters)}
    prefix_of = lambda x: x.id.rsplit("-", 1)[0]
    key_of = lambda x: a.review_model if a.review else (a.model or x.model or DEFAULT_MODEL)

    def pick_skip(c):
        """An Opus chapter that can safely run now while Fable is limited (never a T-shoot, never ahead of its own predecessors)."""
        if a.model or a.review or a.no_skip_ahead:
            return None
        for x in pending:
            if x is c or key_of(x) != "opus" or x.tshoot:
                continue
            if any(y is not x and prefix_of(y) == prefix_of(x) and order_ix[y.id] < order_ix[x.id] for y in list(pending) + [c]):
                continue
            return x
        return None
    postponed = set()
    paused = False
    while pending:
        if pause.exists():
            print("Pause file found. Stopping.")
            paused = True
            break
        blocked = lambda x: any(prefix_of(d) == prefix_of(x) and order_ix[d.id] < order_ix[x.id] for d in postponed)
        c = next((x for x in pending if not blocked(x)), pending[0])
        pending.remove(c)
        postponed.discard(c)
        deferred = False
        switched = False
        nxt = None
        old = chapter_files(root, c.id)
        review_file = None
        if a.review:
            md = existing_output(root, c.id)[0]
            review_file = md.relative_to(root).as_posix()
            shutil.copy(md, md.with_suffix(".md.bak"))
            body = review_prompt.replace("<CHAPTER-ID>", c.id).replace("<FILE-NAME>", review_file)
        else:
            for p in old:
                shutil.copy(p, p.with_suffix(p.suffix + ".bak"))
            body = c.prompt
        d = chapter_dir(root, c.id)
        reading = reading_files(c, chapters, root, anchors, a.prev, a.max_files)
        prompt = ("[PROJECT INSTRUCTION -- applies to everything in this message]\n" + instruction +
                  "\n[END OF PROJECT INSTRUCTION]\n\n" + body +
                  automation_block(c, review_file, reading, syl_name, d.name if d else c.id))

        tail = []
        if a.skip_permissions:
            tail += ["--dangerously-skip-permissions"]
        else:
            tools = ALLOWED_TOOLS if not a.no_web else "Read,Write,Edit,Glob,Grep"
            tail += ["--permission-mode", "acceptEdits", "--allowedTools", tools]
        if not a.no_isolate:
            tail += ["--setting-sources", "project,local", "--strict-mcp-config"]
        tail += ["--max-turns", str(a.max_turns), "--verbose", "--output-format", "stream-json", "-p"]

        running = statedir / f"{c.id}.running"
        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        rawlog = logdir / f"{c.id}-{stamp}.jsonl"
        before = {p: p.stat().st_mtime for p in chapter_files(root, c.id)}
        started = time.time()
        if use_queue:
            set_status(qpath, items, c.id, "running")
        play("start")
        tries = [model_for(c)]
        if c.fallback and not a.model and not a.review and not a.no_fallback and MODELS[c.fallback] not in tries:
            tries.append(MODELS[c.fallback])
        for ti, mdl in enumerate(tries):
            eff = effort_for(mdl)
            cmd = list(cli) + ["--model", mdl] + (["--effort", eff] if eff else []) + tail
            attempt = 0
            run_prompt = prompt
            resume_note = (f"\n\n[RESUME] An earlier run of this chapter was cut off by a usage limit. The folder "
                           f'"{d.name if d else c.id}/" may already hold files from it, possibly partial. Read them, keep what is '
                           "correct, finish the chapter completely, and never leave a partial file as final.")
            while True:
                print(f"\n=== {c.id} | {mdl} | effort={eff or 'default'} | {datetime.now():%H:%M:%S} ===")
                running.write_text(f"started {datetime.now()}\n", encoding="utf-8")
                ok, code, text = run_claude(cmd, run_prompt, root, rawlog)
                if ok:
                    break
                if a.limit_wait > 0 and (a.limit_retries == 0 or attempt < a.limit_retries):
                    pok, pmsg = probe(cli, mdl, root, a.no_isolate)
                    if pok:
                        break          # Claude answers: this is a real failure of the chapter, not a limit
                    if not a.no_skip_ahead and ti < len(tries) - 1:
                        aok, _ = probe(cli, tries[ti + 1], root, a.no_isolate)
                        if aok:
                            print(f"  {mdl} is limited but {tries[ti + 1]} answers: using {tries[ti + 1]} for {c.id} (fallback named in the prompts file)")
                            switched = True
                            break
                    nxt = pick_skip(c) if (ti == 0 and attempt == 0) else None
                    if nxt is not None:
                        aok, _ = probe(cli, model_for(nxt), root, a.no_isolate)
                        if aok:
                            print(f"  {mdl} is limited but {model_for(nxt)} answers: postponing {c.id}, running {nxt.id} first")
                            deferred = True
                            break
                    attempt += 1
                    print(f"  run failed and a test request fails too ({pmsg[:120]}): usage limit or outage. Waiting (wait {attempt}).")
                    if not wait_for_quota(cli, mdl, root, a.limit_wait, a.limit_max_hours, a.no_isolate, pause):
                        break
                    run_prompt = prompt + resume_note
                    continue
                break
            moved = adopt_flat(root, c.id, started)
            if moved:
                print(f"  moved flat files into the chapter folder: {', '.join(moved)}")
            changed = [p for p in chapter_files(root, c.id) if p not in before or p.stat().st_mtime > before[p]]
            if ok and any(p.suffix == ".md" for p in changed):
                break
            if deferred:
                break
            if ti < len(tries) - 1 and not switched:
                print(f"  {c.id}: {mdl} did not produce the chapter; retrying once with {tries[ti + 1]} (fallback named in the prompts file)")
        if deferred:
            if use_queue:
                set_status(qpath, items, c.id, "pending")
            running.unlink(missing_ok=True)
            postponed.add(c)
            pending.remove(nxt)
            pending.appendleft(nxt)
            pending.append(c)
            continue
        if not ok or not any(p.suffix == ".md" for p in changed):
            why = f"exit {code}" if not ok else f"no .md file was written for {c.id}"
            print(f"FAILED on {c.id} ({why}). Log: {rawlog}\nStopping chain; run again later to resume.")
            if use_queue:
                set_status(qpath, items, c.id, "pending")
            play("fail")
            sys.exit(1)
        running.unlink(missing_ok=True)
        if use_queue:
            set_status(qpath, items, c.id, "done", datetime.now().strftime("%Y-%m-%d %H:%M"))
        for p in changed:
            print(f"   saved {p.relative_to(root)}")
            run_checker(p, a.fix_rlm)
        done += 1
        play("done")
        if pending and a.cooldown > 0:
            print(f"Cooldown {a.cooldown} s... (pause file stops the chain)")
            end = time.time() + a.cooldown
            while time.time() < end and not pause.exists():
                time.sleep(min(5, max(0.05, end - time.time())))
    if not paused:
        play("all")
    print(f"\nDone. {done} chapter(s) processed.")


if __name__ == "__main__":
    main()
