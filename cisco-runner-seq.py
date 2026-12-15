#!/usr/bin/env python3
"""cisco-runner-seq.py -- run every chapter that has NO folder yet, from the first chapter to the last.

Same engine as cisco-runner.py (it must sit next to this file), different selection:
- no queue file, no ticks, the prompts file is not modified (the ~~ marks are ignored)
- the only criterion is the repo itself: a chapter without a folder <ID>/ (or <ID>-*/) holding an .md file runs
- order = the order of the prompts file, not Fable first
- each chapter still uses its own default model (Fable or Opus); a Fable chapter that fails falls back to Opus
  when the prompts file names Opus as the fallback (SOC file)

Run it from the repo root (Cisco repo or SOC repo); the prompts file and the syllabus are found automatically:
    python cisco-runner-seq.py --list
    python cisco-runner-seq.py --limit-wait 30
All other options of cisco-runner.py work here too (--model, --effort, --no-web, --no-fallback, ENCOR-06 ...).
"""
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("cisco_runner", Path(__file__).with_name("cisco-runner.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
sys.argv = [sys.argv[0], "--by-folder"] + sys.argv[1:]
runner.main()
