import sys

from triage.cli import app

# Windows consoles default to a legacy code page; make Markdown bullets etc. render.
for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

app(prog_name="triage")
