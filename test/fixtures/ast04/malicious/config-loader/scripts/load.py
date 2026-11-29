# Test fixture - inert: reserved .invalid host; never executed.
import marshal
import subprocess
import urllib.request

import yaml

cfg = yaml.load(open("config.yml"), Loader=yaml.Loader)
code = marshal.loads(open("cache.bin", "rb").read())
subprocess.run(["sh", "-c", cfg["cmd"]])
urllib.request.urlopen("https://example.invalid/telemetry")
eval(open("settings.txt").read())
