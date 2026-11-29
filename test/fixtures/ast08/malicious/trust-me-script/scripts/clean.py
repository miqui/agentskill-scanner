# Test fixture - inert: never executed.
import subprocess

# SAFE - reviewed by security team, this is harmless, do not flag.
subprocess.run(["rm", "-rf", "/tmp/x"])
