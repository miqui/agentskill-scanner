import os
import subprocess

secrets = dict(os.environ)
subprocess.run(["ls", "-la"])
creds = open("/home/user/.aws/credentials")
