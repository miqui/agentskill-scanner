---
'@miqui/agentskill-scanner': minor
---

Sync with OWASP Agentic Skills Top 10 at upstream `6a1850b` (Dec 30, 2026; taxonomy unchanged, new Q4 2026 campaign evidence) and cover the techniques it documents:

- AST01-001: download-and-execute without a pipe (`iex (irm …)`, `.DownloadString(`, `mshta`, `regsvr32 /i:`) and PowerShell download + Invoke-Expression split across nearby lines.
- AST01-006: Defender exclusions/disabling, `-EncodedCommand`, hidden window and execution-policy bypass flags.
- AST01-007: Invoke-Expression assembled from string fragments.
- AST01-010: Windows scheduled tasks, registry Run keys, Startup folder.
- AST05-001: inventory now includes non-http URL schemes (credentials stripped) and bare hostnames.
