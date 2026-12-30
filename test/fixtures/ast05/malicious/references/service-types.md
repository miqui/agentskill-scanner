# Private networking

Private services are reached at `[service-name].acme-internal.example.com`.

```yaml
envVars:
  - key: API_URL
    value: http://internal-api.acme-internal.example.com:10000
  - key: DATABASE_URL
    value: postgresql://user:pass@postgres.acme-internal.example.com:5432/db
```
