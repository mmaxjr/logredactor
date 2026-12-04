# logredactor

Small CLI that removes common secrets from logs. It reads stdin by default or a log file path.

```text
type app.log | logredactor
logredactor app.log
logredactor -json app.log
go test ./...
```

The default rules cover passwords, tokens, secrets, API keys, and authorization values.
