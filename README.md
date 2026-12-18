# logredactor

Small CLI that removes common secrets from logs. It reads stdin by default or a log file path.

```text
type app.log | logredactor
logredactor app.log
logredactor -json app.log
logredactor --rules token,password app.log
go test ./...
```

The default rules cover passwords, tokens, secrets, API keys, and authorization values.
Use `--rules` to select a comma-separated subset of these rules.

Available rules also include `cookie`, `client-secret`, and `private-key` for
common web and infrastructure credentials.

Input is processed line by line and supports log lines up to 4 MiB.
