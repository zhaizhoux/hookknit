# Contributing to hookknit

Thank you for your interest in contributing to `hookknit`!

## Guidelines

1. Keep the project **zero external dependencies** (Go 1.22+ standard library only).
2. Add or update unit tests in `internal/hooks/` and `cmd/hookknit/` for any new rule or CLI option.
3. Verify locally before opening a pull request:

```bash
gofmt -l .
go vet ./...
go test -count=1 -race -cover ./...
./scripts/smoke.sh
```
