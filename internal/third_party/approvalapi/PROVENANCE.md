# Provenance

A verbatim copy of `pkg/approvalapi` (non-test files) from
[hollis-skunkworks/gatecrasher](https://github.com/hollis-skunkworks/gatecrasher) at commit
`9f4b04d651d6b2fce725f6b3f9f706be798c5980`, MIT licensed, same copyright holder.

Conduit cannot import it: the module declares `github.com/hollis-labs/gatecrasher`, which does
not resolve, the same reason Conduit keeps its own module path. The package is standard-library
only. Do not edit these files; re-copy them at a newer commit when the contract changes, and run
`go test ./internal/gatecrasher/...`, which checks a decision signed with this copy.
