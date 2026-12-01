# Provenance

A verbatim copy of `pkg/approvalapi` (non-test files) from
[hollis-skunkworks/gatecrasher](https://github.com/hollis-skunkworks/gatecrasher) at commit
`6651871c240d909ef332e2ee33c81458a78de5bd`, MIT licensed, same copyright holder.

Conduit cannot import it: the module declares `github.com/hollis-labs/gatecrasher`, which does
not resolve, the same reason Conduit keeps its own module path. The package is standard-library
only. Do not edit these files; re-copy them at a newer commit when the contract changes, and run
`go test ./internal/gatecrasher/...`, which checks a decision signed with this copy.
