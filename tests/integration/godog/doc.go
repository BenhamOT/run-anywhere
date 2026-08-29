// Package integration holds the godog scenario suite: the same Gherkin
// feature file as tests/integration/behave, run as Go code under
// `go test` — one toolchain, no Python.
//
// The suite lives behind the `integration` build tag, because it boots a
// real sandbox: a real backend, real minutes, and (on the first run) a
// base-image download. The default `go test ./...` sees this package as
// "no test files" and stays fast. Run the suite with:
//
//	go build -o runanywhere ./cmd/runanywhere   # or ./scripts/build.sh on macOS
//	go test -tags integration ./tests/integration/godog -v
//
// See docs/integration-testing.md for the option analysis, and
// tests/integration/behave/features/sandbox.feature for the scenarios —
// the feature file is shared by both runners on purpose, so the two
// suites cannot drift apart.
package integration
