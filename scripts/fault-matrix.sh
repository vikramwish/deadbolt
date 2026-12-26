#!/bin/sh
set -eu

echo "==> 1. Vet and dependency audit (stdlib-only check)"
go vet ./...
EXTERNAL_DEPS="$(go list -m all | tail -n +2)"
if [ -n "$EXTERNAL_DEPS" ]; then
  echo "ERROR: unexpected third-party module dependencies: $EXTERNAL_DEPS"
  exit 1
fi
echo "OK: zero third-party module dependencies"

echo "==> 2. Full race-detector test suite (incl. 16-combo layer matrix, reference model, bounded sequences, faults)"
go test -race -count=1 -v ./internal/harness -run 'TestSmallestFalseSuccessRepro|TestReproAllDefects|TestLayerIndependence16Matrix|TestDegradedAndCorrelatedFailures|TestBoundedSequencesAndRecoveryModel|TestSeededStateMachine|TestPersistenceFaultsAndRetries'
go test -race -count=1 ./...

echo "==> 3. Bounded fuzz runs"
go test -fuzz=FuzzShellParserAndPolicy -fuzztime=5s -run='^$' ./internal/harness
go test -fuzz=FuzzLedgerVerify -fuzztime=5s -run='^$' ./internal/harness
go test -fuzz=FuzzEnvelopeDecrypt -fuzztime=5s -run='^$' ./internal/crypto
go test -fuzz=FuzzAssertionLexers -fuzztime=5s -run='^$' ./internal/policy

echo "==> 4. Cross-platform build check (linux/amd64, darwin/arm64, windows/amd64)"
TMP_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_OUT"' EXIT
GOOS=linux GOARCH=amd64 go build -o "$TMP_OUT/deadbolt-linux" ./cmd/deadbolt
GOOS=windows GOARCH=amd64 go build -o "$TMP_OUT/deadbolt-win.exe" ./cmd/deadbolt
GOOS=darwin GOARCH=arm64 go build -o "$TMP_OUT/deadbolt-mac" ./cmd/deadbolt
echo "OK: all 3 platform binaries built cleanly"
