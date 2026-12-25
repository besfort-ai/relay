# fast: what the pull request workflow (ci.yml) runs.
# check: everything full.yml runs, locally. Needs golangci-lint and govulncheck
# on PATH (brew install golangci-lint; go install golang.org/x/vuln/cmd/govulncheck@v1.11.0).

.PHONY: fast check docs release

fast:
	go build ./...
	go vet ./...
	scripts/wording.sh
	go test -short ./...

check:
	go mod verify
	test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	go vet ./...
	scripts/wording.sh
	go test -race -count=1 -timeout 30m ./...
	go test -run=NONE -fuzz=FuzzCheck -fuzztime=20s ./internal/guard
	go test -run=NONE -fuzz=FuzzIPMaskToPrefix -fuzztime=10s ./connectors/fortigate
	go test -run=NONE -fuzz=FuzzBackup -fuzztime=10s ./connectors/fortigate
	go test -run=NONE -fuzz=FuzzParse -fuzztime=10s ./pkg/link
	GOOS=windows GOARCH=amd64 go build ./...
	GOOS=darwin GOARCH=arm64 go build ./...
	GOOS=linux GOARCH=arm64 go build ./...
	golangci-lint run ./...
	govulncheck ./...
	scripts/third-party-notices.sh --check
	go test -count=1 ./...

# docs: writes docs/checks.md and docs/devices.md from the code.
docs:
	BESFORT_WRITE_DOCS=1 go test -count=1 -run "TestChecksPage|TestDevicesPage" ./cmd/besfort

# release: builds the files of a release into dist/, for example make release VERSION=v0.1.0
release:
	scripts/release.sh "$(VERSION)"
