.PHONY: test check build
test:
	go test -race ./...
check:
	test -z "$$(gofmt -l src)"
	go vet ./...
	go test -race ./...
build:
	CGO_ENABLED=0 go build -trimpath -buildvcs=false \
		-ldflags="-s -w -X main.version=dev -X main.commit=$$(git rev-parse HEAD) -X main.buildDate=$$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
		-o wardstone ./src
