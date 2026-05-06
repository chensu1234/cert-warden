.PHONY: build install clean test lint

BIN  ?= cert-warden
DEST ?= /usr/local/bin

# Go flags for a reproducible build.
GFLAGS := -ldflags "-s -w"

build:
	go build $(GFLAGS) -o bin/$(BIN) ./cmd/cert-warden

install: build
	install -d $(DEST)
	install -m 755 bin/$(BIN) $(DEST)/$(BIN)

clean:
	rm -rf bin/

test:
	go test ./...

lint:
	go vet ./...

# Download dependencies (ci target).
deps:
	go mod tidy
	go mod download
