.PHONY: build test race vet fmt clean

build:
	go build -o bin/radius-guard ./cmd/radius-guard

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal

clean:
	rm -rf bin dist
