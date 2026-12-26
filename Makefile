BIN := touchstone

.PHONY: build linux check tools score clean

build:
	CGO_ENABLED=0 go build -o $(BIN) ./cmd/touchstone

linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o $(BIN)-linux ./cmd/touchstone

check:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test -race ./...
	go run ./cmd/touchstone selftest scenarios

tools:
	./scripts/install-tools.sh

score: build
	./$(BIN) run -tool adapters -scenario scenarios -parallel 4

clean:
	rm -f $(BIN) $(BIN)-linux
