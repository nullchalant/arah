BINARY := arah

.PHONY: setup build run clean vet fmt

setup:
	./install.sh

build:
	go build -trimpath -ldflags "-s -w" -o $(BINARY) .

vet:
	go vet ./...

fmt:
	gofmt -w .

clean:
	rm -f $(BINARY)
	rm -rf arah-out

# usage: make run T=https://example.com
run: build
	./$(BINARY) -u $(T) --authorized
