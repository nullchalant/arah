BINARY := arah

.PHONY: build run clean vet fmt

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
