BINARY := arah

.PHONY: setup update build run clean vet fmt

setup:
	./install.sh

# update an existing clone (and optionally the installed copy)
# usage: make update BIN_DIR=~/.local/bin
update:
	git pull --ff-only
	./install.sh $(if $(BIN_DIR),--bin-dir $(BIN_DIR),)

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
