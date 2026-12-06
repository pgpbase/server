# pgpbase server Makefile
#
# Common entry points:
#   make build       — compile all binaries into ./bin/
#   make test        — go test ./...
#   make certs       — generate ./tls/ca.crt + ./tls/server.{crt,key}
#   make run         — start all three server processes in the background, log to ./logs/
#   make stop        — kill them
#   make clean       — remove ./bin/, ./logs/, ./state/
#   make distclean   — clean + remove ./tls/

BIN_DIR  := bin
TLS_DIR  := tls
LOG_DIR  := logs
STATE_DIR := state

BINARIES := api kbfs chat integration-test openapi-extract

UPSTREAM_ROOT ?= ../client

.PHONY: all build client test certs run stop clean distclean help spec test-integration $(BIN_DIR)/keybase $(BIN_DIR)/kbfsfuse

all: build

help:
	@grep -E '^[a-zA-Z_-]+:.*?#' Makefile | sed 's/:.*#/\t/' | column -t -s "	"

build: $(addprefix $(BIN_DIR)/, $(BINARIES))

$(BIN_DIR)/api: $(shell find cmd/api -name '*.go') go.mod go.sum
	@mkdir -p $(BIN_DIR)
	go build -o $@ ./cmd/api

$(BIN_DIR)/kbfs: $(shell find cmd/kbfs -name '*.go') go.mod go.sum
	@mkdir -p $(BIN_DIR)
	go build -o $@ ./cmd/kbfs

$(BIN_DIR)/chat: $(shell find cmd/chat -name '*.go') go.mod go.sum
	@mkdir -p $(BIN_DIR)
	go build -o $@ ./cmd/chat

$(BIN_DIR)/openapi-extract: $(shell find tools/openapi-extract -name '*.go') go.mod go.sum
	@mkdir -p $(BIN_DIR)
	go build -o $@ ./tools/openapi-extract

$(BIN_DIR)/integration-test: $(shell find cmd/integration-test -name '*.go') go.mod go.sum
	@mkdir -p $(BIN_DIR)
	go build -o $@ ./cmd/integration-test

# Builds the upstream `keybase` daemon from the pinned worktree. The build is
# run from inside $(UPSTREAM_ROOT)/go so it picks up the upstream module's
# go.mod/go.sum — many transitive deps (PGP, Stellar, KBFS internals) are
# absent from this repo's go.sum since the server binaries don't import them.
$(BIN_DIR)/keybase:
	@mkdir -p $(BIN_DIR)
	@echo "building keybase daemon from $(UPSTREAM_ROOT)/go/keybase (this can take a few minutes)"
	cd $(UPSTREAM_ROOT)/go && go build -o $(CURDIR)/$(BIN_DIR)/keybase ./keybase

# kbfsfuse lets a hand-driven client (scripts/kb-client.sh) use KBFS against
# the kbfs server; run with -mount-type=none, so no FUSE is needed.
$(BIN_DIR)/kbfsfuse:
	@mkdir -p $(BIN_DIR)
	cd $(UPSTREAM_ROOT)/go && go build -o $(CURDIR)/$(BIN_DIR)/kbfsfuse ./kbfs/kbfsfuse

client: $(BIN_DIR)/keybase $(BIN_DIR)/kbfsfuse # build the unmodified upstream daemon + kbfsfuse for scripts/kb-client.sh

test: # run all unit tests
	go test ./...

test-integration: build $(BIN_DIR)/keybase $(BIN_DIR)/kbfsfuse # build all + the upstream daemon and kbfsfuse, then drive the end-to-end scenario
	./$(BIN_DIR)/integration-test -repo-root $(CURDIR) -upstream-root $(UPSTREAM_ROOT) -timeout 1800s

certs: $(TLS_DIR)/server.crt # generate shared TLS cert + CA in ./tls/

$(TLS_DIR)/server.crt:
	./scripts/gencert.sh $(TLS_DIR)

spec: $(BIN_DIR)/openapi-extract # regenerate spec/keybase-api.openapi.json
	./$(BIN_DIR)/openapi-extract -client $(UPSTREAM_ROOT) -upstream $$(cat cmd/integration-test/upstream_pin.txt)

run: build certs # start api, kbfs and chat in the background (api/gregor plain unless TLS=1; kbfs always TLS)
	@mkdir -p $(LOG_DIR) $(STATE_DIR)/api $(STATE_DIR)/kbfs $(STATE_DIR)/chat
	./scripts/run-all.sh

stop: # kill any running server processes started by `make run`
	@./scripts/run-all.sh stop

clean: # remove build outputs and runtime state (keeps tls/)
	rm -rf $(BIN_DIR) $(LOG_DIR) $(STATE_DIR)

distclean: clean # clean + remove generated TLS material
	rm -rf $(TLS_DIR)
