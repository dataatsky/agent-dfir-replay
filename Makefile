GO       ?= go
CGO      ?= 0
BINDIR   ?= bin
STOREDIR ?= .forensic

.PHONY: all build test vet scenario demo clean

all: vet test build

build:
	@mkdir -p $(BINDIR)
	CGO_ENABLED=$(CGO) $(GO) build -trimpath -o $(BINDIR)/dfir-replay ./cmd/dfir-replay
	CGO_ENABLED=$(CGO) $(GO) build -trimpath -o $(BINDIR)/scenario-poisoning ./cmd/scenario-poisoning

test:
	CGO_ENABLED=$(CGO) $(GO) test -v ./...

vet:
	CGO_ENABLED=$(CGO) $(GO) vet ./...

scenario: build
	./$(BINDIR)/scenario-poisoning --store $(STOREDIR)

demo: build
	./$(BINDIR)/dfir-replay scenario --store $(STOREDIR) --mode poisoning
	./$(BINDIR)/dfir-replay trace 9f8c2a1b4e7d0014 --store $(STOREDIR)
	./$(BINDIR)/dfir-replay wal-diff mem_9921a --store $(STOREDIR)
	./$(BINDIR)/dfir-replay export-report 9f8c2a1b4e7d0014 --trials 30 --store $(STOREDIR) --out incident_report.md
	./$(BINDIR)/dfir-replay verify --store $(STOREDIR) --report incident_report.md

clean:
	rm -rf $(BINDIR) $(STOREDIR) incident_report.md
