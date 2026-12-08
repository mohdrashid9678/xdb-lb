VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Extra flags for go test, e.g. GOTESTFLAGS="-exec sudo" to run the data
# plane tests as root.
GOTESTFLAGS ?=

all: build

generate:
	@echo "=> Generating eBPF Go bindings..."
	go generate ./pkg/ebpf/...

build: generate
	@echo "=> Building Go control plane..."
	go build -ldflags "-X main.version=$(VERSION)" -o xdp-lb ./cmd

test: generate
	go test $(GOTESTFLAGS) ./...

bench: generate
	go test $(GOTESTFLAGS) ./pkg/ebpf -run '^$$' -bench . -count 5

demo: build
	scripts/demo.sh

lint: generate
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...
	go mod tidy -diff

clean:
	@echo "=> Cleaning up..."
	rm -f xdp-lb
	rm -f pkg/ebpf/bpf_bpfel.go pkg/ebpf/bpf_bpfeb.go pkg/ebpf/bpf_bpfel.o pkg/ebpf/bpf_bpfeb.o

.PHONY: all generate build test bench demo lint clean
