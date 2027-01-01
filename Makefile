VERSION ?= 0.6.0
COMMIT ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
ARCH ?= amd64
CLI_GOOS ?= linux
IMAGE ?= latticeve:$(VERSION)
DOCKER_BUILD_ARGS ?=
SKIP_UI ?= 0
FIRECRACKER_DEFAULT_VERSION := 1.19.0
FIRECRACKER_VERSION ?= $(FIRECRACKER_DEFAULT_VERSION)
FIRECRACKER_ARCH = $(if $(filter amd64,$(ARCH)),x86_64,$(if $(filter arm64,$(ARCH)),aarch64,$(ARCH)))
FIRECRACKER_BASE_URL ?= https://github.com/firecracker-microvm/firecracker/releases/download/v$(FIRECRACKER_VERSION)
FIRECRACKER_SHA256_x86_64 ?= 400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a
FIRECRACKER_SHA256_aarch64 ?= 73ff6d342a3a318c8c233325dbcbc422ee40713ea174d53c190bf76cd2f6d19d
FIRECRACKER_PINNED_SHA256 = $(if $(filter $(FIRECRACKER_DEFAULT_VERSION),$(FIRECRACKER_VERSION)),$(FIRECRACKER_SHA256_$(FIRECRACKER_ARCH)),$(FIRECRACKER_SHA256))
NFPM_VERSION ?= v2.45.0
NFPM ?= $(shell command -v nfpm 2>/dev/null || echo "go run github.com/goreleaser/nfpm/v2/cmd/nfpm@$(NFPM_VERSION)")
LDFLAGS = -s -w -X github.com/latticeve/latticeve/internal/version.Version=$(VERSION) -X github.com/latticeve/latticeve/internal/version.Commit=$(COMMIT) -X github.com/latticeve/latticeve/internal/version.BuildDate=$(BUILD_DATE)

.PHONY: ui build-controller build-agent build-cli build-csi install-cli build pkg-deb pkg-rpm packages tarballs tarballs-cli checksums fetch-firecracker pkg-firecracker-deb pkg-firecracker-rpm pkg-firecracker packages-all docker clean

ui:
	@if [ "$(SKIP_UI)" = "1" ]; then \
		test -f ui/build/index.html || { echo "SKIP_UI=1 set but ui/build/index.html is missing" >&2; exit 1; }; \
	else \
		VITE_LATTICEVE_VERSION="$(VERSION)" npm --prefix ui run build; \
	fi

build-controller: ui
	mkdir -p dist/bin/linux-$(ARCH)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags="$(LDFLAGS)" -o dist/bin/linux-$(ARCH)/latticeve ./cmd/latticeve

build-agent:
	mkdir -p dist/bin/linux-$(ARCH)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags="$(LDFLAGS)" -o dist/bin/linux-$(ARCH)/latticeve-agent ./cmd/latticeve-agent

build-cli:
	mkdir -p dist/bin/$(CLI_GOOS)-$(ARCH)
	CGO_ENABLED=0 GOOS=$(CLI_GOOS) GOARCH=$(ARCH) go build -trimpath -ldflags="$(LDFLAGS)" -o dist/bin/$(CLI_GOOS)-$(ARCH)/lve ./cmd/lve

build-csi:
	mkdir -p dist/bin/linux-$(ARCH)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags="$(LDFLAGS)" -o dist/bin/linux-$(ARCH)/latticeve-csi ./cmd/latticeve-csi

install-cli:
	go install -trimpath -ldflags="$(LDFLAGS)" ./cmd/lve

build: build-controller build-agent build-cli build-csi

pkg-deb: build
	mkdir -p dist/packages
	sed -e 's|\$${ARCH}|$(ARCH)|g' -e 's|\$${VERSION}|$(VERSION)|g' packaging/nfpm-controller.yaml > dist/nfpm-controller-$(ARCH).yaml
	sed -e 's|\$${ARCH}|$(ARCH)|g' -e 's|\$${VERSION}|$(VERSION)|g' packaging/nfpm-agent.yaml > dist/nfpm-agent-$(ARCH).yaml
	$(NFPM) package -p deb -f dist/nfpm-controller-$(ARCH).yaml -t dist/packages/
	$(NFPM) package -p deb -f dist/nfpm-agent-$(ARCH).yaml -t dist/packages/

pkg-rpm: build
	mkdir -p dist/packages
	sed -e 's|\$${ARCH}|$(ARCH)|g' -e 's|\$${VERSION}|$(VERSION)|g' packaging/nfpm-controller.yaml > dist/nfpm-controller-$(ARCH).yaml
	sed -e 's|\$${ARCH}|$(ARCH)|g' -e 's|\$${VERSION}|$(VERSION)|g' packaging/nfpm-agent.yaml > dist/nfpm-agent-$(ARCH).yaml
	$(NFPM) package -p rpm -f dist/nfpm-controller-$(ARCH).yaml -t dist/packages/
	$(NFPM) package -p rpm -f dist/nfpm-agent-$(ARCH).yaml -t dist/packages/

packages: pkg-deb pkg-rpm

tarballs: build
	mkdir -p dist/packages
	@set -e; \
	ctrl_dir="latticeve_$(VERSION)_linux_$(ARCH)"; \
	agent_dir="latticeve-agent_$(VERSION)_linux_$(ARCH)"; \
	tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	mkdir -p "$$tmpdir/$$ctrl_dir" "$$tmpdir/$$agent_dir"; \
	install -m 0755 "dist/bin/linux-$(ARCH)/latticeve" "$$tmpdir/$$ctrl_dir/latticeve"; \
	cp LICENSE packaging/latticeve.service packaging/latticeve.tmpfiles packaging/controller.env.example "$$tmpdir/$$ctrl_dir/"; \
	tar -czf "dist/packages/$${ctrl_dir}.tar.gz" -C "$$tmpdir" "$$ctrl_dir"; \
	install -m 0755 "dist/bin/linux-$(ARCH)/latticeve-agent" "$$tmpdir/$$agent_dir/latticeve-agent"; \
	cp LICENSE packaging/latticeve-agent.service packaging/latticeve-agent.tmpfiles packaging/agent.env.example "$$tmpdir/$$agent_dir/"; \
	tar -czf "dist/packages/$${agent_dir}.tar.gz" -C "$$tmpdir" "$$agent_dir"

tarballs-cli: build-cli
	mkdir -p dist/packages
	@set -e; \
	cli_dir="lve_$(VERSION)_$(CLI_GOOS)_$(ARCH)"; \
	tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	mkdir -p "$$tmpdir/$$cli_dir"; \
	install -m 0755 "dist/bin/$(CLI_GOOS)-$(ARCH)/lve" "$$tmpdir/$$cli_dir/lve"; \
	cp LICENSE "$$tmpdir/$$cli_dir/"; \
	tar -czf "dist/packages/$${cli_dir}.tar.gz" -C "$$tmpdir" "$$cli_dir"

checksums:
	@cd dist/packages && { \
		files=$$(ls -1 *.rpm *.deb *.tar.gz 2>/dev/null || true); \
		test -n "$$files" || { echo "no release artifacts in dist/packages" >&2; exit 1; }; \
		if command -v sha256sum >/dev/null 2>&1; then \
			sha256sum $$files > SHA256SUMS; \
		else \
			shasum -a 256 $$files > SHA256SUMS; \
		fi; \
	}

fetch-firecracker:
	mkdir -p dist/cache dist/bin/firecracker-$(FIRECRACKER_VERSION)-linux-$(ARCH)
	@tgz="firecracker-v$(FIRECRACKER_VERSION)-$(FIRECRACKER_ARCH).tgz"; \
	sha="$${tgz}.sha256.txt"; \
	pinned="$(FIRECRACKER_PINNED_SHA256)"; \
	if [ -z "$$pinned" ]; then \
		echo "FIRECRACKER_SHA256 must be set when overriding FIRECRACKER_VERSION=$(FIRECRACKER_VERSION)" >&2; \
		exit 1; \
	fi; \
	if [ ! -f "dist/cache/$$tgz" ]; then \
		curl -fL -o "dist/cache/$$tgz" "$(FIRECRACKER_BASE_URL)/$$tgz"; \
	fi; \
	if [ ! -f "dist/cache/$$sha" ]; then \
		curl -fL -o "dist/cache/$$sha" "$(FIRECRACKER_BASE_URL)/$$sha"; \
	fi; \
	upstream=$$(awk 'NR==1 {print $$1}' "dist/cache/$$sha"); \
	if command -v sha256sum >/dev/null 2>&1; then \
		actual=$$(sha256sum "dist/cache/$$tgz" | awk '{print $$1}'); \
	else \
		actual=$$(shasum -a 256 "dist/cache/$$tgz" | awk '{print $$1}'); \
	fi; \
	if [ "$$pinned" != "$$actual" ] || [ "$$upstream" != "$$actual" ]; then \
		echo "SHA-256 mismatch for $$tgz: pinned=$$pinned upstream=$$upstream actual=$$actual" >&2; \
		exit 1; \
	fi; \
	tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	tar -xzf "dist/cache/$$tgz" -C "$$tmpdir"; \
	rel="release-v$(FIRECRACKER_VERSION)-$(FIRECRACKER_ARCH)"; \
	install -m 0755 "$$tmpdir/$$rel/firecracker-v$(FIRECRACKER_VERSION)-$(FIRECRACKER_ARCH)" "dist/bin/firecracker-$(FIRECRACKER_VERSION)-linux-$(ARCH)/firecracker"; \
	install -m 0755 "$$tmpdir/$$rel/jailer-v$(FIRECRACKER_VERSION)-$(FIRECRACKER_ARCH)" "dist/bin/firecracker-$(FIRECRACKER_VERSION)-linux-$(ARCH)/jailer"

pkg-firecracker-deb: fetch-firecracker
	mkdir -p dist/packages
	sed -e 's|\$${ARCH}|$(ARCH)|g' -e 's|\$${FIRECRACKER_VERSION}|$(FIRECRACKER_VERSION)|g' packaging/nfpm-firecracker.yaml > dist/nfpm-firecracker-$(ARCH).yaml
	$(NFPM) package -p deb -f dist/nfpm-firecracker-$(ARCH).yaml -t dist/packages/

pkg-firecracker-rpm: fetch-firecracker
	mkdir -p dist/packages
	sed -e 's|\$${ARCH}|$(ARCH)|g' -e 's|\$${FIRECRACKER_VERSION}|$(FIRECRACKER_VERSION)|g' packaging/nfpm-firecracker.yaml > dist/nfpm-firecracker-$(ARCH).yaml
	$(NFPM) package -p rpm -f dist/nfpm-firecracker-$(ARCH).yaml -t dist/packages/

pkg-firecracker: pkg-firecracker-deb pkg-firecracker-rpm

packages-all: packages pkg-firecracker

docker:
	docker build $(DOCKER_BUILD_ARGS) -t $(IMAGE) .

clean:
	rm -rf dist
