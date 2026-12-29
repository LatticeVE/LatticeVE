#!/usr/bin/env bash
set -euo pipefail

usage() {
	cat <<'EOF'
Usage: install.sh <controller|agent> [options]

Install LatticeVE controller or host-agent RPM/DEB packages from GitHub Releases
with SHA-256 verification (and optional Cosign bundle verification).

Options:
  --version <ver|latest>       Release version (e.g. 0.1.8 or v0.1.8). Default: latest
  --repo <owner/repo>          GitHub repository. Default: LatticeVE/LatticeVE
  --with-firecracker           Also install latticeve-firecracker (agent mode only)
  --firecracker-version <ver>  Specific Firecracker package version to select
  --verify-cosign              Verify SHA256SUMS using cosign + SHA256SUMS.sigstore.json (default)
  --skip-cosign                Skip Cosign signature verification (rely on SHA-256 over HTTPS only)
  --dry-run                    Download and verify packages without installing
  -h, --help                   Show this help message
EOF
}

if [[ $# -lt 1 ]]; then
	usage >&2
	exit 2
fi

case "$1" in
	-h|--help)
		usage
		exit 0
		;;
	controller|agent)
		ROLE="$1"
		shift
		;;
	*)
		echo "error: first argument must be 'controller' or 'agent' (got '$1')" >&2
		usage >&2
		exit 2
		;;
esac

VERSION="latest"
REPO="LatticeVE/LatticeVE"
WITH_FIRECRACKER=false
FIRECRACKER_VERSION=""
VERIFY_COSIGN=true
DRY_RUN=false

while [[ $# -gt 0 ]]; do
	case "$1" in
		--version)
			VERSION="${2:-}"
			shift 2
			;;
		--repo)
			REPO="${2:-}"
			shift 2
			;;
		--with-firecracker)
			WITH_FIRECRACKER=true
			shift
			;;
		--firecracker-version)
			FIRECRACKER_VERSION="${2:-}"
			shift 2
			;;
		--verify-cosign)
			VERIFY_COSIGN=true
			shift
			;;
		--skip-cosign)
			VERIFY_COSIGN=false
			shift
			;;
		--dry-run)
			DRY_RUN=true
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "error: unknown option: $1" >&2
			usage >&2
			exit 2
			;;
	esac
done

if [[ -z "$VERSION" || -z "$REPO" ]]; then
	echo "error: --version and --repo must be non-empty" >&2
	exit 2
fi

if ! [[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
	echo "error: invalid --repo format (expected owner/repo): $REPO" >&2
	exit 2
fi

if [[ "$VERSION" != "latest" ]] && ! [[ "$VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
	echo "error: invalid --version format: $VERSION" >&2
	exit 2
fi

if [[ -n "$FIRECRACKER_VERSION" ]] && ! [[ "$FIRECRACKER_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
	echo "error: invalid --firecracker-version format: $FIRECRACKER_VERSION" >&2
	exit 2
fi

if [[ "$WITH_FIRECRACKER" == true && "$ROLE" != "agent" ]]; then
	echo "error: --with-firecracker is only valid for 'agent'" >&2
	exit 2
fi

for cmd in curl awk grep; do
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "error: required command not found: $cmd" >&2
		exit 1
	fi
done

MACHINE="$(uname -m)"
case "$MACHINE" in
	x86_64|amd64)
		DEB_ARCH="amd64"
		RPM_ARCH="x86_64"
		;;
	aarch64|arm64)
		DEB_ARCH="arm64"
		RPM_ARCH="aarch64"
		;;
	*)
		echo "error: unsupported architecture: $MACHINE" >&2
		exit 1
		;;
esac

if command -v dnf >/dev/null 2>&1; then
	PKG_FMT="rpm"
	PKG_MGR="dnf"
elif command -v yum >/dev/null 2>&1; then
	PKG_FMT="rpm"
	PKG_MGR="yum"
elif command -v apt-get >/dev/null 2>&1; then
	PKG_FMT="deb"
	PKG_MGR="apt-get"
else
	echo "error: no supported package manager found (expected dnf, yum, or apt-get)" >&2
	exit 1
fi

if [[ "$VERSION" == "latest" ]]; then
	LATEST_URL="https://api.github.com/repos/${REPO}/releases/latest"
	TAG="$(curl -fsSL "$LATEST_URL" | awk -F'"' '/"tag_name":/ { print $4; exit }')"
	if [[ -z "$TAG" ]] || ! [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
		echo "error: failed to resolve valid latest release tag from $LATEST_URL" >&2
		exit 1
	fi
else
	if [[ "$VERSION" == v* ]]; then
		TAG="$VERSION"
	else
		TAG="v${VERSION}"
	fi
fi

BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "Downloading SHA256SUMS for ${REPO} ${TAG}..."
curl -fsSL -o "$WORKDIR/SHA256SUMS" "${BASE_URL}/SHA256SUMS"

if [[ "$VERIFY_COSIGN" == true ]]; then
	if ! command -v cosign >/dev/null 2>&1; then
		echo "error: cosign is required for signature verification (install cosign or pass --skip-cosign)" >&2
		exit 1
	fi
	echo "Verifying SHA256SUMS with Cosign..."
	curl -fsSL -o "$WORKDIR/SHA256SUMS.sigstore.json" "${BASE_URL}/SHA256SUMS.sigstore.json"
	cosign verify-blob \
		--bundle "$WORKDIR/SHA256SUMS.sigstore.json" \
		--certificate-identity-regexp "^https://github\\.com/${REPO}/\\.github/workflows/release\\.yml@refs/tags/" \
		--certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
		"$WORKDIR/SHA256SUMS"
fi

sha256_file() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

select_pkg() {
	local pkg_prefix="$1"
	local ver_filter="$2"
	local pattern
	if [[ "$PKG_FMT" == "rpm" ]]; then
		if [[ -n "$ver_filter" ]]; then
			pattern="^${pkg_prefix}-${ver_filter}-[^/]*\\.${RPM_ARCH}\\.rpm$"
		else
			pattern="^${pkg_prefix}-[0-9][^/]*\\.${RPM_ARCH}\\.rpm$"
		fi
	else
		if [[ -n "$ver_filter" ]]; then
			pattern="^${pkg_prefix}_${ver_filter}_[^/]*${DEB_ARCH}\\.deb$"
		else
			pattern="^${pkg_prefix}_[0-9][^/]*_${DEB_ARCH}\\.deb$"
		fi
	fi
	awk '{print $2}' "$WORKDIR/SHA256SUMS" | grep -E "$pattern" | head -n1 || true
}

PACKAGES=()
if [[ "$ROLE" == "controller" ]]; then
	MAIN_PKG="$(select_pkg "latticeve" "")"
else
	MAIN_PKG="$(select_pkg "latticeve-agent" "")"
fi

if [[ -z "$MAIN_PKG" ]]; then
	echo "error: could not find ${ROLE} ${PKG_FMT} package for ${MACHINE} in SHA256SUMS" >&2
	exit 1
fi
PACKAGES+=("$MAIN_PKG")

if [[ "$WITH_FIRECRACKER" == true ]]; then
	FC_PKG="$(select_pkg "latticeve-firecracker" "$FIRECRACKER_VERSION")"
	if [[ -z "$FC_PKG" ]]; then
		echo "error: could not find latticeve-firecracker ${PKG_FMT} package for ${MACHINE} in SHA256SUMS" >&2
		exit 1
	fi
	PACKAGES+=("$FC_PKG")
fi

LOCAL_PATHS=()
for pkg in "${PACKAGES[@]}"; do
	if [[ "$pkg" == */* || "$pkg" == *".."* ]]; then
		echo "error: unsafe package filename in SHA256SUMS: ${pkg}" >&2
		exit 1
	fi
	echo "Downloading ${pkg}..."
	curl -fsSL -o "$WORKDIR/$pkg" "${BASE_URL}/${pkg}"
	expected="$(awk -v f="$pkg" '$2 == f {print $1; exit}' "$WORKDIR/SHA256SUMS")"
	actual="$(sha256_file "$WORKDIR/$pkg")"
	if [[ -z "$expected" || "$expected" != "$actual" ]]; then
		echo "error: SHA-256 mismatch for ${pkg}: expected=${expected} actual=${actual}" >&2
		exit 1
	fi
	echo "Verified ${pkg} (${actual})"
	LOCAL_PATHS+=("$WORKDIR/$pkg")
done

if [[ "$DRY_RUN" == true ]]; then
	echo "Dry run complete; skipping package installation."
	exit 0
fi

SUDO=""
if [[ "$(id -u)" -ne 0 ]]; then
	if command -v sudo >/dev/null 2>&1; then
		SUDO="sudo"
	else
		echo "error: root privileges or sudo required to install packages" >&2
		exit 1
	fi
fi

case "$PKG_MGR" in
	dnf)
		$SUDO dnf install -y "${LOCAL_PATHS[@]}"
		;;
	yum)
		$SUDO yum install -y "${LOCAL_PATHS[@]}"
		;;
	apt-get)
		$SUDO apt-get update
		$SUDO apt-get install -y "${LOCAL_PATHS[@]}"
		;;
esac

echo
if [[ "$ROLE" == "controller" ]]; then
	echo "LatticeVE controller installed."
	echo "Next steps:"
	echo "  1. Bootstrap DB, TLS, CA, and /etc/latticeve/controller.env: latticeve init --help"
	echo "  2. Verify preflight readiness: latticeve doctor --env-file /etc/latticeve/controller.env"
	echo "  3. Start service: systemctl enable --now latticeve"
else
	echo "LatticeVE host agent installed."
	echo "Next steps:"
	echo "  1. Verify host prerequisites: sudo latticeve-agent doctor"
	echo "  2. Enroll and start agent: sudo latticeve-agent bootstrap --controller https://<controller>:8443 --token <token> --controller-ca-fingerprint <sha256>"
fi
