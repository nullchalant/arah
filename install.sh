#!/usr/bin/env bash
# ARAH installer — builds the binary and sets up optional companions.
#
#   ./install.sh                 # build + nuclei (if missing) + nuclei templates
#   ./install.sh --with-httpx    # also install httpx (fleet recon companion)
#   ./install.sh --with-gau      # also install gau (historical URLs for -gau)
#   ./install.sh --with-dalfox   # also install dalfox (headless DOM verification)
#   ./install.sh --no-nuclei     # build only
#   ./install.sh --help
#
# ARAH itself is pure Go stdlib. The only runtime dependency is nuclei
# (optional hybrid layer). httpx is NOT used by ARAH — it is an optional
# companion for fleet recon that can feed per-host targets into ARAH.
set -euo pipefail

REPO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_DIR"

# ---- options ---------------------------------------------------------------
WITH_NUCLEI=1
WITH_HTTPX=0
WITH_GAU=0
WITH_DALFOX=0
UPDATE_TEMPLATES=1
SKIP_BUILD=0
INSTALL_GO=0
UPDATE_TOOLS=0
DRY_RUN=0
BIN_DIR=""

usage() {
	cat <<'EOF'
ARAH installer

Usage: ./install.sh [options]

Options:
  --with-httpx       Also install httpx (optional companion; ARAH does not need it)
  --with-gau         Also install gau (historical URL collection for -gau)
  --with-dalfox      Also install dalfox (headless DOM-XSS verification suggestion)
  --no-nuclei        Skip nuclei installation/check
  --no-templates     Skip `nuclei -update-templates`
  --skip-build       Do not build the ARAH binary
  --install-go       Download Go into ~/.local/go if `go` is missing
  --bin-dir DIR      Copy the built `arah` binary into DIR (e.g. ~/.local/bin)
  --update           Reinstall nuclei/httpx at @latest if already present
  --dry-run          Print what would be done, change nothing
  -h, --help         Show this help

Environment:
  ARAH_GO_VERSION    Go version to bootstrap with --install-go (default 1.26.7)
  NO_COLOR           Disable colour output
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--with-httpx) WITH_HTTPX=1 ;;
	--with-gau) WITH_GAU=1 ;;
	--with-dalfox) WITH_DALFOX=1 ;;
	--no-nuclei) WITH_NUCLEI=0 ;;
	--no-templates) UPDATE_TEMPLATES=0 ;;
	--skip-build) SKIP_BUILD=1 ;;
	--install-go) INSTALL_GO=1 ;;
	--update) UPDATE_TOOLS=1 ;;
	--dry-run) DRY_RUN=1 ;;
	--bin-dir)
		shift
		BIN_DIR="${1:-}"
		[ -n "$BIN_DIR" ] || { echo "error: --bin-dir needs a value" >&2; exit 2; }
		;;
	--bin-dir=*) BIN_DIR="${1#*=}" ;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		echo "error: unknown option: $1 (see --help)" >&2
		exit 2
		;;
	esac
	shift
done

# Expand a leading ~ in --bin-dir (bash only expands it in assignments).
case "$BIN_DIR" in
"~") BIN_DIR="$HOME" ;;
"~/"*) BIN_DIR="$HOME/${BIN_DIR#\~/}" ;;
esac

# ---- output helpers --------------------------------------------------------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
	C_INFO=$'\033[38;5;51m' C_OK=$'\033[38;5;82m' C_WARN=$'\033[38;5;214m'
	C_ERR=$'\033[38;5;196m' C_DIM=$'\033[2m' C_RST=$'\033[0m'
else
	C_INFO="" C_OK="" C_WARN="" C_ERR="" C_DIM="" C_RST=""
fi

info() { printf '%s[INFO]%s %s\n' "$C_INFO" "$C_RST" "$*"; }
ok() { printf '%s[ OK ]%s %s\n' "$C_OK" "$C_RST" "$*"; }
warn() { printf '%s[WARN]%s %s\n' "$C_WARN" "$C_RST" "$*" >&2; }
err() { printf '%s[FAIL]%s %s\n' "$C_ERR" "$C_RST" "$*" >&2; }
die() {
	err "$*"
	exit 1
}
run() {
	if [ "$DRY_RUN" = 1 ]; then
		printf '%s[dry-run]%s %s\n' "$C_DIM" "$C_RST" "$*"
	else
		"$@"
	fi
}

# ---- preflight -------------------------------------------------------------
[ -f main.go ] || die "main.go not found — run this from the ARAH repo root"

case "$(uname -s)" in
Linux | Darwin) ;;
*)
	warn "untested OS: $(uname -s) — on Windows use WSL, or build manually with: go build -o arah ."
	;;
esac

ARAH_VER=""
if grep -q 'version[[:space:]]*=' main.go 2>/dev/null; then
	ARAH_VER="$(sed -nE 's/.*version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' main.go | head -n1)"
fi

# Go minimum comes from go.mod so the installer never drifts from the module.
GO_MIN_REQ="1.21"
if [ -f go.mod ]; then
	gomodver="$(sed -nE 's/^go[[:space:]]+([0-9]+\.[0-9]+).*/\1/p' go.mod | head -n1)"
	[ -n "$gomodver" ] && GO_MIN_REQ="$gomodver"
fi

# ---- Go --------------------------------------------------------------------
need_go() {
	if command -v go >/dev/null 2>&1; then
		return 0
	fi
	if [ "$INSTALL_GO" != 1 ]; then
		die "Go not found. Install Go >= $GO_MIN_REQ (https://go.dev/dl/) or rerun with --install-go"
	fi
	install_go_bootstrap
}

install_go_bootstrap() {
	GOVER="${ARAH_GO_VERSION:-1.26.7}"
	case "$(uname -s)" in
	Linux) goos=linux ;;
	Darwin) goos=darwin ;;
	*) die "auto Go install supports Linux/macOS only" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) goarch=amd64 ;;
	aarch64 | arm64) goarch=arm64 ;;
	*) die "unsupported CPU: $(uname -m)" ;;
	esac
	command -v curl >/dev/null 2>&1 || die "curl is required for --install-go"
	url="https://dl.google.com/go/go${GOVER}.${goos}-${goarch}.tar.gz"
	sha_url="${url}.sha256"
	tmp="$(mktemp -d)"
	trap 'rm -rf "$tmp"' EXIT

	info "downloading Go ${GOVER} (${goos}/${goarch})"
	run curl -fsSL "$url" -o "$tmp/go.tgz"

	if run curl -fsSL "$sha_url" -o "$tmp/go.sha256" 2>/dev/null; then
		if [ "$DRY_RUN" != 1 ]; then
			want="$(awk '{print $1}' "$tmp/go.sha256")"
			got="$(sha256sum "$tmp/go.tgz" 2>/dev/null | awk '{print $1}')"
			[ -n "$got" ] || got="$(shasum -a 256 "$tmp/go.tgz" | awk '{print $1}')"
			[ "$want" = "$got" ] || die "Go checksum mismatch (want $want, got $got)"
			ok "Go checksum verified"
		fi
	else
		warn "could not fetch Go checksum — review the download before using it"
	fi

	mkdir -p "$HOME/.local"
	rm -rf "$HOME/.local/go"
	run tar -C "$HOME/.local" -xzf "$tmp/go.tgz"
	export PATH="$HOME/.local/go/bin:$PATH"
	warn "add this to your shell rc: export PATH=\"$HOME/.local/go/bin:\$PATH\""
}

need_go
if [ "$DRY_RUN" = 1 ] && ! command -v go >/dev/null 2>&1; then
	warn "dry-run: Go would be bootstrapped here; continuing without a version check"
	GOVER_STR="<dry-run>"
else
	GOVER_STR="$(go version | awk '{print $3}')"
fi
GV="${GOVER_STR#go}"
GMAJ="${GV%%.*}"
GREST="${GV#*.}"
GMIN="${GREST%%.*}"
REQ_MAJ="${GO_MIN_REQ%%.*}"
REQ_MIN="${GO_MIN_REQ#*.}"
case "$GMAJ$GMIN" in
*[!0-9]*)
	[ "$GOVER_STR" = "<dry-run>" ] || warn "could not parse Go version: $GOVER_STR"
	;;
*)
	if [ "$GMAJ" -lt "$REQ_MAJ" ] || { [ "$GMAJ" -eq "$REQ_MAJ" ] && [ "$GMIN" -lt "$REQ_MIN" ]; }; then
		die "Go >= $GO_MIN_REQ required (go.mod) — found $GOVER_STR"
	fi
	;;
esac
ok "go $GOVER_STR"

# ---- nuclei ----------------------------------------------------------------
NUCLEI_PATH=""
install_go_tool() { # $1 = module path, $2 = binary name
	local mod="$1" bin="$2" gobin
	gobin="$(go env GOPATH)/bin"
	run go install "${mod}@latest"
	if [ "$DRY_RUN" != 1 ]; then
		[ -x "$gobin/$bin" ] || die "install finished but $gobin/$bin is missing"
	fi
	case ":$PATH:" in
	*":$gobin:"*) ;;
	*)
		warn "add Go binaries to PATH: export PATH=\"$gobin:\$PATH\""
		;;
	esac
	printf '%s\n' "$gobin/$bin"
}

if [ "$WITH_NUCLEI" = 1 ]; then
	if command -v nuclei >/dev/null 2>&1 && [ "$UPDATE_TOOLS" != 1 ]; then
		NUCLEI_PATH="$(command -v nuclei)"
		ok "nuclei already installed: $NUCLEI_PATH"
	else
		info "installing nuclei (go install projectdiscovery/nuclei/v3@latest)"
		NUCLEI_PATH="$(install_go_tool github.com/projectdiscovery/nuclei/v3/cmd/nuclei nuclei | tail -n1)"
		ok "nuclei installed: $NUCLEI_PATH"
	fi

	if [ -n "$NUCLEI_PATH" ] && [ "$DRY_RUN" != 1 ]; then
		nver="$("$NUCLEI_PATH" -version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true)"
		[ -n "$nver" ] && ok "nuclei version: $nver"
	fi

	if [ "$UPDATE_TEMPLATES" = 1 ]; then
		info "updating nuclei templates (network required; skip with --no-templates)"
		if [ "$DRY_RUN" = 1 ]; then
			run "$NUCLEI_PATH" -update-templates
		else
			"$NUCLEI_PATH" -update-templates || warn "template update failed (offline?) — ARAH still builds and runs"
		fi
	fi
else
	info "skipping nuclei (--no-nuclei); hybrid layer will be disabled"
fi

# ---- httpx (optional companion, not used by ARAH) --------------------------
HTTPX_PATH=""
if [ "$WITH_HTTPX" = 1 ]; then
	if command -v httpx >/dev/null 2>&1 && [ "$UPDATE_TOOLS" != 1 ]; then
		HTTPX_PATH="$(command -v httpx)"
		ok "httpx already installed: $HTTPX_PATH"
	else
		info "installing httpx (optional fleet-recon companion)"
		HTTPX_PATH="$(install_go_tool github.com/projectdiscovery/httpx/cmd/httpx httpx | tail -n1)"
		ok "httpx installed: $HTTPX_PATH"
	fi
	if [ -n "$HTTPX_PATH" ] && [ "$DRY_RUN" != 1 ]; then
		hver="$("$HTTPX_PATH" -version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true)"
		[ -n "$hver" ] && ok "httpx version: $hver"
	fi
else
	info "httpx skipped (optional companion — pass --with-httpx to install; ARAH has its own HTTP engine)"
fi

# ---- gau (optional: -gau URL collection) -----------------------------------
GAU_PATH=""
if [ "$WITH_GAU" = 1 ]; then
	if command -v gau >/dev/null 2>&1 && [ "$UPDATE_TOOLS" != 1 ]; then
		GAU_PATH="$(command -v gau)"
		ok "gau already installed: $GAU_PATH"
	else
		info "installing gau (historical URL collection for -gau)"
		GAU_PATH="$(install_go_tool github.com/lc/gau/v2/cmd/gau gau | tail -n1)"
		ok "gau installed: $GAU_PATH"
	fi
	if [ -n "$GAU_PATH" ] && [ "$DRY_RUN" != 1 ]; then
		gver="$("$GAU_PATH" --version 2>/dev/null | head -n1 || true)"
		[ -n "$gver" ] && ok "gau version: $gver"
	fi
else
	info "gau skipped (optional — pass --with-gau; -gau stays disabled)"
fi

# ---- dalfox (optional: headless DOM-XSS verification) ----------------------
DALFOX_PATH=""
if [ "$WITH_DALFOX" = 1 ]; then
	if command -v dalfox >/dev/null 2>&1 && [ "$UPDATE_TOOLS" != 1 ]; then
		DALFOX_PATH="$(command -v dalfox)"
		ok "dalfox already installed: $DALFOX_PATH"
	else
		info "installing dalfox (optional headless DOM verification)"
		DALFOX_PATH="$(install_go_tool github.com/hahwul/dalfox/v2 dalfox | tail -n1)"
		ok "dalfox installed: $DALFOX_PATH"
	fi
	if [ -n "$DALFOX_PATH" ] && [ "$DRY_RUN" != 1 ]; then
		dver="$("$DALFOX_PATH" version 2>/dev/null | head -n1 || true)"
		[ -n "$dver" ] && ok "dalfox version: $dver"
	fi
else
	info "dalfox skipped (optional — pass --with-dalfox for DOM verification)"
fi

# ---- build ARAH ------------------------------------------------------------
ARAH_BIN="$REPO_DIR/arah"
if [ "$SKIP_BUILD" = 1 ]; then
	info "skipping build (--skip-build)"
else
	info "building ARAH${ARAH_VER:+ v$ARAH_VER}"
	run go build -trimpath -ldflags "-s -w" -o arah .
	if [ "$DRY_RUN" != 1 ]; then
		[ -x "$ARAH_BIN" ] || die "build did not produce an executable: $ARAH_BIN"
		ok "built: $ARAH_BIN"
	fi
fi

if [ -n "$BIN_DIR" ]; then
	info "copying binary to $BIN_DIR"
	run mkdir -p "$BIN_DIR"
	if [ "$DRY_RUN" != 1 ]; then
		cp "$ARAH_BIN" "$BIN_DIR/arah"
		chmod +x "$BIN_DIR/arah"
		ok "installed: $BIN_DIR/arah"
	fi
	case ":$PATH:" in
	*":$BIN_DIR:"*) ;;
	*) warn "add to PATH: export PATH=\"$BIN_DIR:\$PATH\"" ;;
	esac
fi

# ---- summary ---------------------------------------------------------------
echo
printf '%s━━ ARAH setup ━━%s\n' "$C_OK" "$C_RST"
printf '  arah      %s%s\n' "$ARAH_BIN" "${ARAH_VER:+ (v$ARAH_VER)}"
printf '  go        %s\n' "$GOVER_STR"
if [ "$WITH_NUCLEI" = 1 ]; then
	tstate="skipped"
	if [ "$UPDATE_TEMPLATES" = 1 ]; then
		if [ "$DRY_RUN" = 1 ]; then tstate="would update"; else tstate="updated"; fi
	fi
	printf '  nuclei    %s\n' "${NUCLEI_PATH:-<not found>}"
	printf '  templates %s\n' "$tstate"
fi
printf '  httpx     %s\n' "$([ "$WITH_HTTPX" = 1 ] && echo "${HTTPX_PATH:-<not found>}" || echo 'skipped (optional)')"
printf '  gau       %s\n' "$([ "$WITH_GAU" = 1 ] && echo "${GAU_PATH:-<not found>}" || echo 'skipped (optional)')"
printf '  dalfox    %s\n' "$([ "$WITH_DALFOX" = 1 ] && echo "${DALFOX_PATH:-<not found>}" || echo 'skipped (optional)')"
echo
printf '%snext:%s\n' "$C_INFO" "$C_RST"
printf '  %s./arah -u https://your-target -nuclei=false          # passive%s\n' "$C_DIM" "$C_RST"
printf '  %s./arah -u https://your-target --authorized -rate 2   # checks + reflection + DOM%s\n' "$C_DIM" "$C_RST"
printf '  %s./arah -u "https://your-target/blog?q=" --authorized -xss  # XSS focus%s\n' "$C_DIM" "$C_RST"
printf '  %s./arah -update                                       # self-update (Go + network)%s\n' "$C_DIM" "$C_RST"
printf '  %s./arah -h                                            # all flags%s\n' "$C_DIM" "$C_RST"
printf '\n%sOnly test systems you are authorized to assess.%s\n' "$C_WARN" "$C_RST"
