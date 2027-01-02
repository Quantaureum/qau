#!/usr/bin/env bash
# Quantaureum validator one-command onboarding.
#
# One-liner (mainnet, Ubuntu 22.04+):
#   curl -fsSL https://quantaureum.com/validator.sh | sudo bash
#
# What it does (in order, idempotent and resumable):
#   1. Preflight: OS, CPU, RAM, disk, ports, clock sync, required tools
#   2. Installs pinned binaries (qaud, qauctl, sign_stake, convert_bech32)
#      after verifying the release SHA256SUMS manifest
#   3. Generates a Dilithium3 keystore (or imports an existing qauctl keystore)
#   4. Funding check: on mainnet the operator must first fund the generated
#      address with at least 32 QAU (+ gas); on testnet the faucet is claimed
#   5. Signs and submits the 32 QAU stake (qau_stake)
#   6. Writes the node config + systemd unit and starts qau.service
#   7. Polls the local node until it is in sync, then prints acceptance results
#
# Nothing destructive is done: the script never edits firewall or kernel
# settings; it prints the commands instead. Re-running it resumes where it
# stopped and skips steps that are already done.
#
# Pipe characters in a key file, passwords and private keys are never printed.

set -Eeuo pipefail

SCRIPT_VERSION="0.1.0"

# ---------------------------------------------------------------------------
# Release / network defaults (overridable via flags or env vars)
# ---------------------------------------------------------------------------
NETWORK="${QAU_NETWORK:-mainnet}"
RELEASE="${QAU_RELEASE:-validator-onboarding-2027-01-01}"
BINARY_BASE_URL="${QAU_BINARY_BASE_URL:-https://github.com/Quantaureum/qau/releases/download/${RELEASE}}"
# sha256 of the SHA256SUMS manifest of the pinned release bundle.
SHA256SUMS_PIN="${QAU_SHA256SUMS_SHA256:-e83bdd71effa1790063598371cafcde7d52f16baffd1c4eb85f9916c5fe36859}"

TESTNET_CHAIN_ID=1669
MAINNET_CHAIN_ID=1668
STAKE_WEI="32000000000000000000"
COMMISSION=100
# Defaults for the public testnet (override with flags when the team moves them).
TESTNET_RPC_URL="https://testnet-rpc.quantaureum.com"
TESTNET_FAUCET_URL="https://testnet-faucet.quantaureum.com/api/faucet"
TESTNET_GENESIS_URL="https://quantaureum.com/testnet/genesis.json"
MAINNET_RPC_URL="https://rpc.quantaureum.com"
MAINNET_GENESIS_URL="https://quantaureum.com/mainnet/genesis.json"
# Neutral public seed endpoint published in params/bootnodes.go. Operators can
# override it with --bootstrap / QAU_BOOTSTRAP_PEERS.
MAINNET_DEFAULT_BOOTSTRAPS="quantaureum.com:9000"

RPC_URL="${QAU_RPC_URL:-}"
FAUCET_URL="${QAU_FAUCET_URL:-}"
FAUCET_API_KEY="${QAU_FAUCET_API_KEY:-}"
GENESIS_URL="${QAU_GENESIS_URL:-}"
GENESIS_FILE="${QAU_GENESIS_FILE:-}"
BOOTSTRAP_PEERS="${QAU_BOOTSTRAP_PEERS:-}"
EXTERNAL_IP="${QAU_EXTERNAL_IP:-}"
IMPORT_KEY="${QAU_IMPORT_KEY:-}"
IMPORT_PASSWORD_FILE="${QAU_KEY_PASSWORD_FILE:-}"
RPC_PORT=8545
WS_PORT=8546
HEALTH_PORT=8080
P2P_PORT=9000
DRY_RUN=0

STATE_DIR="${QAU_STATE_DIR:-/var/lib/quantaureum}"
ETC_DIR="${QAU_ETC_DIR:-/etc/quantaureum}"
BIN_DIR="${QAU_BIN_DIR:-/usr/local/bin}"
STATE_FILE="$STATE_DIR/onboarding-state.json"
PASS_FILE="$STATE_DIR/validator.pass"
CONFIG_FILE="$ETC_DIR/config.json"
GENESIS_DEST="$ETC_DIR/genesis.json"
UNIT_FILE="/etc/systemd/system/qau.service"
SERVICE_NAME="qau"

ACTIVATION_TIMEOUT="${QAU_ACTIVATION_TIMEOUT:-2700}"
SYNC_TIMEOUT="${QAU_SYNC_TIMEOUT:-1800}"
START_TIMEOUT="${QAU_START_TIMEOUT:-600}"
FAUCET_TIMEOUT="${QAU_FAUCET_TIMEOUT:-240}"

LOG_FILE=""
CHAIN_ID=""
ADDRESS_HEX=""
ADDRESS_BECH32=""
KEYSTORE_PATH=""

# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------
log()  { printf '[qau] %s\n' "$*"; }
step() { printf '\n[qau] === %s ===\n' "$*"; }
ok()   { printf '[qau] [ok] %s\n' "$*"; }
warn() { printf '[qau] [warn] %s\n' "$*" >&2; }
die()  {
  printf '[qau] [error] %s\n' "$*" >&2
  if [[ -n "$LOG_FILE" ]]; then
    printf '[qau] [error] diagnostics written to %s\n' "$LOG_FILE" >&2
    printf '[qau] [error] service logs: sudo journalctl -u %s -n 100 --no-pager\n' "$SERVICE_NAME" >&2
  fi
  exit 1
}

on_error() {
  local rc=$? line=$1
  printf '[qau] [error] command failed at line %s (exit %s)\n' "$line" "$rc" >&2
  if [[ -n "$LOG_FILE" ]]; then
    printf '[qau] [error] diagnostics: %s\n' "$LOG_FILE" >&2
    printf '[qau] [error] node logs:  sudo journalctl -u %s -n 100 --no-pager\n' "$SERVICE_NAME" >&2
  fi
  printf '[qau] [error] fix the issue above and re-run the same command to resume.\n' >&2
  exit "$rc"
}

usage() {
  cat <<'EOF'
Quantaureum validator onboarding (mainnet / testnet)

Usage:
  curl -fsSL https://quantaureum.com/validator.sh | sudo bash
  curl -fsSL https://quantaureum.com/validator.sh | sudo bash -s -- [options]

Options:
  --network mainnet|testnet   Network to join (default: mainnet)
  --commission N              Commission in 1/100 percent (100 = 1%, range 100-5000)
  --import-key FILE           Use an existing qauctl encrypted keystore JSON
  --password-file FILE        Password file for --import-key
  --bootstrap PEERS           Comma-separated bootstrap peers (host:port)
  --external-ip IP            Public IP announced to peers (auto-detected when omitted)
  --rpc-url URL               Public RPC endpoint of the network
  --faucet-url URL            Testnet faucet endpoint (POST /api/faucet)
  --faucet-api-key KEY        Optional X-API-Key for the faucet
  --genesis-url URL           Genesis JSON URL (or use --genesis-file)
  --genesis-file FILE         Local genesis JSON path
  --rpc-port N                Local JSON-RPC port (default 8545, loopback only)
  --ws-port N                 Local WebSocket port (default 8546, loopback only)
  --health-port N             Local health port (default 8080)
  --p2p-port N                P2P port (default 9000)
  --binary-base-url URL|DIR   Override the release download base URL
  --dry-run                   Print the plan and exit
  -h, --help                  Show this help

On mainnet, fund the generated validator address with at least 32 QAU plus a
small gas amount before the stake step. On testnet, the faucet is used instead.
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --network) NETWORK="${2:?--network needs a value}"; shift 2 ;;
      --commission) COMMISSION="${2:?--commission needs a value}"; shift 2 ;;
      --import-key) IMPORT_KEY="${2:?--import-key needs a value}"; shift 2 ;;
      --password-file) IMPORT_PASSWORD_FILE="${2:?--password-file needs a value}"; shift 2 ;;
      --bootstrap) BOOTSTRAP_PEERS="${2:?--bootstrap needs a value}"; shift 2 ;;
      --external-ip) EXTERNAL_IP="${2:?--external-ip needs a value}"; shift 2 ;;
      --rpc-url) RPC_URL="${2:?--rpc-url needs a value}"; shift 2 ;;
      --faucet-url) FAUCET_URL="${2:?--faucet-url needs a value}"; shift 2 ;;
      --faucet-api-key) FAUCET_API_KEY="${2:?--faucet-api-key needs a value}"; shift 2 ;;
      --genesis-url) GENESIS_URL="${2:?--genesis-url needs a value}"; shift 2 ;;
      --genesis-file) GENESIS_FILE="${2:?--genesis-file needs a value}"; shift 2 ;;
      --rpc-port) RPC_PORT="${2:?--rpc-port needs a value}"; shift 2 ;;
      --ws-port) WS_PORT="${2:?--ws-port needs a value}"; shift 2 ;;
      --health-port) HEALTH_PORT="${2:?--health-port needs a value}"; shift 2 ;;
      --p2p-port) P2P_PORT="${2:?--p2p-port needs a value}"; shift 2 ;;
      --binary-base-url) BINARY_BASE_URL="${2:?--binary-base-url needs a value}"; shift 2 ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "unknown option: $1" ;;
    esac
  done
}

# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------
json_field() {
  # json_field <key> [<key> ...] : read JSON from stdin, print nested value
  python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print(""); sys.exit(0)
for k in sys.argv[1:]:
    if isinstance(d, dict):
        d = d.get(k)
    elif isinstance(d, list):
        try: d = d[int(k)]
        except Exception: d = None
    else:
        d = None
    if d is None:
        break
if d is None:
    print("")
elif isinstance(d, bool):
    print("true" if d else "false")
elif isinstance(d, (dict, list)):
    print(json.dumps(d))
else:
    print(d)
' "$@"
}

state_get() {
  if [[ -f "$STATE_FILE" ]]; then
    json_field "$1" < "$STATE_FILE" || true
  fi
}

state_set() {
  mkdir -p "$STATE_DIR"
  python3 - "$STATE_FILE" "$1" "$2" <<'PY'
import json, os, sys
path, key, value = sys.argv[1], sys.argv[2], sys.argv[3]
data = {}
if os.path.exists(path):
    try:
        data = json.load(open(path))
    except Exception:
        data = {}
data[key] = value
tmp = path + ".tmp"
with open(tmp, "w") as f:
    json.dump(data, f, indent=2)
os.replace(tmp, path)
PY
}

fetch_file() {
  # fetch_file <src (url or local path)> <dest>
  local src="$1" dest="$2"
  case "$src" in
    http://*|https://*) curl -fsSL --retry 3 --retry-delay 2 -m 120 -o "$dest" "$src" ;;
    *) [[ -f "$src" ]] || die "file not found: $src"; cp "$src" "$dest" ;;
  esac
}

rpc_call() {
  # rpc_call <url> <method> [<params-json>]
  local url="$1" method="$2" params="${3:-[]}"
  curl -fsS -m 30 -X POST "$url" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"${method}\",\"params\":${params}}"
}

rpc_string() {
  # rpc_result <url> <method> [<params>] : prints .result (or .error.message)
  local out
  out="$(rpc_call "$@")" || return 1
  if echo "$out" | python3 -c 'import sys,json;d=json.load(sys.stdin);sys.exit(0 if "error" not in d else 1)' 2>/dev/null; then
    echo "$out" | json_field result
  else
    echo "$out" | json_field error message >&2
    return 1
  fi
}

hex_to_int() {
  python3 -c 'import sys; print(int(sys.argv[1], 16))' "$1"
}

format_qau() {
  python3 -c 'import sys; from decimal import Decimal; print((Decimal(sys.argv[1]) / Decimal(10**18)).normalize())' "$1"
}

port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q . && return 0
  fi
  python3 - "$port" <<'PY'
import socket, sys
s = socket.socket(); s.settimeout(0.4)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(0)
except Exception:
    sys.exit(1)
PY
}

service_running() {
  command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_NAME"
}

# ---------------------------------------------------------------------------
# Step 1: preflight
# ---------------------------------------------------------------------------
preflight() {
  step "1/7 Preflight checks"

  [[ "$(uname -s)" == "Linux" ]] || die "this script supports Linux only (found $(uname -s))"

  local os_id="" os_ver=""
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    os_id="${ID:-}"; os_ver="${VERSION_ID:-}"
  fi
  if [[ "$os_id" == "ubuntu" ]]; then
    local major="${os_ver%%.*}"
    if [[ "${major:-0}" -ge 22 ]]; then
      ok "OS: Ubuntu ${os_ver}"
    else
      die "Ubuntu ${os_ver} is too old; Ubuntu 22.04+ is required"
    fi
  else
    warn "OS: ${os_id:-unknown} ${os_ver:-} (Ubuntu 22.04+ is the tested platform)"
  fi

  local arch machine
  machine="$(uname -m)"
  case "$machine" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) die "unsupported CPU architecture: $machine (x86_64 or aarch64 required)" ;;
  esac
  ARCH="$arch"
  ok "Architecture: $machine ($arch)"

  local cpus mem_mb mem_avail_mb disk_free_mb
  cpus="$(nproc 2>/dev/null || echo 0)"
  if [[ "$cpus" -lt 4 ]]; then
    die "CPU: ${cpus} cores detected; at least 4 cores are required. Resize the instance and re-run."
  fi
  ok "CPU: ${cpus} cores"

  mem_mb="$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)"
  if [[ "$mem_mb" -lt 7500 ]]; then
    die "RAM: ${mem_mb} MB detected; at least 8 GB is required. Resize the instance and re-run."
  fi
  ok "RAM: ${mem_mb} MB"

  mkdir -p "$(dirname "$STATE_DIR")"
  disk_free_mb="$(df -Pm "$(dirname "$STATE_DIR")" | awk 'NR==2{print $4}')"
  if [[ "$disk_free_mb" -lt 50000 ]]; then
    die "Disk: ${disk_free_mb} MB free; at least 50 GB free is required (500 GB SSD recommended)."
  fi
  if [[ "$disk_free_mb" -lt 500000 ]]; then
    warn "Disk: ${disk_free_mb} MB free; 500 GB+ SSD is recommended for long-term operation"
  else
    ok "Disk: ${disk_free_mb} MB free"
  fi

  local tool missing=()
  for tool in curl sha256sum python3 systemctl; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    die "missing required tools: ${missing[*]}. Install them with: sudo apt-get update && sudo apt-get install -y curl coreutils python3 systemd"
  fi
  ok "Required tools: curl, sha256sum, python3, systemctl"

  if ! service_running; then
    local port
    for port in "$P2P_PORT" "$HEALTH_PORT" "$RPC_PORT" "$WS_PORT"; do
      if port_in_use "$port"; then
        die "port ${port}/tcp is already in use by another process. Free it (sudo ss -ltnp | grep :${port}) or choose a different --*-port, then re-run."
      fi
    done
    ok "Ports ${P2P_PORT}, ${HEALTH_PORT}, ${RPC_PORT}, ${WS_PORT}: free"
  else
    ok "${SERVICE_NAME}.service is already running; skipping port checks"
  fi

  if command -v timedatectl >/dev/null 2>&1; then
    local ntp
    ntp="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
    if [[ "$ntp" == "yes" ]]; then
      ok "Clock: NTP synchronized"
    else
      warn "Clock: NTP is not synchronized; enable it (sudo timedatectl set-ntp true) to avoid block timestamp rejections"
    fi
  fi

  if [[ "$NETWORK" == "testnet" ]]; then
    CHAIN_ID="$TESTNET_CHAIN_ID"
    RPC_URL="${RPC_URL:-$TESTNET_RPC_URL}"
    FAUCET_URL="${FAUCET_URL:-$TESTNET_FAUCET_URL}"
    GENESIS_URL="${GENESIS_URL:-$TESTNET_GENESIS_URL}"
  elif [[ "$NETWORK" == "mainnet" ]]; then
    CHAIN_ID="$MAINNET_CHAIN_ID"
    RPC_URL="${RPC_URL:-$MAINNET_RPC_URL}"
    GENESIS_URL="${GENESIS_URL:-$MAINNET_GENESIS_URL}"
  else
    die "unknown network: ${NETWORK} (expected testnet or mainnet)"
  fi

  if [[ "$NETWORK" == "mainnet" && -z "$BOOTSTRAP_PEERS" ]]; then
    BOOTSTRAP_PEERS="$MAINNET_DEFAULT_BOOTSTRAPS"
  fi

  [[ "$COMMISSION" -ge 100 && "$COMMISSION" -le 5000 ]] || die "--commission must be between 100 (1%) and 5000 (50%)"

  local chain_out
  if ! chain_out="$(rpc_string "$RPC_URL" eth_chainId '[]' 2>/dev/null)"; then
    die "cannot reach the ${NETWORK} RPC at ${RPC_URL}. Check network access to the endpoint, then re-run."
  fi
  local remote_chain
  remote_chain="$(hex_to_int "$chain_out")"
  if [[ "$remote_chain" != "$CHAIN_ID" ]]; then
    die "RPC ${RPC_URL} reports chainID ${remote_chain}, expected ${CHAIN_ID} for ${NETWORK}"
  fi
  ok "Network: ${NETWORK} (chainID ${CHAIN_ID}) reachable at ${RPC_URL}"
}

# ---------------------------------------------------------------------------
# Step 2: pinned binaries
# ---------------------------------------------------------------------------
install_binaries() {
  step "2/7 Installing pinned binaries (${RELEASE})"
  local tmpdir
  tmpdir="$(mktemp -d /tmp/qau-binaries.XXXXXX)"

  local manifest="$tmpdir/SHA256SUMS"
  fetch_file "${BINARY_BASE_URL%/}/SHA256SUMS" "$manifest" || die "failed to download SHA256SUMS from ${BINARY_BASE_URL}"
  local manifest_actual
  manifest_actual="$(sha256sum "$manifest" | awk '{print $1}')"
  if [[ "$manifest_actual" != "$SHA256SUMS_PIN" ]]; then
    die "release manifest hash mismatch: got ${manifest_actual}, expected ${SHA256SUMS_PIN}. Refusing to install unverified binaries."
  fi
  ok "Release manifest verified (sha256 ${manifest_actual:0:16}...)"

  local bin artifact expected actual dest tmpbin
  for bin in qaud qauctl sign_stake convert_bech32; do
    artifact="${bin}-linux-${ARCH}"
    expected="$(awk -v a="$artifact" '$2 == a || $2 == ("*" a) {print $1}' "$manifest" | head -1)"
    [[ -n "$expected" ]] || die "no checksum for ${artifact} in the release manifest (architecture ${ARCH} may not be published yet)"
    dest="$BIN_DIR/$bin"
    if [[ -x "$dest" ]]; then
      actual="$(sha256sum "$dest" | awk '{print $1}')"
      if [[ "$actual" == "$expected" ]]; then
        ok "$bin already installed (pinned version)"
        continue
      fi
      warn "replacing existing $dest (hash mismatch); a backup is kept as ${dest}.bak"
      cp -p "$dest" "${dest}.bak"
    fi
    tmpbin="$tmpdir/$bin"
    fetch_file "${BINARY_BASE_URL%/}/${artifact}" "$tmpbin" || die "failed to download ${artifact}"
    actual="$(sha256sum "$tmpbin" | awk '{print $1}')"
    if [[ "$actual" != "$expected" ]]; then
      die "checksum mismatch for ${artifact}: got ${actual}, expected ${expected}"
    fi
    # Atomic rename over the destination: unlike writing the running executable
    # in place (ETXTBSY), rename(2) safely replaces the path while qaud keeps
    # running the old inode; write_unit_and_start restarts it on the new binary.
    staged="${dest}.new.$$"
    install -m 0755 "$tmpbin" "$staged"
    mv -f "$staged" "$dest"
    ok "installed $bin (${RELEASE}, sha256 ${actual:0:16}...)"
  done
  rm -rf "$tmpdir"
  state_set "release" "$RELEASE"
  state_set "manifest_sha256" "$manifest_actual"
}

# ---------------------------------------------------------------------------
# Step 3: Dilithium3 key
# ---------------------------------------------------------------------------
prepare_key() {
  step "3/7 Dilithium3 keystore"
  mkdir -p "$STATE_DIR" "$STATE_DIR/keystore"
  chmod 700 "$STATE_DIR"
  chmod 700 "$STATE_DIR/keystore"

  local existing_key
  existing_key="$(find "$STATE_DIR/keystore" -maxdepth 1 -name '*.json' -type f 2>/dev/null | head -1 || true)"

  if [[ -n "$IMPORT_KEY" ]]; then
    [[ -f "$IMPORT_KEY" ]] || die "--import-key: file not found: $IMPORT_KEY"
    [[ -f "$IMPORT_PASSWORD_FILE" ]] || die "--import-key requires --password-file (the keystore password) or QAU_KEY_PASSWORD_FILE"
    ADDRESS_BECH32="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("address",""))' "$IMPORT_KEY" 2>/dev/null || true)"
    [[ -n "$ADDRESS_BECH32" ]] || die "cannot read the keystore address from $IMPORT_KEY (expected a qauctl encrypted keystore JSON)"
    # R1-E-04: never derive a filesystem path from an unvalidated address
    # string (path traversal); accept only canonical QAU base32 or 0x hex.
    [[ "$ADDRESS_BECH32" =~ ^(QAU[A-Z0-9]{20,80}|0x[0-9a-fA-F]{40})$ ]] || die "invalid keystore address: ${ADDRESS_BECH32}"
    KEYSTORE_PATH="$STATE_DIR/keystore/$(echo "$ADDRESS_BECH32" | tr 'A-Z' 'a-z').json"
    if [[ ! -f "$KEYSTORE_PATH" ]]; then
      install -m 0600 "$IMPORT_KEY" "$KEYSTORE_PATH"
      ok "imported keystore for ${ADDRESS_BECH32}"
    else
      ok "keystore already imported for ${ADDRESS_BECH32}"
    fi
    install -m 0600 "$IMPORT_PASSWORD_FILE" "$PASS_FILE"
  elif [[ -n "$existing_key" ]]; then
    KEYSTORE_PATH="$existing_key"
    ADDRESS_BECH32="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("address",""))' "$KEYSTORE_PATH")"
    ok "reusing existing keystore for ${ADDRESS_BECH32}"
  else
    if [[ ! -f "$PASS_FILE" ]]; then
      (umask 077; python3 -c 'import secrets; print(secrets.token_hex(24))' > "$PASS_FILE")
      chmod 600 "$PASS_FILE"
    fi
    local gen_out
    gen_out="$(qauctl --datadir "$STATE_DIR" key generate --password-file "$PASS_FILE" 2>&1)" \
      || die "qauctl key generate failed: $gen_out"
    ADDRESS_BECH32="$(printf '%s\n' "$gen_out" | grep -oE 'QAU[A-Z0-9]+' | head -1)"
    [[ -n "$ADDRESS_BECH32" ]] || die "could not parse the generated address from qauctl output"
    KEYSTORE_PATH="$STATE_DIR/keystore/$(echo "$ADDRESS_BECH32" | tr 'A-Z' 'a-z').json"
    ok "generated a new Dilithium3 keystore (encrypted)"
  fi

  if [[ "$ADDRESS_BECH32" == 0x* ]]; then
    ADDRESS_HEX="$ADDRESS_BECH32"
  else
    ADDRESS_HEX="$(convert_bech32 "$ADDRESS_BECH32" | awk '{print $3}')"
  fi
  [[ "$ADDRESS_HEX" == 0x* && ${#ADDRESS_HEX} -eq 42 ]] || die "failed to derive the 0x address from the keystore"

  state_set "address_hex" "$ADDRESS_HEX"
  state_set "address_bech32" "$ADDRESS_BECH32"

  log "Validator address : ${ADDRESS_HEX} (${ADDRESS_BECH32})"
  log "Keystore          : ${KEYSTORE_PATH}"
  log "Keystore password : ${PASS_FILE}"
  warn "BACK UP BOTH FILES NOW to an offline location. A lost keystore or password cannot be recovered and your stake would be locked."
}

# ---------------------------------------------------------------------------
# Step 4: testnet faucet
# ---------------------------------------------------------------------------
account_balance_wei() {
  local bal
  bal="$(rpc_string "$RPC_URL" eth_getBalance "[\"${ADDRESS_HEX}\",\"latest\"]")" || return 1
  hex_to_int "$bal"
}

claim_faucet() {
  if [[ "$NETWORK" != "testnet" ]]; then
    step "4/7 Mainnet funding check"
    wei_ge() { python3 -c 'import sys; sys.exit(0 if int(sys.argv[1]) >= int(sys.argv[2]) else 1)' "$1" "$2"; }
    local balance required
    # Stake amount plus a small buffer for the canonical stake transaction gas.
    required="$(python3 -c 'import sys; print(int(sys.argv[1]) + 1000000)' "$STAKE_WEI")"
    balance="$(account_balance_wei)" || die "failed to read account balance from ${RPC_URL}"
    if ! wei_ge "$balance" "$required"; then
      die "validator address ${ADDRESS_HEX} (${ADDRESS_BECH32}) has balance $(format_qau "$balance") QAU, but mainnet staking requires at least 32 QAU plus gas. Fund this address on Quantaureum mainnet (chain ID 1668) from a wallet or the airdrop (https://quantaureum.com/airdrop/), then re-run the same command to resume."
    fi
    ok "account is funded (balance $(format_qau "$balance") QAU); faucet skipped on mainnet"
    return 0
  fi

  step "4/7 Testnet faucet"
  wei_ge() { python3 -c 'import sys; sys.exit(0 if int(sys.argv[1]) >= int(sys.argv[2]) else 1)' "$1" "$2"; }

  local balance
  balance="$(account_balance_wei)" || die "failed to read account balance from ${RPC_URL}"
  if wei_ge "$balance" "$STAKE_WEI"; then
    ok "account already funded (balance $(format_qau "$balance") QAU); skipping faucet"
    return 0
  fi

  if [[ -n "$(state_get faucet_claimed)" && "$(state_get faucet_claimed)" == "pending" ]]; then
    log "previous faucet claim is still pending; checking balance"
  else
    log "requesting 100 testnet QAU from ${FAUCET_URL}"
    local resp http_code body resp_file
    resp_file="$(mktemp /tmp/qau-faucet-resp.XXXXXX)"
    chmod 600 "$resp_file"
    local curl_args=(-sS -m 120 -o "$resp_file" -w '%{http_code}' -X POST "$FAUCET_URL" \
      -H 'Content-Type: application/json' -d "{\"address\":\"${ADDRESS_HEX}\"}")
    if [[ -n "$FAUCET_API_KEY" ]]; then
      curl_args+=(-H "X-API-Key: ${FAUCET_API_KEY}")
    fi
    http_code="$(curl "${curl_args[@]}" || true)"
    body="$(cat "$resp_file" 2>/dev/null || true)"
    rm -f "$resp_file"
    case "$http_code" in
      200|202)
        ok "faucet accepted the request: $(printf '%s' "$body" | head -c 200)"
        state_set "faucet_claimed" "pending"
        ;;
      429)
        die "faucet rate limit reached (HTTP 429): ${body}. The faucet allows one claim per address per 24h; wait or fund the address from another wallet, then re-run."
        ;;
      *)
        die "faucet request failed (HTTP ${http_code:-000}): ${body:-no response}. Check ${FAUCET_URL} or ask in the community chat, then re-run."
        ;;
    esac
  fi

  log "waiting for the faucet transaction to be included (up to ${FAUCET_TIMEOUT}s)"
  local waited=0
  while [[ "$waited" -lt "$FAUCET_TIMEOUT" ]]; do
    sleep 5
    waited=$((waited + 5))
    balance="$(account_balance_wei || echo 0)"
    if wei_ge "$balance" "$STAKE_WEI"; then
      ok "received funds: balance $(format_qau "$balance") QAU"
      state_set "faucet_claimed" "done"
      return 0
    fi
    if (( waited % 30 == 0 )); then log "still waiting for faucet funds (${waited}s elapsed)"; fi
  done
  die "faucet funds did not arrive within ${FAUCET_TIMEOUT}s. Check the claim on the explorer, then re-run to continue."
}

# ---------------------------------------------------------------------------
# Step 5: stake
# ---------------------------------------------------------------------------
get_stake_json() {
  rpc_call "$RPC_URL" qau_getStake "[\"${ADDRESS_HEX}\"]" || true
}

wait_for_activation() {
  local stake_json found confirm_wait=0
  while true; do
    stake_json="$(get_stake_json)"
    found="$(printf '%s' "$stake_json" | json_field result found)"
    if [[ "$found" == "true" ]]; then
      break
    fi
    if [[ "$confirm_wait" -ge 180 ]]; then
      die "stake transaction was accepted but is not on-chain after ${confirm_wait}s; check the transaction and re-run"
    fi
    sleep 6
    confirm_wait=$((confirm_wait + 6))
    if (( confirm_wait % 30 == 0 )); then log "waiting for the stake transaction to be included in a block (${confirm_wait}s)"; fi
  done
  log "stake accepted on-chain (amount $(format_qau "$(printf '%s' "$stake_json" | json_field result amount)") QAU). Waiting for the 4-epoch activation queue to complete (up to ${ACTIVATION_TIMEOUT}s)..."
  local waited=0 status
  while [[ "$waited" -lt "$ACTIVATION_TIMEOUT" ]]; do
    status="$(rpc_call "$RPC_URL" qau_qposStatus '[]' | python3 -c '
import json, sys
addr = sys.argv[1].lower().replace("0x", "")
try:
    d = json.load(sys.stdin).get("result", {})
except Exception:
    print("pending"); sys.exit(0)
for v in d.get("validators", []) or []:
    a = str(v.get("address", "")).lower().replace("0x", "")
    if a == addr and v.get("active"):
        print("active"); sys.exit(0)
print("pending")
' "$ADDRESS_HEX")"
    if [[ "$status" == "active" ]]; then
      ok "validator is ACTIVE in the QPOS validator set"
      state_set "validator_active" "true"
      return 0
    fi
    sleep 12
    waited=$((waited + 12))
    if (( waited % 60 == 0 )); then
      log "validator activation pending (${waited}s elapsed; new validators activate at an epoch boundary after a 4-epoch queue delay, about 25 minutes)"
    fi
  done
  warn "validator is staked but not yet active after ${ACTIVATION_TIMEOUT}s; check qau_qposStatus on a synced RPC. The validator stays queued for activation; re-run later to confirm."
  return 1
}

stake_validator() {
  step "5/7 Stake 32 QAU"
  local stake_json found amount
  stake_json="$(get_stake_json)"
  found="$(printf '%s' "$stake_json" | json_field result found)"
  amount="$(printf '%s' "$stake_json" | json_field result amount)"
  if [[ "$found" == "true" && -n "$amount" && "$(python3 -c 'import sys; print(1 if int(sys.argv[1]) >= int(sys.argv[2]) else 0)' "${amount:-0}" "$STAKE_WEI")" == "1" ]]; then
    ok "stake already on-chain ($(format_qau "${amount:-0}") QAU); skipping submission"
  else
    local nonce_hex account_nonce
    nonce_hex="$(rpc_string "$RPC_URL" eth_getTransactionCount "[\"${ADDRESS_HEX}\",\"latest\"]")" \
      || die "failed to read the account nonce from ${RPC_URL}"
    account_nonce="$(hex_to_int "$nonce_hex")"

    local signed sign_err_file
    sign_err_file="$(mktemp /tmp/qau-sign-err.XXXXXX)"
    chmod 600 "$sign_err_file"
    signed="$(sign_stake "$KEYSTORE_PATH" "$PASS_FILE" "$ADDRESS_HEX" "$STAKE_WEI" "$account_nonce" stake "$CHAIN_ID" "$COMMISSION" 2>"$sign_err_file")" \
      || die "sign_stake failed: $(head -3 "$sign_err_file" 2>/dev/null; rm -f "$sign_err_file")"
    rm -f "$sign_err_file"

    local payload
    payload="$(SIGNED_JSON="$signed" python3 - "$ADDRESS_HEX" "$STAKE_WEI" "$COMMISSION" <<'PY'
import json, os, sys
s = json.loads(os.environ["SIGNED_JSON"])
addr, amount, commission = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "qau_stake",
                  "params": [addr, amount, commission, s["nonce"], s["signature"], s["pubkey"]]}))
PY
)" || die "failed to prepare the qau_stake payload"

    local stake_resp
    stake_resp="$(curl -sS -m 60 -X POST "$RPC_URL" -H 'Content-Type: application/json' -d "$payload")" \
      || die "qau_stake request failed"
    if printf '%s' "$stake_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if "error" not in d else 1)' 2>/dev/null; then
      local tx_hash
      tx_hash="$(printf '%s' "$stake_resp" | json_field result txHash)"
      ok "stake submitted: tx ${tx_hash:-n/a}"
      state_set "stake_tx" "${tx_hash:-}"
      state_set "validator_active" "pending"
    else
      die "qau_stake rejected: $(printf '%s' "$stake_resp" | json_field error message) (re-run takes a fresh nonce and retries safely)"
    fi
  fi
}

# ---------------------------------------------------------------------------
# Step 6: genesis + config + systemd
# ---------------------------------------------------------------------------
install_genesis() {
  mkdir -p "$ETC_DIR"
  local tmp
  tmp="$(mktemp /tmp/qau-genesis.XXXXXX.json)"
  if [[ -n "$GENESIS_FILE" ]]; then
    fetch_file "$GENESIS_FILE" "$tmp" || die "cannot read genesis from ${GENESIS_FILE}"
  else
    fetch_file "$GENESIS_URL" "$tmp" || die "failed to download genesis from ${GENESIS_URL}. Re-run with --genesis-file <path> if you have a local copy."
  fi
  local chain
  chain="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("chainId",""))' "$tmp" 2>/dev/null || true)"
  [[ -n "$chain" ]] || die "genesis file is not valid JSON (missing chainId)"
  if [[ "$chain" != "$CHAIN_ID" ]]; then
    die "genesis chainId ${chain} does not match ${NETWORK} chainID ${CHAIN_ID}"
  fi
  if [[ -f "$GENESIS_DEST" ]] && cmp -s "$tmp" "$GENESIS_DEST"; then
    rm -f "$tmp"
    ok "genesis already present (chainId ${chain})"
  else
    [[ -f "$GENESIS_DEST" ]] && cp -p "$GENESIS_DEST" "${GENESIS_DEST}.bak"
    install -m 0644 "$tmp" "$GENESIS_DEST"
    rm -f "$tmp"
    ok "genesis installed (chainId ${chain}, sha256 $(sha256sum "$GENESIS_DEST" | awk '{print substr($1,1,16)}')...)"
  fi
}

detect_external_ip() {
  if [[ -n "$EXTERNAL_IP" ]]; then return 0; fi
  EXTERNAL_IP="$(curl -fsS -m 8 https://api.ipify.org 2>/dev/null || true)"
  if [[ -z "$EXTERNAL_IP" ]]; then
    die "could not auto-detect the public IP. Pass --external-ip <your.public.ip> and re-run."
  fi
}

write_config() {
  local peers_json
  if [[ -n "$BOOTSTRAP_PEERS" ]]; then
    peers_json="$(python3 -c 'import json,sys; print(json.dumps([p.strip() for p in sys.argv[1].split(",") if p.strip()]))' "$BOOTSTRAP_PEERS")"
  else
    peers_json="[]"
  fi
  if [[ "$peers_json" == "[]" ]]; then
    die "no bootstrap peers configured. Pass --bootstrap <host:port[,host:port]> (published bootnodes), then re-run."
  fi
  QAU_CFG_NETWORK="$NETWORK" QAU_CFG_NETWORK_ID="$CHAIN_ID" QAU_CFG_GENESIS="$GENESIS_DEST" QAU_CFG_DATA_DIR="$STATE_DIR" \
  QAU_CFG_LISTEN="0.0.0.0:${P2P_PORT}" QAU_CFG_EXTERNAL_IP="$EXTERNAL_IP" QAU_CFG_PEERS_JSON="$peers_json" \
  QAU_CFG_RPC_PORT="$RPC_PORT" QAU_CFG_WS_PORT="$WS_PORT" QAU_CFG_HEALTH_PORT="$HEALTH_PORT" \
  QAU_CFG_KEYSTORE="$KEYSTORE_PATH" QAU_CFG_PASS="$PASS_FILE" QAU_CFG_OUT="$CONFIG_FILE" \
  python3 - <<'PY'
import json, os, shutil, time
cfg = {
    "name": "qau-validator",
    "network": os.environ["QAU_CFG_NETWORK"],
    "networkId": int(os.environ["QAU_CFG_NETWORK_ID"]),
    "genesisFile": os.environ["QAU_CFG_GENESIS"],
    "dataDir": os.environ["QAU_CFG_DATA_DIR"],
    "nodeKeyPath": os.path.join(os.environ["QAU_CFG_DATA_DIR"], "nodekey"),
    "listenAddr": os.environ["QAU_CFG_LISTEN"],
    "externalIP": os.environ["QAU_CFG_EXTERNAL_IP"],
    "bootstrapPeers": json.loads(os.environ["QAU_CFG_PEERS_JSON"]),
    "maxPeers": 50,
    "rpcEnabled": True,
    "rpcAddr": "127.0.0.1:" + os.environ["QAU_CFG_RPC_PORT"],
    "wsEnabled": True,
    "wsAddr": "127.0.0.1:" + os.environ["QAU_CFG_WS_PORT"],
    "healthEnabled": True,
    "healthAddr": "127.0.0.1:" + os.environ["QAU_CFG_HEALTH_PORT"],
    "metricsEnabled": False,
    "validatorEnabled": True,
    "validatorKey": os.environ["QAU_CFG_KEYSTORE"],
    "validatorPasswordFile": os.environ["QAU_CFG_PASS"],
    "blockProducer": True,
    "devMode": False,
    "blockInterval": 12,
    "syncMode": "full",
    "logLevel": "info",
    "logFormat": "text",
}
out = os.environ["QAU_CFG_OUT"]
if os.path.exists(out):
    try:
        with open(out) as f:
            if json.load(f) == cfg:
                print("unchanged"); raise SystemExit(0)
    except Exception:
        pass
    shutil.copy2(out, out + ".bak-" + time.strftime("%Y%m%d%H%M%S"))
with open(out, "w") as f:
    json.dump(cfg, f, indent=2)
os.chmod(out, 0o644)
print("written")
PY
  ok "node config: ${CONFIG_FILE}"
}

write_unit_and_start() {
  local unit
  unit="$(cat <<EOF
[Unit]
Description=Quantaureum validator node (${NETWORK}, chainID ${CHAIN_ID})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${STATE_DIR}
ExecStart=${BIN_DIR}/qaud --config ${CONFIG_FILE} --graphql=false
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
)"
  if [[ -f "$UNIT_FILE" ]] && [[ "$(cat "$UNIT_FILE")" == "$unit" ]]; then
    ok "systemd unit unchanged"
  else
    printf '%s\n' "$unit" > "$UNIT_FILE"
    systemctl daemon-reload
    ok "systemd unit written: ${UNIT_FILE}"
  fi
  systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
  systemctl restart "$SERVICE_NAME"
  ok "qau.service started"
}

# ---------------------------------------------------------------------------
# Step 7: health + sync + acceptance
# ---------------------------------------------------------------------------
local_rpc() {
  rpc_call "http://127.0.0.1:${RPC_PORT}" "$@"
}

wait_for_ready() {
  log "--- waiting for the node to start and sync ---"
  local local_rpc_url="http://127.0.0.1:${RPC_PORT}"

  local waited=0 chain=""
  while [[ "$waited" -lt "$START_TIMEOUT" ]]; do
    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
      die "${SERVICE_NAME}.service is not running. Check: sudo journalctl -u ${SERVICE_NAME} -n 100 --no-pager"
    fi
    chain="$(rpc_string "$local_rpc_url" eth_chainId '[]' 2>/dev/null || true)"
    if [[ -n "$chain" ]]; then
      break
    fi
    sleep 5
    waited=$((waited + 5))
    if (( waited % 30 == 0 )); then log "waiting for local RPC on 127.0.0.1:${RPC_PORT} (${waited}s)"; fi
  done
  [[ -n "$chain" ]] || die "local RPC did not come up within ${START_TIMEOUT}s. Check: sudo journalctl -u ${SERVICE_NAME} -n 100 --no-pager"
  local lchain
  lchain="$(hex_to_int "$chain")"
  [[ "$lchain" == "$CHAIN_ID" ]] || die "local node reports chainID ${lchain}, expected ${CHAIN_ID}"
  ok "local node RPC is up (chainID ${lchain})"

  local local_h remote_h diff waited_sync=0
  while [[ "$waited_sync" -lt "$SYNC_TIMEOUT" ]]; do
    local_h="$(rpc_string "$local_rpc_url" eth_blockNumber '[]' 2>/dev/null || echo 0x0)"
    remote_h="$(rpc_string "$RPC_URL" eth_blockNumber '[]' 2>/dev/null || echo 0x0)"
    local_h="$(hex_to_int "$local_h")"
    remote_h="$(hex_to_int "$remote_h")"
    diff=$((remote_h - local_h))
    if (( diff < 0 )); then diff=$(( -diff )); fi
    if (( diff <= 2 )); then
      ok "node is in sync (local height ${local_h}, network height ${remote_h})"
      return 0
    fi
    sleep 10
    waited_sync=$((waited_sync + 10))
    if (( waited_sync % 60 == 0 )); then log "syncing: local height ${local_h} / network ${remote_h} (${waited_sync}s)"; fi
  done
  warn "node is still syncing (local ${local_h}, network ${remote_h}) after ${SYNC_TIMEOUT}s; the node keeps syncing in the background"
  return 1
}

print_acceptance() {
  step "7/7 Acceptance summary"
  local local_rpc_url="http://127.0.0.1:${RPC_PORT}"
  local height=0 syncing="unknown" health="n/a" qpos_status="not-checked"
  height="$(rpc_string "$local_rpc_url" eth_blockNumber '[]' 2>/dev/null || echo 0x0)"
  height="$(hex_to_int "$height" 2>/dev/null || echo 0)"
  local syncing_raw
  syncing_raw="$(rpc_string "$local_rpc_url" eth_syncing '[]' 2>/dev/null || true)"
  if [[ "$syncing_raw" == "false" ]]; then syncing="false (in sync)"; elif [[ -n "$syncing_raw" ]]; then syncing="in progress"; fi
  if command -v curl >/dev/null 2>&1; then
    health="$(curl -sS -m 5 "http://127.0.0.1:${HEALTH_PORT}/health" 2>/dev/null | head -c 120 || true)"
    [[ -n "$health" ]] || health="not-responding"
  fi
  qpos_status="$(rpc_call "$RPC_URL" qau_qposStatus '[]' | python3 -c '
import json, sys
addr = sys.argv[1].lower().replace("0x", "")
try:
    d = json.load(sys.stdin).get("result", {})
except Exception:
    print("unknown"); sys.exit(0)
for v in d.get("validators", []) or []:
    if str(v.get("address", "")).lower().replace("0x", "") == addr and v.get("active"):
        print("active"); sys.exit(0)
print("pending")
' "$ADDRESS_HEX" || echo "unknown")"

  cat <<EOF

================= Quantaureum validator acceptance =================
Network             : ${NETWORK} (chainID ${CHAIN_ID})
Validator address   : ${ADDRESS_HEX}
Address (bech32)    : ${ADDRESS_BECH32}
Keystore            : ${KEYSTORE_PATH}
Keystore password   : ${PASS_FILE}
Stake               : 32 QAU (commission ${COMMISSION} = $(python3 -c "print(${COMMISSION}/100)")%)
Stake transaction   : $(state_get stake_tx || true)
Validator status    : ${qpos_status}
Service             : $(systemctl is-active "$SERVICE_NAME" 2>/dev/null || echo unknown) (systemd unit ${SERVICE_NAME})
Local RPC           : ${local_rpc_url}  height=${height}  syncing=${syncing}
Health endpoint     : http://127.0.0.1:${HEALTH_PORT}/health -> ${health}
Node logs           : sudo journalctl -u ${SERVICE_NAME} -f
Onboarding log      : ${LOG_FILE}
====================================================================
EOF

  if [[ "$qpos_status" != "active" ]]; then
    warn "validator is not active yet — new validators activate at an epoch boundary after a 4-epoch queue delay (about 25 minutes). Re-run this script later to confirm."
  fi
  if [[ -n "$(command -v ufw 2>/dev/null || true)" ]] && ufw status 2>/dev/null | grep -qi "Status: active"; then
    log "ufw is active. If you want public P2P/health access, run:"
    log "  sudo ufw allow ${P2P_PORT}/tcp && sudo ufw allow ${HEALTH_PORT}/tcp"
    log "Keep RPC ports ${RPC_PORT}/${WS_PORT} bound to loopback — never expose them publicly."
  fi
  log "Next steps: back up the keystore and password file offline; then watch your validator with: sudo journalctl -u ${SERVICE_NAME} -f"
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
main() {
  parse_args "$@"

  if [[ "$DRY_RUN" == "1" ]]; then
    case "$NETWORK" in
      mainnet) CHAIN_ID="$MAINNET_CHAIN_ID" ;;
      testnet) CHAIN_ID="$TESTNET_CHAIN_ID" ;;
    esac
    log "dry-run plan (network=${NETWORK}, chainID=${CHAIN_ID:-unknown}, release=${RELEASE}, commission=${COMMISSION})"
    log "1. preflight  2. install pinned binaries from ${BINARY_BASE_URL}  3. generate Dilithium3 keystore"
    log "4. funding check  5. sign_stake (chainID ${CHAIN_ID}, 32 QAU)  6. write /etc/quantaureum/config.json + qau.service"
    log "7. wait for sync and print acceptance"
    exit 0
  fi

  if [[ "${EUID}" -ne 0 ]]; then
    die "must run as root. Re-run with: curl -fsSL https://quantaureum.com/validator.sh | sudo bash"
  fi

  local user_home="${HOME:-/root}"
  if [[ -n "${SUDO_USER:-}" ]]; then
    user_home="$(getent passwd "$SUDO_USER" | cut -d: -f6 || echo /root)"
  fi
  LOG_FILE="${QAU_LOG_FILE:-${user_home}/qau-onboarding.log}"
  touch "$LOG_FILE" 2>/dev/null || LOG_FILE="/var/lib/quantaureum-onboarding.log"
  export QAU_ONBOARDING_LOG="$LOG_FILE"
  exec > >(tee -a "$LOG_FILE") 2>&1
  trap 'on_error $LINENO' ERR

  log "Quantaureum validator onboarding v${SCRIPT_VERSION} (network=${NETWORK}, release=${RELEASE})"
  log "date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  mkdir -p "$STATE_DIR" "$ETC_DIR"
  chmod 700 "$STATE_DIR"

  preflight
  install_binaries
  prepare_key
  claim_faucet
  stake_validator
  install_genesis
  step "6/7 Configuring the node service"
  detect_external_ip
  write_config
  write_unit_and_start
  wait_for_ready || true
  wait_for_activation || true
  print_acceptance
}

main "$@"
