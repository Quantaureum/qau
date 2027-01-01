# Quantaureum Validator Onboarding Guide

> **Version**: v1.2 | **Updated**: 2027-01-01 | **Network**: Mainnet ChainID 1668 (live; validator onboarding open) / Testnet ChainID 1669 (currently offline) / Devnet 1333
>
> **Recommended: one-command script (mainnet).** On a fresh Ubuntu 22.04 server, run:
>
> ```bash
> curl -fsSL https://quantaureum.com/validator.sh | sudo bash
> ```
>
> The script performs preflight checks, installs the pinned release binaries (verified against a SHA-256 manifest), creates your encrypted Dilithium3 keystore, checks that the new validator address holds at least 32 QAU plus gas on mainnet, signs and submits the 32 QAU stake, writes the node config and `qau.service`, and waits until your validator is active. It is idempotent and logs to `~/qau-onboarding.log`. A new address starts empty: the first run prints your validator address and stops at the funding check; fund it from a wallet (or the 50 QAU airdrop at https://quantaureum.com/airdrop/ if eligible), then re-run the same command to resume. The manual steps in Sections 4–5 remain available for operators who prefer to run each step themselves.
>
> **Status note:** Mainnet (chain ID 1668) is running with the six genesis validators and external validator onboarding is open. The public testnet (chain ID 1669) is currently offline. Devnet (chain ID 1333) is for local development.

---

## 1. Overview

### What is a Validator

Validators are core participants in the Quantaureum network, responsible for proposing new blocks, attesting to block validity, and applying threshold signatures to final blocks. By staking QAU tokens, validators earn the right to participate in consensus while also earning block rewards and transaction fees.

### Stardust Consensus Three-Chamber Architecture

Quantaureum adopts **Stardust Consensus**, an innovative consensus mechanism that combines QPOS (Quantum Proof of Stake) with QTD (Quantaureum Threshold Dilithium), inspired by the ancient Chinese Three Departments and Six Ministries system:

| Chamber | Role | Members | Responsibilities |
|------|------|------|------|
| **Secretariat** | Proposer | Rotating | Selected by staking weight; bundles transactions and proposes new blocks |
| **Chancellery** | Attestation | 128 people | Attestation votes on proposed blocks to confirm validity |
| **Department of State Affairs** | QTD Sealer | 3 people | Applies a final seal to blocks using QTD threshold signatures, ensuring immutability |

**In simple terms**: the Secretariat drafts the proposal, the Chancellery reviews it, and the Department of State Affairs seals it into effect. The three work together to ensure blocks are both efficient and secure.

### Why Become a Validator

- **Earn rewards**: block rewards + transaction fees per block production cycle
- **Participate in governance**: validators hold voting rights over network governance
- **Quantum security**: uses Dilithium3 post-quantum cryptography to withstand future quantum computing attacks
- **Ecosystem building**: as an early validator, help grow the network and its validator community

---

## 2. Hardware Requirements

### Minimum Configuration

| Item | Requirement |
|------|------|
| CPU | 4 cores (ARM64 or x86_64) |
| Memory | 8 GB |
| Storage | 500 GB SSD |
| Bandwidth | 100 Mbps |
| Operating System | Linux (Ubuntu 22.04+ recommended) |

### Recommended Configuration

| Item | Requirement |
|------|------|
| CPU | 8 cores (ARM64 or x86_64) |
| Memory | 16 GB |
| Storage | 1 TB NVMe SSD |
| Bandwidth | 1 Gbps |
| Operating System | Linux (Ubuntu 22.04+ recommended) |

### Network Requirements

| Port | Protocol | Purpose | Exposure |
|------|------|------|---------|
| 9000 | TCP | P2P node communication | Public |
| 8080 | TCP | Health check | Public |
| 8545 | HTTP | JSON-RPC | Local only (127.0.0.1) |
| 8546 | WebSocket | WS-RPC | Local only (127.0.0.1) |

> **Security note**: Never expose the RPC ports (8545/8546) to the public internet, as this could lead to node abuse. For remote access, use an SSH tunnel or reverse proxy.

### Storage Requirements

- Block data grows at roughly **1-2 GB/day**; make sure to reserve sufficient space
- SSDs are recommended; mechanical hard drives severely impact sync speed and block production performance
- Consider configuring disk usage monitoring alerts (80% threshold)

---

## 3. Staking Requirements

### Core Parameters

| Parameter | Value |
|------|-----|
| Minimum stake | **32 QAU** |
| Maximum number of validators | **100** |
| Unbonding period | **21 days** |
| Commission range | **1% - 50%** |
| Slot time | **12 seconds** |

### Risk Notes

1. **Slashing risk**: if a validator double-signs (double vote) or performs a surround vote, it will be slashed
2. **Jail risk**: prolonged downtime or misbehavior results in being jailed, during which no rewards are earned
3. **Lock-up risk**: staked QAU cannot be transferred during the unbonding period (21 days); make sure you keep enough liquidity
4. **Key loss risk**: a lost Dilithium3 key cannot be recovered, **always back it up**
5. **Hardware failure risk**: no rewards are earned while the node is offline; consider redundancy and monitoring

---

## 4. Quick Start

### 4.1 One command (recommended)

On a fresh Ubuntu 22.04 server (x86_64), run:

```bash
curl -fsSL https://quantaureum.com/validator.sh | sudo bash
```

The script is resumable and safe to re-run; completed steps are skipped and an existing key or stake is reused. Useful options:

```bash
# Review the script first, or pass options after --
curl -fsSL https://quantaureum.com/validator.sh -o validator.sh
sudo bash validator.sh --commission 500 --bootstrap host:9000

# Reuse an existing encrypted qauctl keystore
sudo bash validator.sh --import-key ./keystore.json --password-file ./validator.pass
```

Mainnet is the default network (`--network mainnet`). On mainnet the stake transaction must be funded: after the first run prints your validator address, transfer at least 32 QAU plus a small gas amount to it on chain ID 1668, then run the same command again. The default public seed peer is `quantaureum.com:9000`; use `--bootstrap host:9000[,host:9000]` to add peers. Keep the keystore and password file backed up offline. The script finishes by printing your validator address, stake transaction, node height and log paths.

> **Testnet (`--network testnet`)** is currently offline. When it is restored it uses the same script with `--network testnet` and the testnet faucet; on mainnet no faucet is used.

### 4.2 Manual quick start (5 steps)

For operators running each step by hand (see Section 5 for details):

```
Step 1: Generate an encrypted Dilithium3 keystore
  |
  v
Step 2: Fund the address (mainnet transfer; testnet faucet) and stake 32 QAU
  |
  v
Step 3: Deploy the validator node
  |
  v
Step 4: Start and sync
  |
  v
Step 5: Verify block production
```

### 4.3 Generate a Dilithium3 keystore

```bash
# Generate an encrypted keystore (written under <datadir>/keystore/)
qauctl --datadir /var/lib/quantaureum key generate --password-file ./validator.pass

# Show the address for a keystore or key file (private key not shown)
qauctl validator info /var/lib/quantaureum/keystore/<address>.json
```

> **Extremely important**: back up both the keystore JSON and `validator.pass` to two offline locations. Losing either = your staked funds are permanently locked.

### 4.4 Stake 32 QAU

```bash
# 1. Fund the validator address with at least 32 QAU plus a small gas amount on
#    mainnet (chain ID 1668), e.g. from a wallet, then wait for inclusion.

# 2. The account nonce must match the value returned by eth_getTransactionCount
curl -s -X POST https://rpc.quantaureum.com -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionCount","params":["0xyour_address","latest"]}'

# 3. Sign with the encrypted keystore:
#    sign_stake <key_file> <password_file> <address> <amount_wei> <account_nonce> stake <chain_id> <commission>
sign_stake /var/lib/quantaureum/keystore/<address>.json /var/lib/quantaureum/validator.pass \
  0xyour_address 32000000000000000000 <account_nonce> stake 1668 100

# 4. Submit the printed nonce, signature and pubkey via qau_stake:
curl -s -X POST https://rpc.quantaureum.com -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"qau_stake","params":["0xyour_address","32000000000000000000",100,"<nonce>","<signature>","<pubkey>"]}'
```

### 4.5 Deploy the validator node

Mainnet uses the encrypted keystore in place under `<datadir>/keystore/`; plaintext key files are refused. Configure the node with the template in Section 5.4:

- download the mainnet genesis from https://quantaureum.com/mainnet/genesis.json
- set `validatorKey` to the keystore path and `validatorPasswordFile` to the password file
- set `validatorEnabled: true`, `network: "mainnet"`, `networkId: 1668`

The one-command script (Section 4.1) performs these steps automatically.

### 4.6 Start and Sync

```bash
# Start the node service
systemctl start quantaureum

# Check sync status
qauctl status sync --rpc http://YOUR_NODE_IP:8545
```

### 4.7 Verify Block Production

```bash
# Check validator status
qauctl validator check YOUR_SERVER_IP --ssh-key ~/.ssh/id_rsa

# View the current block height
qauctl status block --rpc http://YOUR_NODE_IP:8545
```

When `isProposer=true` appears in the logs or the block height keeps increasing, congratulations - your validator is successfully online!

---

## 5. Detailed Steps

### 5.1 Environment Preparation

#### Install Go 1.26.10+

```bash
# Download and install Go 1.26.10+ (1.26.10 fixes GO-2026-6809 in crypto/x509)
wget https://go.dev/dl/go1.26.10.linux-arm64.tar.gz
sudo tar -C /usr/local -xzf go1.26.10.linux-arm64.tar.gz

# Configure environment variables
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
echo 'export GOPATH=$HOME/go' >> ~/.bashrc
echo 'export PATH=$PATH:$GOPATH/bin' >> ~/.bashrc
source ~/.bashrc

# Verify the installation
go version
# Output: go version go1.26.10 linux/arm64
```

#### Build qaud (Node Daemon)

```bash
# Clone the repository
git clone https://github.com/quantaureum/quantaureum.git
cd quantaureum

# Build
make qaud

# Install to a system path
sudo cp build/bin/qaud /usr/local/bin/qaud

# Verify
qaud version
```

#### Build qauctl (Management Tool)

```bash
# In the same repository directory
make qauctl

# Install to a system path
sudo cp build/bin/qauctl /usr/local/bin/qauctl

# Verify
qauctl version
```

### 5.2 Key Generation

#### Generate a Dilithium3 Key Pair

Quantaureum uses the post-quantum cryptographic algorithm Dilithium3 instead of traditional ECDSA; the key sizes are much larger than those of traditional blockchains:

| Item | Dilithium3 | ECDSA (secp256k1) |
|------|-----------|-------------------|
| Private key length | 4000 bytes (8000 hex) | 32 bytes (64 hex) |
| Public key length | 1952 bytes (3904 hex) | 64 bytes (128 hex) |
| Quantum-resistant | Yes | No |

```bash
# Generate an encrypted Dilithium3 keystore (written under <datadir>/keystore/)
qauctl --datadir /var/lib/quantaureum key generate --password-file ./validator.pass

# View the address for the key (accepts encrypted JSON or plaintext key files)
qauctl validator info ./my-validator.key
# Output similar to:
# Address: 0x1111111111111111111111111111111111111111
# Algorithm: Dilithium3
```

#### Back Up the Key File (Extremely Important!)

```bash
# Key file format: dilithium3:private_key_hex+public_key_hex
# Example: dilithium3:a3f2b8... (about 11905 hex characters)

# Back up to multiple secure locations
cp ./my-validator.key /secure/backup/location1/validator.key
cp ./my-validator.key /secure/backup/location2/validator.key

# Optional: encrypt the backup
gpg --symmetric --cipher-algo AES256 ./my-validator.key
# This generates an encrypted my-validator.key.gpg file
```

> **Warning**: the key file contains the private key. If leaked, an attacker can impersonate your validator. You must:
> - Store it on offline media (e.g., an encrypted USB drive)
> - Do not upload it to the cloud or a code repository
> - Keep at least two independent backups

### 5.3 Staking Operations

> **No account import/unlock is needed for staking.** Staking operations are
> authorized by a Dilithium3 signature over the canonical staking
> authorization (see `cmd/stakevalidator`), not by an unlocked node account.
> The `personal_importRawKey` / `personal_unlockAccount` RPCs referenced by
> older guides are admin-only (not reachable over public HTTP) and are not
> part of the staking flow.

#### Stake via qau_stake

State-mutating staking operations require a Dilithium3 signature over the
canonical staking authorization (they will be rejected with
`missing authentication` otherwise). Build the signer, sign with your key,
then submit:

```bash
# Build the staking signer (in the repository root)
go build -o stakevalidator ./cmd/stakevalidator

# Sign: <keyfile> <amount_wei> <chainID> <accountNonce> [commission]
# 32 QAU = 32000000000000000000 wei; commission 100 = 1%
# accountNonce = eth_getTransactionCount <address> latest
stakevalidator ./my-validator.key 32000000000000000000 1669 <accountNonce> 100
```

Submit the signed payload via `qau_stake` — params are
`[address, amount, commission, nonce, signature, publicKey]`:

```bash
curl -X POST http://YOUR_NODE_IP:8545 \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "qau_stake",
    "params": ["0xyour_address", "32000000000000000000", 100,
               "<nonce>", "<signature>", "<publicKey>"],
    "id": 1
  }'
```

> The `stakevalidator` tool (cmd/stakevalidator) signs the canonical
> ComputeStakeAuthorizationHash bound to chainID, the staking contract, the
> amount, the commission and the nonce — cross-chain replay and commission
> tampering are rejected by the node. Related tools: `cmd/stakeall` (same
> signing for encrypted JSON keystores, amount in QAU) and `cmd/sign_stake`
> (`sign_stake <key_file> <password_file> <address> <amount_wei> <account_nonce> unstake 1668`
> produces the signature for `qau_unstake`, which carries no commission).

#### Verify the Stake

```bash
# Query staking information
curl -X POST http://YOUR_NODE_IP:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"qau_getStake","params":["0xyour_address"],"id":1}'

# Query staking statistics
curl -X POST http://YOUR_NODE_IP:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"qau_getStakingStats","params":[],"id":1}'

# Query pending rewards
curl -X POST http://YOUR_NODE_IP:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"qau_getPendingRewards","params":["0xyour_address"],"id":1}'
```

### 5.4 Node Deployment

#### System Configuration

```bash
# Increase the file descriptor limit
echo "* soft nofile 65536" | sudo tee -a /etc/security/limits.conf
echo "* hard nofile 65536" | sudo tee -a /etc/security/limits.conf

# Disable swap (recommended)
sudo swapoff -a
sudo sed -i '/swap/d' /etc/fstab

# Configure kernel parameters
sudo sysctl -w vm.swappiness=1
sudo sysctl -w vm.dirty_ratio=15
sudo sysctl -w vm.dirty_background_ratio=5
```

#### Genesis File Configuration

```bash
# Create the configuration directory
sudo mkdir -p /etc/quantaureum
sudo mkdir -p /var/lib/quantaureum

# Download the official mainnet genesis file (chain ID 1668)
sudo curl -fsSL -o /etc/quantaureum/genesis.json https://quantaureum.com/mainnet/genesis.json

# Verify the file: sha256 must match
sha256sum /etc/quantaureum/genesis.json
# d945fe316b0981dca8eb15cd3e62ff68b8e7d06e1e0dceef5c6026bb3d2122ae  /etc/quantaureum/genesis.json
```

> The public testnet (chain ID 1669) is currently offline. Use the mainnet genesis above for mainnet onboarding.

#### Validator Key (encrypted keystore required on mainnet)

Mainnet refuses plaintext `dilithium3:` key files. Generate an encrypted Dilithium3 keystore and a password file:

```bash
sudo mkdir -p /var/lib/quantaureum
(umask 077; sudo python3 -c 'import secrets; print(secrets.token_hex(24))' | sudo tee /var/lib/quantaureum/validator.pass >/dev/null)
sudo qauctl --datadir /var/lib/quantaureum key generate --password-file /var/lib/quantaureum/validator.pass
# Prints: Address: QAU...
# Keystore: /var/lib/quantaureum/keystore/<address>.json
convert_bech32 QAU...   # prints the 0x address used for staking and balances
```

Back up both the keystore JSON and `validator.pass` offline. The one-command script performs these steps for you.

#### Node Configuration Template

Write `/etc/quantaureum/config.json` (replace `<address>` and `YOUR_PUBLIC_IP`):

```json
{
  "name": "qau-validator",
  "network": "mainnet",
  "networkId": 1668,
  "genesisFile": "/etc/quantaureum/genesis.json",
  "dataDir": "/var/lib/quantaureum",
  "nodeKeyPath": "/var/lib/quantaureum/nodekey",
  "listenAddr": ":9000",
  "externalIP": "YOUR_PUBLIC_IP",
  "bootstrapPeers": ["quantaureum.com:9000"],
  "maxPeers": 50,
  "rpcEnabled": true,
  "rpcAddr": "127.0.0.1:8545",
  "wsEnabled": true,
  "wsAddr": "127.0.0.1:8546",
  "healthEnabled": true,
  "healthAddr": "0.0.0.0:8080",
  "metricsEnabled": false,
  "validatorEnabled": true,
  "validatorKey": "/var/lib/quantaureum/keystore/<address>.json",
  "validatorPasswordFile": "/var/lib/quantaureum/validator.pass",
  "blockProducer": true,
  "devMode": false,
  "blockInterval": 12,
  "syncMode": "full",
  "logLevel": "info",
  "logFormat": "text"
}
```

> Allow inbound TCP 9000 for P2P in your firewall. Keep RPC/WS ports 8545/8546 bound to loopback — never expose them publicly.

#### Systemd Service Configuration

Create `/etc/systemd/system/quantaureum.service`:

```ini
[Unit]
Description=Quantaureum validator node (mainnet, chainID 1668)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/var/lib/quantaureum
ExecStart=/usr/local/bin/qaud --config /etc/quantaureum/config.json --graphql=false
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable quantaureum
```

#### Start the Node

```bash
# Start the service (the node loads the genesis and config files above)
sudo systemctl start quantaureum

# View the startup logs
sudo journalctl -u quantaureum -f
```

### 5.5 Verify Operation

#### Check Sync Status

```bash
# Using qauctl
qauctl status sync --rpc http://127.0.0.1:8545

# Via RPC
curl -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"eth_syncing","params":[],"id":1}'

# A return of false means syncing is complete
```

#### Check Validator Status

```bash
# Using qauctl
qauctl validator check YOUR_SERVER_IP --ssh-key ~/.ssh/id_rsa

# View consensus status
curl -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"qau_qposStatus","params":[],"id":1}'

# View detailed consensus information
curl -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"qau_qposStatus","params":[],"id":1}'
```

#### Check Block Production

```bash
# View the current block height
qauctl status block --rpc http://127.0.0.1:8545

# Continuously monitor block growth
watch -n 12 'curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_blockNumber\",\"params\":[],\"id\":1}" | python3 -c "import sys,json; print(int(json.load(sys.stdin)[\"result\"],16))"'
```

**Success indicators**:
- `isProposer=true` appears in the logs (when it is your turn to produce a block)
- The block height keeps increasing
- Your address appears in the validator list in `qau_qposStatus`

---

## 6. Node Operations

### 6.1 Daily Monitoring

#### Health Check Endpoint

```bash
# Public health check (port 8080)
curl http://YOUR_SERVER_IP:8080/health

# A return of OK means the node is running normally
```

#### Key RPC Commands

```bash
# Node status overview
qauctl status node --rpc http://127.0.0.1:8545

# Current block height
qauctl status block --rpc http://127.0.0.1:8545

# Sync status
qauctl status sync --rpc http://127.0.0.1:8545

# Consensus status
curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"qau_qposStatus","params":[],"id":1}'

# Transaction pool status
curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"txpool_status","params":[],"id":1}'

# Number of network peers
curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"net_peerCount","params":[],"id":1}'
```

#### Viewing Logs

```bash
# View logs in real time
sudo journalctl -u quantaureum -f

# View the last 100 lines
sudo journalctl -u quantaureum -n 100

# View error logs
sudo journalctl -u quantaureum -p err

# View a specific time period
sudo journalctl -u quantaureum --since "1 hour ago"
```

### 6.2 Upgrading the Node (Manual, Ethereum-style)

Quantaureum validators do **not** self-update. As with Ethereum clients, `qaud`
never downloads or replaces its own binary — the operator decides when to
upgrade. Planned consensus changes are published in GitHub Releases with the
block height or epoch at which the new rules activate. Upgrade before that
activation point; watch the Releases page and security advisories.

Recommended: re-run the onboarding script (it also refreshes the pinned release
binaries, keeps the existing keystore/stake/config, backs up the old binary and
restarts the service):

```bash
curl -fsSL https://quantaureum.com/validator.sh -o validator.sh
sudo bash validator.sh --dry-run
sudo bash validator.sh
```

The binary replacement is an atomic rename, so it is safe while the node is
running; the previous binary is kept at `/usr/local/bin/qaud.bak`.

Manual steps:

```bash
# 1. Download the release binary and SHA256SUMS from GitHub Releases,
#    verify the checksum, then stage it next to the installed binary.
sha256sum -c <(grep ' qaud-linux-' SHA256SUMS)

# 2. Back up the old binary, stop, atomically swap, start
sudo cp -p /usr/local/bin/qaud /usr/local/bin/qaud.bak
sudo systemctl stop quantaureum
sudo install -m 0755 ./qaud-linux-<arch> /usr/local/bin/qaud.new
sudo mv -f /usr/local/bin/qaud.new /usr/local/bin/qaud
sudo systemctl start quantaureum

# 3. Verify the service and consensus status
systemctl is-active quantaureum
curl -s -X POST http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","method":"qau_qposStatus","params":[],"id":1}'

# Rollback if needed: restore the backup with the same atomic swap, then restart
```

> There is no automatic self-update. During a planned upgrade, check the
> release notes for its activation epoch/height and complete the upgrade on all
> of your nodes before that point.

### 6.3 Troubleshooting

#### Node Not Syncing

```bash
# 1. Check network connectivity
curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"net_peerCount","params":[],"id":1}'

# 2. Check sync status
qauctl status sync --rpc http://127.0.0.1:8545

# 3. Check disk space
df -h /var/lib/quantaureum

# 4. Restart the node
sudo systemctl restart quantaureum

# 5. If it still does not sync, check the genesis file and configuration
diff /etc/quantaureum/genesis.json <(curl -s https://quantaureum.com/mainnet/genesis.json)
```

#### Being Jailed

A validator is jailed for the following behaviors:

| Violation type | Jail duration | Description |
|---------|----------|------|
| `double_vote` | 1 hour | Signing two different blocks at the same height |
| `surround_vote` | 1 hour | Surround vote (LMD GHOST attack) |
| `downtime` | 1 hour | Prolonged offline period without participating in consensus |

```bash
# Check whether jailed
curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"qau_getStake","params":["0xyour_address"],"id":1}'

# Manually unjail after the jail period expires
curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"qau_unjail","params":["0xyour_address"],"id":1}'
```

#### Handling Operational Mistakes

**Accidentally deleted validator.key**:
1. Restore the key file from backup to `/var/lib/quantaureum/validator.key`
2. Make sure the file format is `dilithium3:hex...`
3. Restart the node: `sudo systemctl restart quantaureum`
4. Verify that `myAddr` in the logs matches the genesis validator address

**Node cannot produce blocks after a chain reset**:
1. After a chain reset, the node automatically generates a new `validator.key`
2. The new key's address does not match the genesis configuration, resulting in `isProposer=false`
3. You must replace `/var/lib/quantaureum/validator.key` with the genesis validator's private key
4. After restarting the node, verify that `myAddr` matches

---

## 7. Security Best Practices

### Key Security

- **Cold storage**: backups of the validator key should be stored on offline media (encrypted USB drives, hardware security modules)
- **Multiple backups**: keep at least 3 independent backups stored in different physical locations
- **Encryption protection**: encrypt backup files using GPG or other tools
- **Access control**: set the `validator.key` file permissions to `600`, readable only by the quantaureum user
- **Never share**: do not upload the key file to the cloud, a code repository, or send it to anyone

```bash
# Set correct file permissions
sudo chmod 600 /var/lib/quantaureum/validator.key
sudo chown quantaureum:quantaureum /var/lib/quantaureum/validator.key

# Encrypt the backup
gpg --symmetric --cipher-algo AES256 /var/lib/quantaureum/validator.key
```

### Server Security

```bash
# 1. Configure SSH key login and disable password login
sudo sed -i 's/PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo systemctl restart sshd

# 2. Configure the firewall (only open necessary ports)
sudo ufw default deny incoming
sudo ufw allow 9000/tcp    # P2P
sudo ufw allow 8080/tcp    # health check
sudo ufw allow ssh         # SSH
sudo ufw enable

# 3. Disable root remote login
sudo sed -i 's/PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config

# 4. Install fail2ban to prevent brute-force attacks
sudo apt install fail2ban -y
sudo systemctl enable fail2ban
```

### Monitoring and Alerts

It is recommended to configure the following monitoring items:

| Monitoring item | Alert threshold | Description |
|--------|---------|------|
| Node health check | 3 consecutive failures | The node may be down |
| Block height | No growth for more than 60 seconds | The node may not be syncing |
| Disk usage | > 80% | Need to expand or clean up |
| Memory usage | > 90% | Possible OOM |
| CPU usage | Sustained > 80% | Performance bottleneck |
| Jail status | Jailed | Check the cause and unjail |

### Dilithium3 Key vs Traditional ECDSA Key

| Feature | Dilithium3 | ECDSA (secp256k1) |
|------|-----------|-------------------|
| Quantum-resistant | Yes | No |
| Private key size | 4000 bytes | 32 bytes |
| Public key size | 1952 bytes | 64 bytes |
| Signature size | ~3.3 KB | 64 bytes |
| Key file size | ~12 KB | ~0.5 KB |
| Backup time | Slightly longer (larger file) | Very fast |

> **Key difference**: Dilithium3 key files are much larger than ECDSA keys. When backing up, make sure the entire file is copied and not truncated. The key file is about 11905 hex characters.

---

## 8. Frequently Asked Questions (FAQ)

### Q1: What is the minimum stake?

**32 QAU**. Below this amount you cannot become a validator. You can choose to delegate your QAU to an existing validator (delegation is coming soon).

### Q2: How soon after staking can I start producing blocks?

Mainnet uses a deterministic 4-epoch activation queue for new validators (`ValidatorActivationDelay = 4`). After the staking transaction is included in a block and synced, the validator waits in the queue and becomes active at an epoch boundary once four epochs have elapsed (about 25 minutes at 12-second slots). Validators registered before epoch 26000 used the legacy immediate admission; from epoch 26000 onward the 4-epoch delay applies. Check the `validators` list returned by `qau_qposStatus` on a synced RPC endpoint for your address with `"active": true`.

### Q3: Why is the unbonding period 21 days?

The 21-day unbonding period is a security design that prevents validators from transferring funds immediately after misbehaving. It gives the network enough time to detect and punish malicious behavior.

### Q4: What is the key file format?

Mainnet uses an encrypted Dilithium3 keystore JSON produced by `qauctl key generate` under `<datadir>/keystore/<address>.json`, together with the password file referenced by `validatorPasswordFile` in `config.json`. The legacy plaintext `dilithium3:private_key_hex+public_key_hex` key file format (about 11905 hex characters) is refused on mainnet and kept only for local development networks.

### Q5: Can I use an ECDSA key?

**No**. Quantaureum uses post-quantum cryptography and only supports Dilithium3 keys. ECDSA keys cannot participate in Quantaureum consensus.

### Q6: Will my node be punished if it goes offline?

Short downtime (a few minutes) usually does not incur severe penalties, but you will miss rewards during that period. Prolonged downtime results in being jailed (1 hour), during which you earn no rewards. Frequent downtime may affect your reputation.

### Q7: How do I change validator servers?

1. Deploy a node on the new server and sync it to the latest block
2. Copy `validator.key` to the new server
3. Stop the old server node
4. Start the new server node
5. Verify the new node is producing blocks normally

> Note: do not run two nodes using the same key at the same time, as this causes double-signing (double vote) and will result in being jailed.

### Q8: Why do RPC methods use the `qau_` prefix instead of `eth_`?

Quantaureum is an independent quantum blockchain, not a fork of Ethereum. All RPC methods use the `qau_` prefix to distinguish clearly. For example: `eth_blockNumber`, `eth_getBalance`, `eth_sendRawTransaction`. Using `eth_*` method names returns a "method not found" error.

### Q9: How do I view my validator rewards?

```bash
# Query pending rewards
curl -s -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"qau_getPendingRewards","params":["0xyour_address"],"id":1}'
```

### Q10: What is the difference between testnet and mainnet?

| Item | Mainnet | Testnet |
|------|------|--------|
| Status | Live; validator onboarding open | Currently offline |
| ChainID | 1668 | 1669 |
| Token | QAU | tQAU (test token, no value) |
| Purpose | Production | Development and testing |
| Staking | Real QAU (32 QAU minimum + gas) | Test QAU |

Mainnet is the live network. The public testnet is currently offline; if you want to rehearse the workflow first, use a local devnet build until the testnet is restored.

---

## 9. Glossary

| Term | English | Explanation |
|------|------|------|
| **QPOS** | Quantum Proof of Stake | Quantum Proof of Stake consensus mechanism that selects block proposers based on staking weight |
| **QTD** | Quantaureum Threshold Dilithium | Threshold signature scheme based on Dilithium3; the sealer-seat quorum triggers the seal and the deployed cryptographic threshold is 4-of-6 (5-of-7 when the committee seats number seven) |
| **Dilithium3** | - | Round-3 CRYSTALS-Dilithium3 lattice-based digital signature algorithm, resistant to quantum computing attacks; the round-3 format is not the FIPS 204 ML-DSA format and does not interoperate with it |
| **Kyber** | - | Round-3 CRYSTALS-Kyber768 lattice-based key encapsulation mechanism used for encrypted P2P communication; not the FIPS 203 ML-KEM format |
| **Secretariat** | Proposer Chamber | The proposal layer in Stardust Consensus, responsible for bundling transactions and proposing new blocks |
| **Chancellery** | Attestation Chamber | The attestation layer in Stardust Consensus, where 128 people vote to attest blocks |
| **Department of State Affairs** | Sealer Chamber | The finalization layer in Stardust Consensus, where 3 people seal blocks using QTD threshold signatures |
| **Jailing** | - | Temporarily excluding a misbehaving validator from consensus, during which no rewards are earned |
| **Slashing** | - | Confiscating part of a severely misbehaving validator's staked tokens |
| **Unbonding** | - | The waiting period (21 days) for unstaking, during which funds are locked and cannot be transferred |
| **Slot** | - | The block production time unit; each Slot is 12 seconds in Quantaureum |
| **Epoch** | - | A period consisting of a set of Slots, used for validator set updates |
| **qaud** | Quantaureum Daemon | The Quantaureum node daemon |
| **qauctl** | Quantaureum Control | The Quantaureum unified management tool |

---

## 10. Resource Links

| Resource | Link |
|------|------|
| GitHub repository | https://github.com/quantaureum/quantaureum |
| Official documentation | https://docs.quantaureum.com |
| Block explorer | https://explorer.quantaureum.com |
| Discord community | https://discord.gg/MSctkBT5j |
| Telegram group | https://t.me/quantaureum |
| Genesis file (mainnet) | https://quantaureum.com/mainnet/genesis.json |
| Mainnet seed peer | quantaureum.com:9000 |
| Validator onboarding script | https://quantaureum.com/validator.sh |
| Status page | https://status.quantaureum.com |
| Security vulnerability reporting | security@quantaureum.com |

---

> **Disclaimer**: becoming a validator involves financial risk. Please fully understand the staking mechanism and slashing rules before operating. This document is for technical reference only and does not constitute investment advice.
