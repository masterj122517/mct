# MCT - Virtual LAN Tool

A WireGuard-based virtual LAN tool. Features NAT traversal via Magicsock, reliable connectivity via DERP relay, and automatic peer discovery and IP assignment via Coordination Server.
It automatically builds a mesh network simply by launching it.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                  Coordination Server                 │
│        (Node Registration / Key Exchange /           │
│         DERP Map / Virtual IP Allocation)            │
└────────────────────────┬────────────────────────────┘
                         │ HTTP + WebSocket
           ┌─────────────┼─────────────┐
           │             │             │
      ┌────▼───┐   ┌────▼───┐   ┌────▼───┐
      │ Node A │   │ Node B │   │ Node C │
      └────┬───┘   └────┬───┘   └────┬───┘
           │             │             │
           └──── Direct UDP / DERP ────┘
```

Each node internally runs:

```
Application (OS Network Stack)
        │ IP packets
   ┌────▼────────────────────────────┐
   │         TUN Device              │
   │  macOS: utun / Linux: tun /     │
   │  Windows: WinTun               │
   └────┬────────────────────────────┘
        │
   ┌────▼────────────────────────────┐
   │    wireguard-go device.Device   │
   │    (encrypt / decrypt / handshake)
   └────┬────────────────────────────┘
        │ conn.Bind interface
   ┌────▼────────────────────────────┐
   │          Magicsock              │
   │  ┌──────────┐ ┌──────────────┐ │
   │  │Direct UDP│ │ DERP Client  │ │
   │  └──────────┘ └──────────────┘ │
   │  ┌──────────────────────────┐  │
   │  │ Disco (NAT Traversal)    │  │
   │  │ Ping / Pong / CallMeMaybe│  │
   │  └──────────────────────────┘  │
   └─────────────────────────────────┘
```

## Quick Start

### Prerequisites

- Go 1.21+
- Root / Administrator privileges (required for TUN device creation)

### Build

```bash
# Build all three binaries
go build -o mct       ./cmd/mct/
go build -o mct-derp  ./cmd/mct-derp/
go build -o mct-coord ./cmd/mct-coord/
```

Cross-compile:

```bash
# Linux
GOOS=linux GOARCH=amd64 go build -o mct-linux       ./cmd/mct/
GOOS=linux GOARCH=amd64 go build -o mct-derp-linux   ./cmd/mct-derp/
GOOS=linux GOARCH=amd64 go build -o mct-coord-linux  ./cmd/mct-coord/

# Windows
GOOS=windows GOARCH=amd64 go build -o mct.exe       ./cmd/mct/
GOOS=windows GOARCH=amd64 go build -o mct-derp.exe  ./cmd/mct-derp/
GOOS=windows GOARCH=amd64 go build -o mct-coord.exe ./cmd/mct-coord/

# macOS (Apple Silicon)
GOOS=darwin GOARCH=arm64 go build -o mct-darwin       ./cmd/mct/
GOOS=darwin GOARCH=arm64 go build -o mct-derp-darwin  ./cmd/mct-derp/
GOOS=darwin GOARCH=arm64 go build -o mct-coord-darwin ./cmd/mct-coord/
```

### 1. Start the Coordination Server

The coordination server manages node registration, virtual IP allocation, and network topology.

```bash
# Basic (no auth, no DERP relay)
./mct-coord --listen :8080

# With auth token and DERP server
./mct-coord --listen :8080 \
  --token mysecret \
  --derp-host derp.example.com \
  --derp-port 3340 \
  --derp-region 1

# Custom network CIDR
./mct-coord --listen :8080 --cidr 10.200.0.0/16
```

### 2. Start a DERP Relay Server (Optional)

DERP relays encrypted WireGuard traffic when nodes cannot establish a direct UDP connection.
It is not required when all nodes have direct connectivity.

```bash
# Development mode (HTTP, no TLS)
./mct-derp --addr :3340 --dev

# With persistent key
./mct-derp --addr :3340 --key /etc/mct-derp/server.key
```

### 3. Run Nodes

**Auto mode** (recommended) -- requires a running coordination server:

```bash
sudo ./mct
```

On first run, MCT will:
1. Generate keys and save to `~/.mct/keys.json`
2. Create a default config at `~/.mct/config.toml`
3. Register with the coordination server
4. Receive a virtual IP and peer list
5. Create a TUN device and configure routes
6. Start NAT traversal and DERP connections
7. Sync topology changes in real time via WebSocket

Override config values with flags:

```bash
sudo ./mct \
  --coord-server http://coord.example.com:8080 \
  --token mysecret \
  --network-id my-network \
  --node-name laptop
```

**Manual mode** -- direct peer-to-peer, no coordination server:

```bash
# Machine A
sudo ./mct --mode manual \
  --local-ip 10.100.0.1/24 \
  --peer-key <B's public key hex> \
  --peer-endpoint <B's IP>:51820 \
  --peer-ip 10.100.0.2/32

# Machine B
sudo ./mct --mode manual \
  --local-ip 10.100.0.2/24 \
  --peer-key <A's public key hex> \
  --peer-endpoint <A's IP>:51820 \
  --peer-ip 10.100.0.1/32
```

With DERP relay and Disco NAT traversal:

```bash
sudo ./mct --mode manual \
  --peer-key <hex> \
  --peer-disco-key <hex> \
  --peer-ip 10.100.0.2/32 \
  --derp-url http://derp.example.com:3340
```

### 4. Verify

```bash
# Show public keys (no privileges needed)
./mct --show-key

# Show node status
./mct --status

# Ping across the virtual network
ping 10.100.0.2
```

## Configuration

### Config File

`~/.mct/config.toml` (auto-generated on first run):

```toml
# Coordination server URL
coord_server = "http://localhost:8080"

# Auth token (empty = no auth)
token = ""

# Network to join (empty = auto-assign)
network_id = ""

# Human-readable node name (defaults to hostname)
node_name = "my-laptop"

# WireGuard UDP listen port (0 = auto)
listen_port = 0

# TUN device name (empty = auto)
tun_name = ""

# Preferred DERP relay region
derp_region = 1

# Log level: "debug", "info", "warn", "error"
log_level = "info"

# Operation mode: "auto" or "manual"
mode = "auto"
```

All config values can be overridden via CLI flags. Flags take precedence.

### Key Storage

Keys are stored in `~/.mct/keys.json` and auto-generated on first run. Two key pairs are maintained:

| Key | Purpose | Algorithm |
|-----|---------|-----------|
| Node Key | WireGuard tunnel encryption/handshake | Curve25519 |
| Disco Key | NAT traversal signaling (Disco protocol) | Curve25519 + NaCl box |

## CLI Reference

### `mct` -- Node Agent

```
General:
  --config <path>       Config file path (default: ~/.mct/config.toml)
  --keys <path>         Key file path (default: ~/.mct/keys.json)
  --show-key            Print public keys and exit
  --status              Show node status and exit
  --mode <auto|manual>  Operation mode (overrides config)

Auto mode (coordination server):
  --coord-server <url>  Coordination server URL
  --token <string>      Auth token
  --network-id <id>     Network to join
  --node-name <name>    Node display name

Manual mode (direct peer-to-peer):
  --local-ip <cidr>     Local virtual IP (default: 10.100.0.1/24)
  --peer-key <hex>      Peer's WireGuard public key
  --peer-endpoint <ep>  Peer's UDP endpoint (ip:port)
  --peer-ip <cidr>      Peer's virtual IP
  --peer-disco-key <hex>  Peer's Disco public key

Shared:
  --listen-port <port>  WireGuard UDP port (0 = auto)
  --tun <name>          TUN device name (auto if empty)
  --derp-url <url>      DERP server URL
  --derp-region <id>    DERP region ID (default: 1)
```

### `mct-coord` -- Coordination Server

```
  --listen <addr>       Listen address (default: :8080)
  --token <string>      Auth token (empty = no auth)
  --cidr <cidr>         Default network CIDR (default: 10.100.0.0/24)
  --derp-host <host>    DERP server hostname
  --derp-port <port>    DERP server port (default: 3340)
  --derp-region <id>    DERP region ID (default: 1)
  --derp-name <name>    DERP region name (default: "default")
```

### `mct-derp` -- DERP Relay Server

```
  --addr <addr>         Listen address (default: :3340)
  --dev                 Development mode (HTTP only, no TLS)
  --key <path>          Server key file (auto-generated if empty)
```

## Coordination Server API

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/register` | Register a node (returns virtual IP, network ID) |
| `POST` | `/api/v1/network` | Create a virtual network |
| `GET` | `/api/v1/network/{id}` | Get network topology (peer list + keys) |
| `DELETE` | `/api/v1/network/{id}` | Delete a virtual network |
| `GET` | `/api/v1/derp-map` | Get DERP server map |
| `WebSocket` | `/api/v1/sync` | Real-time topology sync (join/leave/update) |

## How It Works

### Connection Path Selection

MCT automatically selects the optimal path for each peer:

1. **Direct UDP** -- lowest latency. Disco protocol performs NAT traversal using
   STUN-discovered endpoints and Ping/Pong probing.
2. **DERP Relay** -- fallback when direct UDP fails (e.g., symmetric NAT).
   Traffic is already WireGuard-encrypted; DERP only sees ciphertext.

### NAT Traversal (Disco Protocol)

```
Node A                    DERP Server                    Node B
  │                           │                            │
  │  CallMeMaybe (via DERP)   │                            │
  │  [A's candidate addrs]    │ ────────────────────────>  │
  │                           │                            │
  │                           │  CallMeMaybe (via DERP)    │
  │  <────────────────────────│  [B's candidate addrs]     │
  │                           │                            │
  │  Ping ──────────────────────────────────────────────>  │
  │  (to each of B's candidates)                           │
  │                           │                            │
  │  <──────────────────────────────────────────── Pong    │
  │  (with observed external address + latency)            │
  │                           │                            │
  │  ═══════ Direct UDP path established ═══════           │
  │  (lowest latency candidate selected as bestAddr)       │
```

### DERP Relay Protocol

DERP uses a custom binary protocol over HTTP upgrade:

- Frame format: `[1B type][4B length][payload]`
- Handshake: NaCl box authenticated (server proves identity, client proves key ownership)
- Dual send queues per client: Disco messages get priority to avoid NAT traversal stalling
- Health check: KeepAlive every 60s, Ping/Pong for liveness

### Security

- All tunnel traffic is WireGuard-encrypted (ChaCha20-Poly1305). DERP relays never see plaintext.
- Disco signaling uses separate NaCl box encryption (XSalsa20-Poly1305) with dedicated key pairs.
- DERP handshake cryptographically verifies client identity via NaCl box.
- Nodes are identified by public key, not IP address.

## Platform Notes

| Platform | TUN Backend | Privileges | Notes |
|----------|-------------|------------|-------|
| macOS | utun (kernel) | `sudo` | 4-byte protocol header (handled by wireguard-go) |
| Linux | /dev/net/tun | `sudo` or `CAP_NET_ADMIN` | IFF_VNET_HDR for GRO/GSO offload |
| Windows | WinTun (kernel driver) | Run as Administrator | Production-grade kernel TUN |

## Project Structure

```
mct/
├── cmd/
│   ├── mct/                 # Node agent (auto + manual mode)
│   ├── mct-derp/            # DERP relay server
│   └── mct-coord/           # Coordination server
├── pkg/
│   ├── key/                 # Curve25519 key generation, serialization, storage
│   ├── tundev/              # Cross-platform TUN creation + route config
│   ├── magicsock/           # conn.Bind: direct UDP + DERP + Disco mux
│   ├── engine/              # Wires TUN + wireguard-go + Magicsock
│   ├── derp/                # DERP protocol (server, client, frame codec)
│   │   └── derphttp/        # HTTP transport with TLS + reconnection
│   ├── disco/               # Disco NAT traversal (Ping/Pong/CallMeMaybe)
│   ├── stun/                # STUN client (endpoint discovery)
│   ├── coord/               # Coordination server + client
│   └── config/              # TOML config file handling
├── go.mod
├── go.sum
├── plan.md                  # Detailed architecture and design document
└── README.md
```

## Testing

```bash
# Run all tests (81 tests across 8 packages)
go test ./...

# Run with verbose output
go test -v ./...

# Run a specific package
go test -v ./pkg/derp/...
go test -v ./pkg/disco/...
go test -v ./pkg/coord/...
```

## Dependencies

| Package | Purpose |
|---------|---------|
| `golang.zx2c4.com/wireguard` | WireGuard protocol (device, conn.Bind, tun) |
| `golang.org/x/crypto` | Curve25519, NaCl box |
| `nhooyr.io/websocket` | WebSocket for coordination sync |
| `github.com/BurntSushi/toml` | Config file parsing |

## License

MIT
