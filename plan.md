# MCT - Virtual LAN Tool

## Architecture Plan

基于 WireGuard + Magicsock + DERP 构建的虚拟局域网工具，目标：执行即运行，零配置体验。

---

## 1. 技术选型

### 1.1 核心依赖

| 组件 | 选型 | 理由 |
|------|------|------|
| WireGuard 实现 | `golang.zx2c4.com/wireguard` (wireguard-go) | 生产级，MIT 协议，提供 `device.Device` + `conn.Bind` + `tun.Device` 接口 |
| TUN (Windows) | WinTun (`golang.zx2c4.com/wireguard/tun`) | 内核级性能，wireguard-go 原生支持 |
| TUN (macOS) | utun (`golang.zx2c4.com/wireguard/tun`) | macOS 原生内核 TUN，唯一可行方案，wireguard-go 直接支持 |
| TUN (Linux) | `/dev/net/tun` (`golang.zx2c4.com/wireguard/tun`) | 内核 TUN + `IFF_VNET_HDR` 支持 GRO/GSO 硬件卸载，性能最优 |
| NAT 穿透 | 自实现 Magicsock（参考 Tailscale） | 实现 `conn.Bind` 接口，替换 wireguard-go 的标准 UDP socket |
| 中继 | 自实现 DERP Server/Client | NAT 穿透失败时的加密中继回退 |
| 协调 | 自实现 Coordination Server | 节点注册、密钥交换、DERP Map 分发、网络拓扑管理 |

### 1.2 Go Module 依赖

```
golang.zx2c4.com/wireguard          # WireGuard 协议实现 (device.Device)
golang.zx2c4.com/wireguard/tun      # 跨平台 TUN 设备抽象
golang.zx2c4.com/wireguard/conn     # conn.Bind / conn.Endpoint 接口
golang.org/x/crypto/nacl/box        # DERP 握手用 NaCl box
golang.org/x/crypto/curve25519      # 密钥交换
golang.org/x/net                    # 网络工具
```

---

## 2. 系统架构

### 2.1 整体架构

```
┌─────────────────────────────────────────────────────┐
│                  Coordination Server                 │
│  (节点注册 / 密钥交换 / DERP Map / 网络拓扑)          │
└────────────────────────┬────────────────────────────┘
                         │ HTTPS/WSS
           ┌─────────────┼─────────────┐
           │             │             │
      ┌────▼───┐   ┌────▼───┐   ┌────▼───┐
      │ Node A │   │ Node B │   │ Node C │
      └────┬───┘   └────┬───┘   └────┬───┘
           │             │             │
           └──── Direct UDP / DERP ────┘
```

### 2.2 单节点内部架构

```
┌──────────────────────────────────────────────┐
│                 Application                   │
│          (OS Network Stack / Apps)            │
└──────────────────┬───────────────────────────┘
                   │ IP Packets
┌──────────────────▼───────────────────────────┐
│              TUN Device                       │
│  Windows: WinTun                              │
│  macOS:   utun (AF_SYSTEM socket)             │
│  Linux:   /dev/net/tun + IFF_VNET_HDR         │
│                                               │
│  实现 tun.Device 接口                          │
└──────────────────┬───────────────────────────┘
                   │
┌──────────────────▼───────────────────────────┐
│           wireguard-go device.Device          │
│  (加密 / 解密 / 握手 / 会话管理)                │
│  通过 conn.Bind 接口发送和接收                  │
└──────────────────┬───────────────────────────┘
                   │ conn.Bind interface
┌──────────────────▼───────────────────────────┐
│              Magicsock                        │
│                                               │
│  实现 conn.Bind + conn.Endpoint 接口           │
│                                               │
│  ┌─────────────┐  ┌──────────────────────┐   │
│  │ Direct UDP   │  │    DERP Client       │   │
│  │ (pconn4/6)  │  │  (加密中继回退)        │   │
│  │  可重绑定     │  │                      │   │
│  └─────────────┘  └──────────────────────┘   │
│                                               │
│  ┌─────────────────────────────────────────┐ │
│  │  Disco (NAT Traversal)                  │ │
│  │  Ping / Pong / CallMeMaybe              │ │
│  └─────────────────────────────────────────┘ │
└──────────────────────────────────────────────┘
```

### 2.3 数据流

**发送方向 (App -> Peer):**

```
App 写入目标虚拟 IP
  -> OS 路由表将包导向 TUN 设备
  -> TUN Device.Read() 读取明文 IP 包
  -> wireguard-go 加密 (查找 peer, 用会话密钥加密)
  -> magicsock.Send(encrypted_packet, endpoint)
  -> endpoint 选择最优路径:
     -> 有直连 UDP 路径: 通过 pconn4/pconn6 直发
     -> 无直连路径: 通过 DERP Client 中继
```

**接收方向 (Peer -> App):**

```
magicsock 收到数据 (UDP 或 DERP):
  -> 检查 magic prefix:
     -> "TS💬" 前缀: disco 消息，内部处理（不传给 WireGuard）
     -> 其他: WireGuard 加密包
  -> wireguard-go 解密
  -> TUN Device.Write() 写入明文 IP 包
  -> OS 网络栈交付给应用
```

---

## 3. 核心模块设计

### 3.1 Magicsock (`pkg/magicsock/`)

实现 wireguard-go 的 `conn.Bind` 接口，这是最核心的模块。

```go
// conn.Bind 接口 — 必须实现
type Bind interface {
    Open(port uint16) (fns []ReceiveFunc, actualPort uint16, err error)
    Close() error
    SetMark(mark uint32) error
    Send(bufs [][]byte, ep Endpoint) error
    ParseEndpoint(s string) (Endpoint, error)
    BatchSize() int
}

// conn.Endpoint 接口 — 每个 peer 一个
type Endpoint interface {
    ClearSrc()
    SrcToString() string
    DstToString() string
    DstIP() netip.Addr
    SrcIP() netip.Addr
}
```

**Magicsock 核心职责：**

1. **多路复用**：同一个 socket 既收发 WireGuard 包，也收发 Disco 包，也从 DERP 收发
2. **路径选择**：每个 peer 维护 best path（直连 UDP 或 DERP 中继）
3. **Socket 重绑定**：网络切换时（WiFi -> 蜂窝）原子替换底层 UDP socket
4. **DERP 管理**：按需连接 DERP 节点，维护 home DERP

**关键数据结构：**

```go
type Conn struct {
    mu          sync.Mutex
    peerMap     *peerMap           // 多索引 peer 查找表
    derpMap     *DERPMap           // 当前 DERP 区域地图
    pconn4      *rebindingConn     // IPv4 UDP socket (可原子替换)
    pconn6      *rebindingConn     // IPv6 UDP socket
    activeDerp  map[int]*derpConn  // regionID -> 活跃 DERP 连接
    discoKey    key.DiscoPrivate   // Disco 密钥对
    nodeKey     key.NodePrivate    // WireGuard 节点密钥
}

type peerMap struct {
    byNodeKey  map[key.NodePublic]*endpoint    // WG 公钥 -> endpoint
    byIPPort   map[netip.AddrPort]*endpoint    // 已知 IP:Port -> endpoint
    byDiscoKey map[key.DiscoPublic]*endpoint   // Disco 公钥 -> endpoint
}

type endpoint struct {
    nodeKey       key.NodePublic
    discoKey      key.DiscoPublic
    bestAddr      netip.AddrPort       // 当前最优直连地址
    bestAddrValid bool
    derpRegion    int                   // DERP 中继区域
    lastRecv      time.Time
    sentPing      map[disco.TxID]sentPingState  // 待回复的 ping
    endpointState map[netip.AddrPort]*endpointAddrState // 每个候选地址的状态
}
```

**`rebindingConn` — 可重绑定的 UDP socket：**

```go
type rebindingConn struct {
    mu   sync.Mutex
    conn net.PacketConn  // 可被原子替换
}
```

网络切换时，创建新 socket，用 `SetDeadline` 打断旧 socket 的阻塞读，然后原子替换。

### 3.2 Disco — NAT 穿透协议 (`pkg/disco/`)

Disco 消息用于在 peer 之间建立直连 UDP 路径。与 WireGuard 完全独立，使用自己的 NaCl box 加密。

**Wire Format:**

```
[6B magic "TS💬"] [32B sender disco pubkey] [24B nonce] [nacl box payload]
```

解密后的 payload: `[1B MessageType] [1B Version] [message data]`

**三种消息类型：**

| 类型 | 用途 |
|------|------|
| `Ping` (0x01) | 探测路径。包含 `TxID [12]byte` 用于匹配回复 |
| `Pong` (0x02) | 回复 Ping。包含 `TxID` + `Src AddrPort`（告知对方其观察到的外部地址） |
| `CallMeMaybe` (0x03) | **仅通过 DERP 发送**。告知对方："尝试连接我的这些候选地址" |

**NAT 穿透流程：**

```
Node A                       DERP Server                     Node B
  |                              |                              |
  | 1. CallMeMaybe (via DERP)    |                              |
  |  [A 的候选地址列表]           |  ─────────────────────────>   |
  |                              |                              |
  |                              |   2. CallMeMaybe (via DERP)  |
  |  <─────────────────────────  |  [B 的候选地址列表]           |
  |                              |                              |
  | 3. Ping ──────────────────────────────────────────────────> |
  |    (直接 UDP, 发到 B 的每个候选地址)                          |
  |                              |                              |
  | <────────────────────────────────────────────────── 4. Ping |
  |    (直接 UDP, 发到 A 的每个候选地址)                          |
  |                              |                              |
  | 5. Pong (包含对方观察到的 A 的外部地址) ──────────────────>  |
  | <───────────────────────────────────── 6. Pong              |
  |                              |                              |
  |  ══════ 直连 UDP 路径建立 ══════                             |
  |  选择延迟最低的路径作为 bestAddr                              |
```

如果所有直连尝试都失败，流量继续通过 DERP 中继（已经是 WireGuard 加密的密文，DERP 无法解密）。

### 3.3 DERP Server (`cmd/derp-server/`, `pkg/derp/`)

DERP 是加密中继服务器。运行在公网上，为无法直连的节点中继 WireGuard 密文。

**协议帧格式：**

```
[1B FrameType] [4B big-endian payload length] [payload...]
```

**关键帧类型：**

| 帧类型 | 值 | 方向 | 内容 |
|--------|-----|------|------|
| `ServerKey` | 0x01 | S->C | `"DERP🔑"` magic + 32B 服务器公钥 |
| `ClientInfo` | 0x02 | C->S | 32B 客户端公钥 + NaCl box 密封的 ClientInfo JSON |
| `ServerInfo` | 0x03 | S->C | NaCl box 密封的 ServerInfo JSON |
| `SendPacket` | 0x04 | C->S | 32B 目标公钥 + 加密数据 |
| `RecvPacket` | 0x05 | S->C | 32B 来源公钥 + 加密数据 |
| `KeepAlive` | 0x06 | S->C | 空，每 60s |
| `NotePreferred` | 0x07 | C->S | 1B 是否为 home DERP |
| `PeerGone` | 0x08 | S->C | 32B 公钥 (对方已断开) |
| `Ping` / `Pong` | 0x12/0x13 | 双向 | 8B 健康检测 |

**握手流程：**

```
Client                                     DERP Server
  |  ── HTTP GET /derp, Upgrade: DERP ──>    |
  |  <── HTTP 101 Switching Protocols ───    |
  |  <── FrameServerKey ─────────────────    |  "DERP🔑" + server_pubkey
  |  ── FrameClientInfo ─────────────────>   |  client_pubkey + nacl_box(ClientInfo)
  |  <── FrameServerInfo ────────────────    |  nacl_box(ServerInfo)
  |        === 稳态数据交换 ===                |
```

**中继流程 (A -> DERP -> B)：**

```
Client A                  DERP Server                 Client B
  |  SendPacket              |                           |
  |  [dst=B.pubkey]          |                           |
  |  [WG encrypted data]     |                           |
  | ──────────────────────>  |                           |
  |                          |  查找 B in clients map    |
  |                          |  入队到 B 的 sendQueue    |
  |                          |                           |
  |                          |  RecvPacket               |
  |                          |  [src=A.pubkey]           |
  |                          |  [WG encrypted data]      |
  |                          | ────────────────────────> |
```

**DERP Server 核心结构：**

```go
type Server struct {
    privateKey  key.NodePrivate
    publicKey   key.NodePublic
    clients     map[key.NodePublic]*clientSet  // 连接的客户端
    // ...
}

type sclient struct {
    key            key.NodePublic
    conn           io.ReadWriteCloser
    sendQueue      chan pkt        // 普通数据包队列 (深度 32)
    discoSendQueue chan pkt        // Disco 消息优先队列 (深度 32)
    sendPongCh     chan [8]byte    // Pong 响应通道
    preferred      bool           // 是否为该客户端的 home DERP
}
```

注意 Disco 包有独立的优先队列，确保 NAT 穿透信令不被数据流量阻塞。

### 3.4 Coordination Server (`cmd/coord-server/`, `pkg/coord/`)

协调服务器负责节点发现和信息交换。**不参与数据转发**。

**职责：**

1. **节点注册**：节点启动时注册自身信息（公钥、候选地址、DERP 区域）
2. **网络拓扑**：定义哪些节点属于同一个虚拟网络
3. **密钥分发**：分发每个节点的 WireGuard 公钥和 Disco 公钥
4. **DERP Map**：告知所有节点可用的 DERP 服务器列表
5. **节点状态同步**：节点上线/下线通知，IP 分配

**API 设计（HTTP/WebSocket）：**

```
POST   /api/v1/register          # 节点注册
GET    /api/v1/network/{id}      # 获取网络拓扑（peer 列表、密钥）
WS     /api/v1/sync              # 长连接，实时推送拓扑变更
GET    /api/v1/derp-map          # 获取 DERP Map
POST   /api/v1/network           # 创建虚拟网络
DELETE /api/v1/network/{id}      # 删除虚拟网络
```

**节点注册信息：**

```go
type NodeRegistration struct {
    NodeKey      key.NodePublic     // WireGuard 公钥
    DiscoKey     key.DiscoPublic    // Disco 公钥
    Endpoints    []netip.AddrPort   // STUN 发现的候选地址
    DERPRegion   int                // Home DERP 区域
    OS           string             // 操作系统
    Hostname     string             // 主机名
}
```

**网络拓扑信息（推送给各节点）：**

```go
type NetworkMap struct {
    NodeIP    netip.Prefix         // 分配给本节点的虚拟 IP
    Peers     []PeerInfo           // 网络中的其他节点
    DERPMap   *DERPMap             // DERP 服务器列表
}

type PeerInfo struct {
    NodeKey    key.NodePublic
    DiscoKey   key.DiscoPublic
    VirtualIP  netip.Addr          // 对方的虚拟 IP
    Endpoints  []netip.AddrPort    // 对方的候选地址
    DERPRegion int                 // 对方的 Home DERP
}
```

### 3.5 TUN 管理 (`pkg/tundev/`)

封装 wireguard-go 的 `tun.Device`，添加路由配置和权限管理。

```go
// CreateTUN 跨平台创建 TUN 设备
func CreateTUN(name string, mtu int) (tun.Device, error) {
    // Windows: 调用 tun.CreateTUN -> WinTun 驱动
    // macOS:   调用 tun.CreateTUN -> utun (AF_SYSTEM socket)
    // Linux:   调用 tun.CreateTUN -> /dev/net/tun + IFF_VNET_HDR
    return tun.CreateTUN(name, mtu)
}
```

**平台差异：**

| 平台 | TUN 设备 | 接口名 | 包格式 | BatchSize | 权限 |
|------|---------|--------|--------|-----------|------|
| Windows | WinTun | 自定义 | 裸 IP 包 | >1 | 管理员 |
| macOS | utun | `utun0`..`utunN` (自动) | 4B 协议头 + IP 包 | 1 | root |
| Linux | /dev/net/tun | 自定义 (如 `mct0`) | 裸 IP 包 (IFF_NO_PI) | >1 (GRO/GSO) | CAP_NET_ADMIN |

macOS 的 utun 设备每个包前有 4 字节协议头（第 4 字节为 `AF_INET=2` 或 `AF_INET6=30`），wireguard-go 的 `tun_darwin.go` 已透明处理这个差异。

---

## 4. 项目结构

```
mct/
├── cmd/
│   ├── mct/                    # 客户端节点主程序
│   │   └── main.go
│   ├── mct-derp/               # DERP 中继服务器
│   │   └── main.go
│   └── mct-coord/              # 协调服务器
│       └── main.go
│
├── pkg/
│   ├── magicsock/               # Magicsock — conn.Bind 实现
│   │   ├── magicsock.go         # Conn 核心结构和 Bind 接口实现
│   │   ├── endpoint.go          # 每 peer 的 endpoint 状态机
│   │   ├── peermap.go           # 多索引 peer 查找表
│   │   ├── derp.go              # DERP 客户端管理（懒连接、收包注入）
│   │   └── rebinding_conn.go    # 可原子替换的 UDP socket
│   │
│   ├── disco/                   # Disco NAT 穿透协议
│   │   ├── disco.go             # 消息类型定义 (Ping/Pong/CallMeMaybe)
│   │   └── wire.go              # 序列化/反序列化
│   │
│   ├── derp/                    # DERP 协议实现
│   │   ├── server.go            # DERP 服务器（帧解析、客户端管理、中继）
│   │   ├── client.go            # DERP 客户端（帧编解码、发送/接收）
│   │   ├── derphttp/            # HTTP 传输层（TLS、升级、重连）
│   │   │   └── derphttp.go
│   │   └── types.go             # 帧类型、常量、协议定义
│   │
│   ├── coord/                   # 协调服务
│   │   ├── server.go            # 协调服务器（注册、拓扑管理）
│   │   ├── client.go            # 协调客户端（注册、同步）
│   │   └── types.go             # NetworkMap, PeerInfo 等类型定义
│   │
│   ├── tundev/                  # TUN 设备管理
│   │   ├── tundev.go            # 跨平台 TUN 创建
│   │   ├── routes_windows.go    # Windows 路由配置
│   │   ├── routes_darwin.go     # macOS 路由配置
│   │   └── routes_linux.go      # Linux 路由配置
│   │
│   ├── engine/                  # 引擎 — 组装所有组件
│   │   └── engine.go            # 创建 TUN + wireguard-go Device + Magicsock，处理 Reconfig
│   │
│   ├── key/                     # 密钥管理
│   │   ├── key.go               # NodePrivate/Public, DiscoPrivate/Public 封装
│   │   └── store.go             # 密钥持久化 (首次运行自动生成并保存)
│   │
│   └── stun/                    # STUN 客户端
│       └── stun.go              # 发现本机公网 IP:Port
│
├── go.mod
├── go.sum
└── plan.md
```

---

## 5. 实现计划

### Phase 1: 基础设施 (Week 1-2)

**目标：** 两台机器通过 WireGuard 隧道直连通信。

1. **密钥管理 (`pkg/key/`)**
   - 生成和持久化 WireGuard 密钥对（Curve25519）
   - 生成和持久化 Disco 密钥对
   - 首次运行自动生成，存储到 `~/.mct/keys.json`

2. **TUN 设备 (`pkg/tundev/`)**
   - 封装 `wireguard-go/tun.CreateTUN()`
   - 平台路由配置：为虚拟 IP 段添加路由到 TUN 设备
     - Windows: `netsh interface ip add route`
     - macOS: `route add -net`
     - Linux: `ip route add`
   - 分配虚拟 IP（初期硬编码，后期由协调服务器分配）

3. **基础 Magicsock (`pkg/magicsock/`)**
   - 实现 `conn.Bind` 接口的最小版本
   - 仅支持直连 UDP（不含 DERP 和 Disco）
   - 单一 peer，手动配置对方地址

4. **Engine 组装 (`pkg/engine/`)**
   - 组合 TUN Device + wireguard-go Device + Magicsock
   - 启动即运行的完整链路

**验收标准：** 两台机器手动配置后可通过虚拟 IP `ping` 通。

### Phase 2: DERP 中继 (Week 3-4)

**目标：** 无法直连的节点可通过 DERP 中继通信。

1. **DERP 协议 (`pkg/derp/`)**
   - 实现帧编解码器（5 字节头 + payload）
   - 实现 NaCl box 握手（ServerKey/ClientInfo/ServerInfo）
   - 实现关键帧类型：SendPacket, RecvPacket, KeepAlive, Ping/Pong

2. **DERP Server (`cmd/mct-derp/`)**
   - HTTP 服务器 + WebSocket 升级到 DERP 协议
   - 客户端注册管理（按公钥索引）
   - 包中继：查找目标客户端，入队到其 sendQueue
   - 每客户端双队列：sendQueue（普通数据）+ discoSendQueue（Disco 优先）
   - KeepAlive 定时器，PeerGone 通知

3. **DERP Client (`pkg/derp/derphttp/`)**
   - HTTP 升级 + TLS 连接
   - 自动重连（指数退避）
   - 发送/接收 goroutine

4. **Magicsock DERP 集成 (`pkg/magicsock/derp.go`)**
   - 按需连接 DERP 节点
   - DERP 收包注入到 magicsock 的接收路径
   - 当无直连路径时通过 DERP 发送

**验收标准：** 两个 NAT 后的节点通过 DERP 服务器可以 `ping` 通。

### Phase 3: NAT 穿透 (Week 5-6)

**目标：** 尝试建立直连，DERP 仅作为回退。

1. **STUN 客户端 (`pkg/stun/`)**
   - 发送 STUN Binding Request 到公共 STUN 服务器
   - 解析 MAPPED-ADDRESS，发现公网 IP:Port

2. **Disco 协议 (`pkg/disco/`)**
   - 实现 Ping/Pong/CallMeMaybe 消息的编解码
   - Magic prefix `"TS💬"` 区分 Disco 和 WireGuard 包
   - NaCl box 加密（用 Disco 密钥，非 WireGuard 密钥）

3. **Magicsock Disco 集成**
   - 收包时检查 magic prefix 区分 Disco 和 WireGuard
   - 实现 endpoint 状态机：
     - 通过 DERP 发送 CallMeMaybe（携带本机候选地址列表）
     - 收到 CallMeMaybe 后向对方所有候选地址发送 Ping
     - 收到 Pong 后记录延迟和对方观察到的本机外部地址
     - 选择延迟最低的路径作为 bestAddr
     - bestAddr 信任超时后重新探测

4. **路径选择逻辑**
   - 有 bestAddr 且未过期 -> 直连 UDP
   - 无 bestAddr -> 走 DERP 中继 + 触发 Disco 穿透
   - 定期重新评估路径质量

**验收标准：** 大部分场景能建立直连，对称 NAT 自动回退 DERP。

### Phase 4: 协调服务器 (Week 7-8)

**目标：** 自动节点发现、密钥交换、IP 分配——零手动配置。

1. **协调服务器 (`cmd/mct-coord/`)**
   - REST API：节点注册、网络创建
   - WebSocket 长连接：实时推送拓扑变更
   - 虚拟 IP 分配器（CIDR 内自动分配）
   - DERP Map 管理与分发
   - 简单的认证机制（初期 token，后期可扩展）

2. **协调客户端 (`pkg/coord/client.go`)**
   - 启动时注册（上报公钥、候选地址、Home DERP）
   - WebSocket 订阅网络变更
   - 收到 NetworkMap 后调用 Engine.Reconfig() 更新 WireGuard peer 配置

3. **Engine Reconfig**
   - 接收 NetworkMap，转换为 wireguard-go 配置
   - 动态添加/删除 peer
   - 更新 DERP Map
   - 更新路由表

**验收标准：** 多台机器启动后自动组网，互相 `ping` 通虚拟 IP。

### Phase 5: User-Friendly (Week 9-10)

**目标：** 执行即运行，开箱即用。

1. **首次运行体验**
   - 自动生成密钥（如不存在）
   - 自动发现或配置协调服务器地址
   - 自动注册节点
   - 自动获取网络拓扑和虚拟 IP
   - 自动创建 TUN 设备和配置路由
   - 自动开始 NAT 穿透和 DERP 连接

2. **权限处理**
   - Windows: 检测是否管理员权限，否则请求 UAC 提升
   - macOS: 检测是否 root，否则提示 `sudo` 或使用 privileged helper
   - Linux: 检测 `CAP_NET_ADMIN`，否则提示 `sudo` 或 `setcap`

3. **配置文件**
   - `~/.mct/config.toml`：协调服务器地址、网络 ID、节点名
   - 合理默认值，大部分情况无需手动配置

4. **状态展示**
   - 显示当前虚拟 IP
   - 显示 peer 列表及连接状态（直连/DERP/断开）
   - 显示延迟信息

5. **信号处理和优雅退出**
   - 捕获 SIGINT/SIGTERM
   - 清理 TUN 设备和路由表
   - 通知协调服务器节点下线

---

## 6. 关键设计决策

### 6.1 为什么自实现 Magicsock 而不是直接用 Tailscale 的

- Tailscale 的 magicsock 与其控制平面深度耦合（依赖 tailcfg, controlclient 等大量内部包）
- 我们需要一个独立的、可替换协调后端的实现
- 核心逻辑（conn.Bind、Disco、路径选择）不算特别复杂，值得自实现
- 但要充分参考 Tailscale 的实现，尤其是 endpoint 状态机和 rebinding conn

### 6.2 为什么用 wireguard-go/tun 而不是 songgao/water

- wireguard-go/tun 是生产级实现，Tailscale/WireGuard 在用
- 支持 Linux GRO/GSO 硬件卸载（性能差异巨大）
- 支持 BatchSize > 1 的批量 I/O
- 支持事件通道（接口状态变化）
- 与 wireguard-go Device 原生集成，接口匹配
- songgao/water 已不再活跃维护

### 6.3 Disco 密钥 vs WireGuard 密钥

- Disco 使用独立的 Curve25519 密钥对，与 WireGuard 会话密钥完全分离
- 好处：Disco 消息在 WireGuard 握手之前就能工作
- Disco 用 NaCl box (XSalsa20-Poly1305) 加密，WireGuard 用 ChaCha20-Poly1305

### 6.4 DERP 安全性

- DERP 只看到 WireGuard 加密后的密文，无法解密
- DERP 握手用 NaCl box 验证客户端身份（证明持有私钥）
- DERP 按公钥寻址，不按 IP——节点公钥即身份

### 6.5 MTU 策略

- 默认 MTU = 1420（1500 - 80 字节 WireGuard 开销：40B IPv6头 + 8B UDP + 32B WG）
- 确保不产生分片
- DERP 额外封装不影响 TUN MTU（DERP 帧在传输层，不影响隧道层 MTU）

---

## 7. 后续扩展方向

- **ACL / 访问控制**：基于策略的 peer 间通信权限
- **多网络支持**：一个节点同时加入多个虚拟网络
- **DNS**：虚拟网络内 DNS 解析（hostname -> 虚拟 IP）
- **子网路由**：将物理子网暴露到虚拟网络
- **移动端支持**：iOS (NetworkExtension) / Android (VpnService)
- **Web UI**：网络管理和可视化界面
- **Netstack 模式**：不需要 root 的纯用户空间网络栈（代价是需要应用主动使用 SOCKS 代理）
