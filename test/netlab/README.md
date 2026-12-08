# AetherMesh L2 Docker 复杂组网实验室 (`test/netlab`)

在完全离线隔离的 3 个 Docker 内部桥接网段中，用真实 Linux 内核 `iptables` NAT 与 `tc netem` 弱网整形端到端验证 AetherMesh 路由、流式传输与故障自愈。

## 拓扑结构（全部 `internal: true`，零外网 / 零宿主机干扰）

| 容器 | 角色 | 网段与 IP | 约束与弱网配置 |
| :--- | :--- | :--- | :--- |
| `netlab-a-vps-us` | 跨洋慢速公网 VPS 中继（`aethermesh --relay-only`） | `wan_net` `203.0.113.10` | `tc netem delay 100ms 5ms loss 0.5%`（约 200 ms 2 跳 RTT） |
| `netlab-z-router-tiny` | OpenWrt 受限内存路由中继（`aethermesh-router` `-tags router`） | `wan_net` `203.0.113.20` | `96m` RAM / `0.5` CPU / `GOMEMLIMIT=16MiB` / `tc netem delay 5ms` |
| `netlab-nat-home` | 家庭对称型 NAT4 网关 | `wan_net` `203.0.113.100` + `home_net` `192.168.100.2` | `MASQUERADE --random-fully` + 状态防火墙 |
| `netlab-nat-office` | 办公端口受限锥型 NAT3 网关 | `wan_net` `203.0.113.200` + `office_net` `10.50.0.2` | `MASQUERADE` + 状态防火墙 |
| `netlab-client-home` | 家庭内网客户端 | `home_net` `192.168.100.10`（默认网关 `192.168.100.2`） | 仅能经 NAT4 出网，与 `client-office` 彻底 L3 隔离 |
| `netlab-client-office` | 办公内网客户端 | `office_net` `10.50.0.10`（默认网关 `10.50.0.2`） | 仅能经 NAT3 出网，与 `client-home` 彻底 L3 隔离 |

## 运行方式

### L1：全仓库零竞态单测（含进程内弱网仿真与故障注入）

```bash
go test -race -count=1 ./...
```

### L2：一键编译 Linux 静态产物并实跑 Docker 复杂组网验收

```bash
bash test/netlab/run-netlab.sh
```

或直接由 Go 驱动（自动检测 OrbStack / 默认 Docker 上下文并自动交叉编译与清理容器）：

```bash
go test -v -count=1 -tags netlab -timeout 6m ./test/netlab
```

调试时如需保留容器现场，可传环境变量：

```bash
NETLAB_KEEP=1 go test -v -count=1 -tags netlab -timeout 6m ./test/netlab
```
