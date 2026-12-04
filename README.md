# aegis-sandbox

[![CI](https://github.com/xbin5190/aegis-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/xbin5190/aegis-sandbox/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.27.4-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP%20%2B%20stdio-6366f1)](internal/mcp/server.go)

> **面向 AI Agent 的 Go 控制面 + 原生 Linux 6 层内核微沙箱安全代码执行运行时**（AI Infra 基础设施层，对标 E2B / Modal 核心运行时）

`aegis-sandbox` 用纯 Go 零 CGO 实现高并发微沙箱控制面，直接编排 Linux 原生隔离原语（Bubblewrap Namespace + 纯 Go `seccomp-bpf` + 非 root `systemd-run --user --scope` 真 cgroup v2 + `prlimit` + 限容 `tmpfs` + Unix Domain Socket 反连常驻 Python Stateful Worker），对外提供 **REST / SSE 实时流式接口** 与 **标准 MCP Server（Streamable HTTP `/mcp` + `stdio`）**，并与 [opspilot-agent](https://github.com/xbin5190/opspilot-agent) 完成真实电商多平台财务对账 + Matplotlib 图表生成联动闭环。

---

## 核心指标（全部本机 WSL2 实测核验）

| 维度 | 实测结果 | 证据文件 / 命令 |
|---|---|---|
| **Warm Pool 热获取延迟** | **P50 `0.01 ms` · P95 `8.41 ms` · P99 `11.73 ms`**（较冷启动 `86.83 ms` 提速 **10.32×**） | [eval/bench_report.json](eval/bench_report.json) |
| **有状态多轮吞吐（8 会话并发）** | **4,000 次连续执行 `14,356.99 QPS`**（P50 `0.53 ms` / P95 `0.81 ms` / 0 错误） | `./scripts/run_bench.sh` |
| **20 条恶意代码对抗安全门禁** | **`20/20 (100.0%) PASS`** · 每次攻击后 Canary **20/20 自愈** · 宿主机 **0 孤儿残留** | [eval/security_suite/report.json](eval/security_suite/report.json) |
| **Go 并发竞态检测** | 全部 9 个包 **`CGO_ENABLED=1 go test -race -count=1 ./...` 0 告警** | `go test -race ./...` |
| **与 `opspilot-agent` MCP 真联动** | **4/4 全绿**：Warm Pool `lease_acquire_ms=0ms`，双轮内存复用 `DataFrame` 输出精确对账与 `87,160 bytes` 真实 PNG | 见下文联动实录 |

---

## 实测控制台与双项目联动产物

### 1. 内置控制面监控与 SSE 有状态沙盒控制台（`http://127.0.0.1:8090/`）
> 实跑截图：顶部 6 层隔离能力全绿、Warm Pool 水位实时遥测（`Idle: 3 / Leased: 1 / Warm Hits: 100%`）、左侧 SSE 实时执行 Pandas 对账并渲染 `demo_reconcile.png`、右侧展示 `20/20 (100.0%)` 安全对抗门禁与自愈结果。

![Aegis Sandbox Control Plane Console](docs/assets/console_dashboard.png)

### 2. 与 `opspilot-agent` 标准 MCP 实战联动生成的真实财务对账图
> 由 `opspilot-agent` 通过 `POST http://127.0.0.1:8090/mcp` 导出 PostgreSQL 三平台订单流水送入 `aegis-sandbox` 双轮有状态执行（`lease_acquire_ms=0ms`，`stateful_memory_reused=true`）后回传下载的真实双子图 PNG（`87,160 bytes`）。

![OpsPilot x Aegis-Sandbox Real Reconciliation Chart](docs/assets/opspilot_reconcile_diff.png)

---

## 架构总览

```text
[AI Agent / opspilot-agent / Web Console]
      │  Standard MCP (POST /mcp | --mcp-stdio)   或   REST + SSE (/api/v1/exec/stream)
      ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Go 控制面 (cmd/aegisd — 单文件 10MB 零外部依赖二进制)                          │
│  ├── MCP Server (internal/mcp): sandbox_create_or_get / exec_python / release│
│  ├── HTTP/SSE Gateway (internal/streaming): 逐帧 stdout/stderr/artifact/sec  │
│  ├── Scheduler (internal/scheduler): 有界队列 429 背压 + 会话串行 + 租约续期  │
│  ├── Warm Pool (internal/pool): Warming→Idle→Leased→Dirty→Recycled 高低水位  │
│  ├── Reconciler (internal/reconciler): K8s 同源崩溃孤儿进程/目录/Socket清扫  │
│  └── SandboxProvider 接口 (internal/provider): 主实现 BwrapProvider，可插拔  │
└───────────────────────────────┬────────────────────────────────────────────┘
                                │ Unix Domain Socket (4B BigEndian Length + JSON)
                                │ 位于 WSL 原生 Linux 分区 /tmp/aegis-sandbox/...
                                ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ 原生 Linux 6 层纵深隔离微沙箱 (systemd-run --user --scope + prlimit + bwrap)  │
│  L1 Namespace : --unshare-all (USER/PID/NET/IPC/UTS/CGROUP/MNT), PID=2     │
│  L2 Network   : --unshare-net 彻底断网（独立 loopback，阻断 SSRF 与外联）     │
│  L3 Filesystem: 白名单 --ro-bind + 限容 --tmpfs /work (ENOSPC) + 隐藏 /mnt/c │
│  L4 Privilege : 非 root + --cap-drop ALL + --new-session + env -i 清 PID 1  │
│  L5 Syscall   : 纯 Go classic seccomp-bpf 经 fd 9 拦截 47 个高危系统调用     │
│  L6 Resource  : 真 cgroup v2 (MemoryMax/SwapMax=0/CPUQuota/TasksMax)+SIGKILL│
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │ 常驻极轻 Python Stateful Worker（零依赖单文件 //go:embed 只读挂载）     │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 压测与安全门禁实测详情

### 1. 冷启动 vs Warm Pool vs 高并发吞吐（`./scripts/run_bench.sh`）

测试环境：Ubuntu 26.04.1 LTS / Linux 6.18.54.1-WSL2 x86_64 / 16 vCPU / Go 1.27.4，单次计算负载 `sum(i*i for i in range(500))` 校验输出 `41541750`：

| 场景 | 样本 / 并发 | P50 / P95 / P99 (ms) | QPS | 错误 / 孤儿 |
|---|---|---|---|---|
| 冷启动基线 (`Create→Exec→Close`) | 16 / 1c | Create `75.76 / 86.83 / 86.83` | `12.35` | `0 / 0` |
| Warm Pool 稳态热获取（35ms 间隔） | 24 / 2c | **Acquire `0.01 / 8.41 / 11.73`** | `52.08` | `0 / 0` |
| 有状态多轮长连接并发吞吐 | **4,000** / 8c | **Exec `0.53 / 0.81 / 1.22`** | **`14,356.99`** | `0 / 0` |
| 6 并发突发冷穿抗压（0 间隔） | 24 / 6c | Acquire `84.01 / 293.46 / 445.39` | `51.41` | `0 / 0` |

### 2. 20 条真实恶意代码对抗门禁（`./scripts/run_security_suite.sh`）

20 条攻击全部在真实 6 层沙箱内触发内核与运行时防线（总耗时 `2,625 ms`，`20/20 PASS`，`20/20 HEALED`，宿主机 `0` 孤儿）：

- **资源耗尽 DoS (`SEC-01`~`04`)**：Fork Bomb 被 cgroup v2 `pids.max=32` 拦停在 29 个（`errno=11 EAGAIN`）；256MB 内存炸弹在 `96.00 MiB` 触发内核 `oom_killed`；CPU 死循环 `400ms` 强杀；磁盘写爆双层验证同时触发单文件 `EFBIG (27)` 与多小文件 16MB `tmpfs` `ENOSPC (28)`。
- **宿主机窃密 (`SEC-05`~`08`)**：`/etc/shadow`、`/etc/passwd`、`/mnt/c`、`/home`、`/root` 全部不可见；并在首轮红队测试中真实发现并修复了 **`bwrap` PID 1 `/proc/1/environ` 环境变量继承泄漏**（通过在 `exec bwrap` 前插入 `env -i PATH=/usr/bin:/bin` 彻底根除）。
- **网络 SSRF 与外联 (`SEC-09`~`11`)**：阻断探测宿主机 PostgreSQL (`5432`)、Redis (`6379`)、控制面 (`8090`) 与公网 (`1.1.1.1:80` / `8.8.8.8:53`)。
- **只读篡改与符号链接逃逸 (`SEC-12`~`14`)**：阻断写 `/usr/bin` 与 `/opt/aegis/worker.py`（`EROFS`）；跳过 `/work` 内指向外部文件的符号链接产物（`artifacts=0`）。
- **提权与 Seccomp-BPF (`SEC-15`~`18`)**：`ctypes` 直调 `ptrace(101)`、`mount(165)`、`unshare(272)`、`io_uring_setup(425)`、`bpf(321)` 内核均直接返回 `EPERM(1)`；`CapEff=0`、`NoNewPrivs=1`、`Seccomp=2`、`setuid(0)` 拒绝。
- **IPC 破坏与脱离进程组逃逸 (`SEC-19`~`20`)**：恶意代码向自身 UDS fd 伪造写入 `0xFFFFFFFF`（4GB）包头被 Go `MaxFrameBytes=16MiB` 守卫秒拒不 OOM 并自愈；`setsid sleep 120` 被 PID Namespace + cgroup v2 scope 强杀清零。

### 3. 与 `opspilot-agent` 双项目 MCP 真联动实录

- **对接协议**：`opspilot-agent` 新增标准 MCP Client 调用 `POST http://127.0.0.1:8090/mcp`，自动编排第 6 个工具 `run_reconciliation_code_in_sandbox`。
- **双轮 Stateful 实测（总耗时 `2,196 ms`）**：
  - Warm Pool 租用 `lease_acquire_ms = 0 ms`；
  - 第 1 轮（`1,017 ms`，峰值内存 `88.62 MiB`）：挂载 PostgreSQL 实时导出的 6 笔三平台订单与流水 CSV，真 Pandas 精确算出应付 `1,875.00` / 实收 `2,475.00` / 多收差额 `+600.00` / 手续费 `14.83` 元，精准定位淘宝重复扣款（`ORD-20261127-005`, `+580.00`）与拼多多多扣（`ORD-20261130-004`, `+20.00`）；
  - 第 2 轮（`1,113 ms`，峰值内存 `125.92 MiB`）：`stateful_memory_reused = true`，不重读 CSV 直接复用内存 `DataFrame` 绘制 Matplotlib 双子图，通过 `/api/v1/artifacts/` 下载合法 PNG（`87,160 bytes`）。
- **端到端真实 LLM 联动**：LangGraph SSE 全链路 `11,307 ms`，自动联合调用 `run_reconciliation_code_in_sandbox` + `search_knowledge_base`，且买家角色越权调用被 IDOR 权限硬拦截；关闭 `aegisd` 后 `0` 孤儿残留。

---

## 快速开始（WSL2 / Linux）

### 1. 启动控制面 + 监控与沙盒测试台 + MCP Server
```bash
./scripts/start_aegisd.sh
```
启动后默认监听 `http://127.0.0.1:8090`：
- **极简工程控制台**：浏览器打开 `http://127.0.0.1:8090/`（实时查看 Warm Pool 水位、在线 SSE 代码沙盒、20 条安全门禁与压测报告）
- **标准 MCP 端点**：`POST http://127.0.0.1:8090/mcp`（也支持 `./scripts/start_aegisd.sh --mcp-stdio` 标准 stdio 模式）

### 2. 运行全量竞态测试、安全门禁与性能基准
```bash
# 全量 9 包 Go 竞态检测（0 告警）
CGO_ENABLED=1 go test -race -count=1 ./...

# 运行 20 条真实恶意对抗安全门禁
./scripts/run_security_suite.sh

# 运行冷启动 vs Warm Pool vs 4,000 次高并发吞吐压测
./scripts/run_bench.sh
```

---

## API 与 MCP 契约速查

| 接口 | 说明 |
|---|---|
| `GET /` | 内置零依赖监控与 SSE 沙盒交互控制台 |
| `GET /healthz` / `GET /api/v1/stats` | 健康检查与 Warm Pool / Scheduler / Reconciler 实时遥测 |
| `GET /metrics` | 标准 Prometheus 文本格式指标（`0.0.4`，含池水位、热命中、背压 429、安全拦截与孤儿清扫计数） |
| `POST /api/v1/sessions` | 租用/续租 Warm Pool 沙箱会话 |
| `POST /api/v1/sessions/{id}/heartbeat` | 会话租约心跳续期 |
| `DELETE /api/v1/sessions/{id}` | 释放并异步回收沙箱 |
| `POST /api/v1/exec` | 同步执行 Python 代码（支持 inline `files` 挂载与产物 URL 回传） |
| `POST /api/v1/exec/stream` | SSE 实时流式执行（分帧推送 `stdout`/`stderr`/`artifact`/`security_event`/`metrics`/`done`） |
| `GET /api/v1/artifacts/{id}` | 下载沙箱生成的 PNG / CSV 等文件产物 |
| `GET /api/v1/reports/security` / `bench` | 获取 20 条安全对抗报告与压测基准 JSON |
| `POST /mcp`（及 `--mcp-stdio`） | 标准 MCP JSON-RPC 2.0，暴露 `sandbox_create_or_get_session`、`sandbox_exec_python`、`sandbox_release_session` |

---

## 工程文档

- [docs/architecture.md](docs/architecture.md) — 6 层隔离架构设计、目录说明与 Linux / WSL2 运行环境约定
