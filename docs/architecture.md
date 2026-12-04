# 架构设计与运行环境约定

`aegis-sandbox` 是一个面向 AI Agent 的纯 Go（零 CGO）微沙箱控制面，直接编排 Linux 原生隔离原语，提供低延迟、有状态、6 层纵深隔离的安全 Python 代码执行运行时。

---

## 一、控制面与 6 层纵深隔离架构

```text
[AI Agent / MCP Client / Web Console]
      │  MCP (Streamable HTTP / stdio)  或  REST + SSE
      ▼
┌──────────────────────────────────────────────────────────┐
│ Go 控制面 (cmd/aegisd)                                    │
│  ├── MCP Server: sandbox_create_or_get / exec / release  │
│  ├── HTTP/SSE Gateway: 逐帧 stdout/stderr/metrics/产物    │
│  ├── Scheduler: 有界队列 429 背压 + 会话串行 + 租约续期   │
│  ├── Warm Pool: Warming→Idle→Leased→Dirty→Recycled       │
│  ├── Reconciler: 崩溃重启孤儿进程/目录/Socket 自动清扫    │
│  └── SandboxProvider 接口（默认实现 BwrapProvider）       │
└─────────────────────────┬────────────────────────────────┘
                          │ Unix Domain Socket (4B Length-Prefixed JSON)
                          │ 位于原生 Linux 分区 /tmp/aegis-sandbox/...
                          ▼
┌──────────────────────────────────────────────────────────┐
│ 原生 Linux 微沙箱 (systemd-run --user --scope + bwrap)    │
│  L1 Namespace : --unshare-all (USER/PID/NET/IPC/UTS/MNT) │
│  L2 Network   : --unshare-net 彻底断网（独立 loopback）   │
│  L3 Filesystem: --ro-bind 白名单只读根 + 限容 tmpfs       │
│  L4 Privilege : 非 root + --cap-drop ALL + --new-session │
│                 + env -i 清理 PID 1 环境变量              │
│  L5 Syscall   : 纯 Go classic seccomp-bpf（经 fd 9 注入） │
│  L6 Resource  : cgroup v2 (cpu/memory/pids) + prlimit    │
│                 + PGID SIGKILL                           │
│  ┌────────────────────────────────────────────────────┐  │
│  │ 常驻 Python Stateful Worker（//go:embed 只读挂载）  │  │
│  └────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────┘
```

---

## 二、目录结构

```text
aegis-sandbox/
├── README.md                 # 项目主页、实测基准、20 条安全报告与快速开始
├── LICENSE                   # MIT 开源协议
├── go.mod                    # Go 模块（github.com/xbin5190/aegis-sandbox）
├── cmd/
│   ├── aegisd/               # 控制面主服务（HTTP/SSE + MCP Server + 调度器 + Reconciler）
│   ├── aegis-bench/          # 冷启动 vs Warm Pool 及多轮高并发吞吐压测工具
│   └── aegis-sec/            # 20 条恶意代码对抗安全门禁命令行工具
├── internal/
│   ├── provider/             # SandboxProvider 抽象接口与 BwrapProvider 实现
│   ├── isolation/            # 纯 Go seccomp-bpf 字节码生成、bwrap 参数与资源限额组装
│   ├── worker/               # 内嵌常驻 Python Stateful Worker 与 UDS 长度前缀 JSON 协议
│   ├── pool/                 # Warm Pool 状态机与高低水位线异步扩缩
│   ├── scheduler/            # 有界任务队列、背压限流、Lease 生命周期与超时强杀
│   ├── reconciler/           # 启动与周期性对账清扫：回收孤儿进程/目录/Socket
│   ├── streaming/            # HTTP/SSE 流式接口、产物存储与 Prometheus /metrics 导出
│   └── mcp/                  # 标准 MCP JSON-RPC 2.0 服务（Streamable HTTP + stdio）
├── eval/
│   ├── bench_report.json     # 性能基准实测报告
│   └── security_suite/       # 20 条恶意对抗回归测试与量化 JSON 报告
├── web/                      # 零依赖监控与 SSE 沙盒交互控制台
├── docs/
│   ├── architecture.md       # 本文档：架构设计、目录说明与运行环境约定
│   └── assets/               # 控制台与双项目联动实测产物截图
└── scripts/                  # 环境探针、服务启动、压测与安全门禁脚本（统一 LF 换行）
```

---

## 三、Linux / WSL2 运行环境约定

1. **沙箱运行时目录必须位于原生 Linux 文件系统**
   - Unix Domain Socket、单沙箱元数据 `meta.json` 以及临时工作目录默认位于 `/tmp/aegis-sandbox`（可通过 `-runtime-dir` 配置）。
   - 在 WSL2 环境下，**切勿**将运行时目录或 `.sock` 文件放在 `/mnt/c` 等 9p 跨盘挂载路径（不支持标准 Linux Unix Domain Socket 且文件 I/O 延迟极高）。
2. **宿主机内核与用户态依赖**
   - 需开启非特权 User Namespace（Ubuntu 24.04+ 若开启 AppArmor 限制，需设置 `kernel.apparmor_restrict_unprivileged_userns=0`）。
   - 依赖 `bubblewrap`（`bwrap`）、`prlimit` 与 `python3`；核心 Worker 仅依赖 Python 标准库，如需在沙箱内执行 `pandas` / `matplotlib` 等数据分析任务，可通过 `-venv-dir` 将独立虚拟环境以只读方式（`--ro-bind`）挂载进沙箱。
   - 若宿主机启用了用户级 `systemd` 且已委派 cgroup v2 的 `cpu`、`memory`、`pids` 控制器，控制面会自动通过 `systemd-run --user --scope` 施加非 root 内核级硬限；否则自动降级为 `prlimit` + 进程组 `SIGKILL`。
   - 启动服务前可运行 `./scripts/probe_env.sh` 一键核验当前主机的 6 层隔离原语支持情况。
3. **Go 构建与竞态检测**
   - 控制面二进制（含 `seccomp-bpf` 字节码生成）默认 `CGO_ENABLED=0` 零外部依赖编译。
   - 执行 `CGO_ENABLED=1 go test -race -count=1 ./...` 需宿主机安装 `gcc` / C 工具链以支持 Go 竞态检测器。

---

## 四、标准 MCP 契约

控制面通过 `POST /mcp`（Streamable HTTP）或 `--mcp-stdio` 暴露 3 个标准 MCP 工具：

1. `sandbox_create_or_get_session(session_id?, ttl_sec?)` — 从 Warm Pool 租用或续租一个有状态沙箱会话。
2. `sandbox_exec_python(session_id, code, files?, timeout_sec?)` — 在指定会话内执行 Python 代码，支持内联挂载输入文件（`files`），返回统一结构化 JSON（`ok`、`session_id`、`exit_code`、`stdout`、`stderr`、`artifacts`、`metrics`、`security_blocked`、`block_reason`）。
3. `sandbox_release_session(session_id)` — 释放会话租约并触发底层沙箱异步回收。
