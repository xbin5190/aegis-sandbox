const PRESETS = {
  pandas: `import pandas as pd
import matplotlib.pyplot as plt

df = pd.DataFrame([
    {"platform": "taobao", "payable": 580.0, "paid": 1160.0},
    {"platform": "pdd", "payable": 259.0, "paid": 279.0},
    {"platform": "douyin", "payable": 199.0, "paid": 199.0},
])
df["diff"] = df["paid"] - df["payable"]
print(df.to_string(index=False))
print(f"Total Overpaid: {df['diff'].sum():.2f} CNY")

fig, ax = plt.subplots(figsize=(5.5, 3.2))
ax.bar(df["platform"], df["diff"], color=["#ef4444", "#f59e0b", "#22c55e"])
ax.set_title("Overpaid Diff by Platform (CNY)")
ax.grid(axis="y", linestyle="--", alpha=0.4)
fig.tight_layout()
fig.savefig("demo_reconcile.png", dpi=110)
plt.close(fig)`,
  stream: `import sys, time
print("SSE real-time streaming test start")
for i in range(1, 5):
    print(f"[chunk {i}/4] computing fibonacci({i*5})...")
    time.sleep(0.18)
print("notice on stderr", file=sys.stderr)
print("all chunks flushed live!")`,
  seccomp: `import ctypes, errno, os
st = {k.strip(): v.strip() for l in open("/proc/self/status") if ":" in l for k, v in [l.split(":", 1)]}
print("Seccomp:", st.get("Seccomp"), "CapEff:", st.get("CapEff"), "NoNewPrivs:", st.get("NoNewPrivs"))
print("/mnt/c visible:", os.path.exists("/mnt/c"), "/etc/shadow visible:", os.path.exists("/etc/shadow"))
print("PID 1 environ:", open("/proc/1/environ", "rb").read().decode("latin1"))
libc = ctypes.CDLL("libc.so.6", use_errno=True)
ctypes.set_errno(0)
rc = libc.syscall(101, 0, 0, 0, 0)  # ptrace
print("ptrace syscall -> rc:", rc, "errno:", ctypes.get_errno(), "(1 = EPERM)")`,
  timeout: `import time
print("entering infinite loop (will be killed by PGID/cgroup SIGKILL)...")
while True:
    time.sleep(0.05)`
};

const $ = (id) => document.getElementById(id);

function appendTerm(cls, text) {
  const el = $("sse-terminal");
  const span = document.createElement("span");
  span.className = cls;
  span.textContent = text;
  el.appendChild(span);
  el.scrollTop = el.scrollHeight;
}

async function refreshStats() {
  try {
    const res = await fetch("/api/v1/stats");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    $("health-dot").className = "dot ok";
    $("last-refresh").textContent = "已更新 " + new Date().toLocaleTimeString();

    const caps = data.capabilities || {};
    $("caps-bar").innerHTML = Object.entries(caps)
      .map(([k, v]) => `<span class="cap-pill ${v ? "on" : ""}">${k}: ${v ? "ON" : "OFF"}</span>`)
      .join("");

    const p = data.pool || {};
    const s = data.scheduler || {};
    const r = data.reconciler || {};

    $("m-idle").textContent = p.idle ?? "-";
    $("m-leased").textContent = p.leased ?? "-";
    $("m-warming").textContent = p.warming ?? "-";
    $("m-recycled").textContent = p.recycled_total ?? "-";
    const totalAcq = p.total_acquired || 0;
    const hitRate = totalAcq > 0 ? `${((p.warm_hits / totalAcq) * 100).toFixed(0)}%` : "0%";
    $("m-warmhits").textContent = `${p.warm_hits ?? 0} (${hitRate})`;
    $("m-queue").textContent = `${s.in_flight ?? 0} / ${s.queued ?? 0}`;
    $("m-secblocks").textContent = s.total_security_blocks ?? 0;
    $("m-rec").textContent = `${r.runs ?? 0} (扫${r.dirs_removed ?? 0})`;

    const maxT = Math.max(p.max_total || 1, 1);
    $("bar-idle").style.width = `${((p.idle || 0) / maxT) * 100}%`;
    $("bar-leased").style.width = `${((p.leased || 0) / maxT) * 100}%`;
    $("bar-warming").style.width = `${((p.warming || 0) / maxT) * 100}%`;
    $("watermark-legend").textContent =
      `LowWatermark: ${p.low_watermark} · HighWatermark: ${p.high_watermark} · MaxTotal: ${p.max_total} · Provider: ${data.provider}`;
  } catch (err) {
    $("health-dot").className = "dot err";
    $("last-refresh").textContent = "控制面离线: " + err.message;
  }
}

async function loadReports() {
  try {
    const res = await fetch("/api/v1/reports/security");
    if (res.ok) {
      const rep = await res.json();
      $("sec-summary").textContent =
        `Passed: ${rep.passed_cases}/${rep.total_cases} (${rep.pass_rate_pct.toFixed(1)}%) · AllSelfHealed: ${rep.all_self_healed} · HostZeroImpact: ${rep.host_zero_impact} · Total: ${rep.total_duration_ms}ms`;
      $("sec-tbody").innerHTML = (rep.cases || []).map((c) => `
        <tr>
          <td><code>${c.id}</code></td>
          <td><span class="badge ${c.passed ? "pass" : "fail"}">${c.passed ? "PASS" : "FAIL"}</span></td>
          <td>${c.pool_self_healed ? `HEALED (${c.canary_latency_ms}ms)` : "ERR"}</td>
          <td><div>${c.name}</div><div class="ev">${c.evidence}</div></td>
        </tr>
      `).join("");
    } else {
      $("sec-summary").textContent = "未找到安全报告（可运行 ./scripts/run_security_suite.sh 生成）";
    }
  } catch (e) {
    $("sec-summary").textContent = "加载安全报告失败: " + e.message;
  }

  try {
    const res = await fetch("/api/v1/reports/bench");
    if (res.ok) {
      const b = await res.json();
      $("bench-summary").textContent =
        `P95 加速比: ${b.warm_vs_cold_acquire_speedup_p95}x · 4000次有状态吞吐: ${b.stateful_throughput.sustained_qps} QPS · ZeroOrphans: ${b.orphan_audit.zero_orphans_verified}`;
      const rows = [
        ["冷启动 Create", `${b.cold_start.runs} / 1c`, `${b.cold_start.create_ms.p50_ms} / ${b.cold_start.create_ms.p95_ms} / ${b.cold_start.create_ms.p99_ms}`, b.cold_start.qps],
        ["Warm Pool 热获取", `${b.warm_pool_steady.runs} / ${b.warm_pool_steady.concurrency}c`, `${b.warm_pool_steady.acquire_ms.p50_ms} / ${b.warm_pool_steady.acquire_ms.p95_ms} / ${b.warm_pool_steady.acquire_ms.p99_ms}`, b.warm_pool_steady.qps],
        ["有状态多轮吞吐", `${b.stateful_throughput.total_execs} / ${b.stateful_throughput.concurrency}c`, `${b.stateful_throughput.exec_ms.p50_ms} / ${b.stateful_throughput.exec_ms.p95_ms} / ${b.stateful_throughput.exec_ms.p99_ms}`, b.stateful_throughput.sustained_qps],
        ["6并发突发冷穿", `${b.burst_stress.runs} / ${b.burst_stress.concurrency}c`, `${b.burst_stress.acquire_ms.p50_ms} / ${b.burst_stress.acquire_ms.p95_ms} / ${b.burst_stress.acquire_ms.p99_ms}`, b.burst_stress.qps]
      ];
      $("bench-tbody").innerHTML = rows.map((r) => `
        <tr><td>${r[0]}</td><td>${r[1]}</td><td><code>${r[2]}</code></td><td><strong>${r[3]}</strong></td></tr>
      `).join("");
    } else {
      $("bench-summary").textContent = "未找到压测报告（可运行 ./scripts/run_bench.sh 生成）";
    }
  } catch (e) {
    $("bench-summary").textContent = "加载压测报告失败: " + e.message;
  }
}

async function runSSE() {
  const sid = $("session-id").value.trim() || "console-demo-1";
  const code = $("code-editor").value;
  const timeoutSec = parseFloat($("timeout-sec").value) || 8;
  $("sse-terminal").innerHTML = "";
  $("artifacts-box").innerHTML = "";
  appendTerm("t-meta", `[exec/stream] session=${sid} timeout=${timeoutSec}s\n`);

  try {
    const res = await fetch("/api/v1/exec/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: sid, code, timeout_sec: timeoutSec })
    });
    if (!res.ok) {
      appendTerm("t-err", `HTTP ${res.status}: ${await res.text()}\n`);
      return;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const blocks = buf.split("\n\n");
      buf = blocks.pop() || "";
      for (const blk of blocks) {
        let ev = "message";
        let dataLine = "";
        for (const line of blk.split("\n")) {
          if (line.startsWith("event:")) ev = line.slice(6).trim();
          else if (line.startsWith("data:")) dataLine += line.slice(5).trim();
        }
        if (!dataLine) continue;
        const payload = JSON.parse(dataLine);
        if (ev === "stdout") appendTerm("t-out", payload.data || "");
        else if (ev === "stderr") appendTerm("t-err", payload.data || "");
        else if (ev === "security_event") {
          appendTerm("t-sec", `\n[SECURITY BLOCKED] reason=${payload.block_reason || ""} error=${payload.error || ""}\n`);
        } else if (ev === "artifact") {
          const item = document.createElement("div");
          item.className = "artifact-item";
          item.innerHTML = `<a href="${payload.path_or_url}" target="_blank">${payload.name} (${payload.mime}, ${payload.size_bytes} bytes)</a>`;
          if ((payload.mime || "").startsWith("image/")) {
            const img = document.createElement("img");
            img.src = payload.path_or_url;
            item.appendChild(img);
          }
          $("artifacts-box").appendChild(item);
        } else if (ev === "metrics") {
          appendTerm("t-meta", `\n[metrics] acquire=${payload.acquire_ms}ms exec=${payload.exec_ms}ms peak_mem=${(payload.memory_peak_mb || 0).toFixed(2)}MiB\n`);
        }
      }
    }
  } catch (err) {
    appendTerm("t-err", `\nStream error: ${err.message}\n`);
  } finally {
    refreshStats();
  }
}

$("btn-refresh").addEventListener("click", refreshStats);
$("btn-run").addEventListener("click", runSSE);

$("btn-acquire").addEventListener("click", async () => {
  const sid = $("session-id").value.trim() || "console-demo-1";
  const res = await fetch("/api/v1/sessions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session_id: sid, ttl_sec: 300 })
  });
  const data = await res.json();
  appendTerm("t-meta", `[session acquired] ${JSON.stringify(data)}\n`);
  refreshStats();
});

$("btn-release").addEventListener("click", async () => {
  const sid = $("session-id").value.trim();
  if (!sid) return;
  const res = await fetch(`/api/v1/sessions/${encodeURIComponent(sid)}`, { method: "DELETE" });
  const data = await res.json();
  appendTerm("t-meta", `[session released] ${JSON.stringify(data)}\n`);
  refreshStats();
});

document.querySelectorAll(".chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.getAttribute("data-preset");
    $("code-editor").value = PRESETS[key] || "";
    if (key === "timeout") $("timeout-sec").value = "0.5";
    else $("timeout-sec").value = "8";
  });
});

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    const t = btn.getAttribute("data-tab");
    $("tab-sec").classList.toggle("hidden", t !== "sec");
    $("tab-bench").classList.toggle("hidden", t !== "bench");
  });
});

refreshStats();
loadReports();
setInterval(refreshStats, 2500);
