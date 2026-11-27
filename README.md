# radguard

部署在接入设备（交换机、无线控制器、BRAS）与 RADIUS 认证服务器之间的
**RADIUS 安全代理**，用于缓解 Blast-RADIUS（CVE-2024-3596）MD5 碰撞攻击：

- 双向强制/校验 **Message-Authenticator（HMAC-MD5）**，让选择前缀碰撞无法伪造 Accept；
- 识别响应中的碰撞特征（重复/超大 Proxy-State 等不透明属性、EAP 缺 MA）；
- 支持把服务器侧传输升级为 **RadSec（RADIUS over TLS，RFC 6614）**；
- 逐设备三档策略（monitor / relaxed / strict），老交换机逐步收紧而不一刀切断网；
- 正确处理重传、标识符复用，计费报文走不阻断的快路径。

仅依赖 Go 标准库，便于安全审计与离线可复现构建。

## 快速开始

```bash
go build ./...
go test ./...            # 单元 + 端到端测试（含 -race 验证）
cp configs/config.example.json configs/config.json
# 编辑 nases / upstream 中的共享密钥与地址，文件权限设为 0600
go run ./cmd/radguard -config configs/config.json
```

RadSec 版本参考 `configs/config.radsec.example.json`，需准备 CA、客户端证书与私钥
（`*.pem`、`*.key` 已在 `.gitignore` 中排除）。

## 指标

配置 `metrics_listen` 后暴露：

- `GET /healthz`：存活探针；
- `GET /metrics`：Prometheus 文本格式，关键计数器：
  - `radguard_ma_verified_total` / `radguard_ma_failed_total` / `radguard_ma_missing_total`
  - `radguard_policy_drops_total`、`radguard_heuristic_findings_total`
  - `radguard_retransmits_total`、`radguard_id_reuse_dropped_total`
  - `radguard_upstream_timeouts_total`、`radguard_synth_reject_total`

## 目录结构

```
cmd/radguard/            入口
internal/radius/         RADIUS 编解码 + MD5/HMAC-MD5/PAP 密码学核心
internal/detect/         Blast-RADIUS 碰撞特征启发式
internal/table/          会话表、重传识别、标识符分配器
internal/config/         配置加载与逐设备策略
internal/proxy/          UDP / RadSec 上游、认证与计费流水线
internal/observability/  结构化日志与指标
configs/                 示例配置（UDP 与 RadSec）
docs/DESIGN.md           威胁模型、设计细节、上线节奏、已知边界
```

## 上线建议

默认 `monitor` 策略先观察，再按 `relaxed`（EAP）→ `strict` 的顺序逐设备收紧，
详见 [docs/DESIGN.md](docs/DESIGN.md) 第 3 节。共享密钥配置文件请确保
`chmod 0600`，不要提交到版本库。

## 参考资料

- CVE-2024-3596 / Blast-RADIUS：<https://www.blastradius.fail/>
- Cloudflare 分析：<https://blog.cloudflare.com/radius-udp-vulnerable-md5-attack>
- FreeRADIUS 安全公告：<https://www.freeradius.org/vul_notifications/2024/07/09/blastradius.html>
- IETF `draft-ietf-radext-deprecating-radius`：<https://datatracker.ietf.org/doc/draft-ietf-radext-deprecating-radius/>
- IETF `draft-ietf-radext-radiusdtls-bis`（RadSec）：<https://datatracker.ietf.org/doc/draft-ietf-radext-radiusdtls-bis/18/>
