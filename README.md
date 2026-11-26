# radius-guard

一个用 Go 编写的渐进式 RADIUS 安全代理，部署在无线 AC/交换机等 NAS 与 RADIUS 认证、计费服务器之间，用于缓解 **CVE-2024-3596 / BlastRADIUS** 一类利用 MD5 Response Authenticator 与 `Proxy-State` 碰撞填充的拒绝改接受伪造。

> 核心原则：`Proxy-State`/熵特征只是入侵检测信号，真正的协议缓解是 **Message-Authenticator（现行 RADIUS 标准使用 HMAC-MD5）** 或 **RadSec/RADIUS-over-TLS**。本项目不尝试在代理里计算 MD5 碰撞。

## 它解决什么

BlastRADIUS 攻击者可在旧 `Access-Request` 中注入一个或多个伪装成 `Proxy-State` 的碰撞块。服务器按协议原样回显这些属性，并把它们纳入基于 MD5 共享密钥的 Response Authenticator。攻击者随后可把 `Access-Reject`/`Access-Challenge` 改写成 `Access-Accept`，而旧设备仍会认为响应认证字段正确。

本代理提供：

- **上下游强制 Message-Authenticator**
  - 旧交换机不发 MA 时，代理用设备共享密钥验证现有 MA（如有），再用上游共享密钥重签上游请求。
  - 对支持 MA 的设备要求并校验 HMAC-MD5；无效包按阶段丢弃或审计。
  - 下游 `Access-Accept/Reject/Challenge` 默认由代理用设备密钥重签，并把 MA 放在第一个属性。
  - 上游响应同时校验 Response Authenticator 和 response Message-Authenticator。
  - 当两段 RADIUS 密钥不同时，按 RFC 2865 解密并用上游密钥重新加密 PAP `User-Password`。
- **碰撞特征识别**
  - NAS 请求中异常出现 `Proxy-State`。
  - 多个、超长、高熵 `Proxy-State`。
  - 响应包含代理没有转发的 `Proxy-State`、回显值被修改或缺失。
  - MA 缺失、重复、不在响应第一个属性。
  - Response/Message Authenticator 校验失败。
- **可对老旧设备逐步收紧**
  - `audit`：记录就绪情况和攻击特征，不切断旧设备；代理仍保护上游段。
  - `require-ma`：UDP/TCP 下要求有效 MA。
  - `tls`：要求设备通过 RadSec/TLS 接入；TLS 内 MA 可缺省，但存在时仍校验。
  - 支持按 IP/CIDR 配置、最长前缀匹配和 SIGHUP 热加载。
- **Proxy-State 渐进处置**
  - `inspect`：保留并核对回显，同时记录 IDS 发现；发往普通 NAS 的响应仍会移除该跳转发属性。
  - `strip`：从直连 NAS 请求和发往普通 NAS 的响应中移除 `Proxy-State`，消除碰撞填充；若响应出现未转发的插入值，剥离后重签并放行，同时记录 `proxy_state.insertion_neutralized`。
  - `reject`：对“有 Proxy-State 但没有有效 MA”的请求，或响应中无法接受的 Proxy-State 不一致直接丢弃。
  - 对标记为 `trusted_proxy` 的下游 RADIUS 代理保留 Proxy-State，并严格执行回显一致性。
- **正确处理重传和 Identifier 复用**
  - 下游键为 `(传输, 客户端地址, RADIUS ID)`，指纹为完整报文 SHA-256。
  - 完全相同的报文视为重传：在途时重发已签名的上游报文；完成后在重放窗口内直接回放缓存响应。
  - 相同 ID 但 Request Authenticator/属性不同，视为 ID 复用的新代际，分配新的上游 ID，不覆盖旧事务。
  - 上游响应不能只按 ID 匹配，必须通过 Response Authenticator 密码学校验。
- **计费与性能**
  - `Accounting-Request/Response` 走兼容优先路径，不因 MA 推广或启发式规则阻断计费。
  - ID 转换后正确重算 RFC 2866 Accounting Authenticator；Accounting/CoA/DM 的 Proxy-State 回显也纳入事务匹配，不会被误判为插入属性。
  - 所有检查都是报文长度的线性运算和一次 HMAC/MD5；没有碰撞计算、没有阻塞式外部查询。
  - UDP 读循环按报文启动独立处理 goroutine，避免单设备慢日志阻塞其他设备；会话表使用快照避免响应处理与重传竞争。
  - 内置 JSON metrics 和延迟计数，便于观察认证/计费路径。
- **RadSec/TLS**
  - 支持 `:2083` TLS 监听和可选 mTLS 客户端证书校验。
  - 支持 TLS 上游和断线重连。
  - TLS 按新标准不强制 MA，但存在仍校验。

## 架构

```text
旧交换机/AC ──UDP:1812──┐
支持 MA 的设备 ─UDP:1812─┤
RadSec 设备 ─TLS:2083────┤
                         ▼
                 radius-guard policy
                 ┌──────────────────────┐
                 │ decode / IDS / MA    │
                 │ session + replay     │
                 │ ID map / re-sign     │
                 └──────────┬───────────┘
              UDP/18120 或 RadSec/TLS/2083
                            ▼
                   RADIUS AAA 服务器
```

代理持有两段密钥：

- `clients[].secret(_env)`：代理伪装成 RADIUS 服务器时，与下游 NAS 的密钥。
- `upstream_secret(_env)`：代理作为 RADIUS 客户端时，与上游服务器的密钥。

因此即使旧 NAS 不支持 MA，代理也可以在受保护的上游段强制 MA；并在下游响应中补上 MA，供已升级设备校验。

## 快速开始

```bash
go test -race ./...
go build -o bin/radius-guard ./cmd/radius-guard

cp .env.example .env
# 编辑 .env，使用长随机密钥
set -a; source .env; set +a

./bin/radius-guard -config configs/radiusguard.example.json
```

最小本地配置可只保留 UDP 监听和 UDP 上游：

```json
{
  "listen_udp": "127.0.0.1:11812",
  "upstream_udp": "127.0.0.1:18120",
  "upstream_secret_env": "RADIUS_UPSTREAM_SECRET",
  "admin_addr": "127.0.0.1:19120",
  "clients": [
    {
      "name": "local-switch",
      "cidr": "127.0.0.1/32",
      "secret_env": "RADIUS_LEGACY_SWITCH_SECRET",
      "stage": "audit",
      "proxy_state": "strip"
    }
  ]
}
```

管理接口：

- `GET :19120/healthz`
- `GET :19120/readyz`
- `GET :19120/metrics`：JSON 计数器和会话状态指标

发送 `SIGHUP` 可重新加载策略文件；无效配置不会替换当前策略。

## 推荐上线节奏

1. **审计与资产识别**：所有设备放入 `stage: audit`、`proxy_state: inspect`。通过 `finding.ma.request_missing` 统计哪些交换机不发 MA，通过 `proxy_state.in_request` 定位异常设备或真正的下游代理。
2. **无害清洗**：确认是直连 NAS 后，对分组设置 `proxy_state: strip`。这会移除 NAS 不应持有的 Proxy-State，同时保留认证和计费转发。
3. **按设备要求 MA**：对厂商补丁已验证的 WLC/BRAS/交换机改为 `stage: require-ma`；先小 CIDR、单台，再扩大。
4. **上游强制 MA**：确认 AAA 服务器已在 Access-Accept/Reject/Challenge 第一个属性返回 MA 后，保持 `require_upstream_ma: true`（默认）。未升级服务器可临时按客户端关闭该选项并记录缺口。
5. **RadSec 迁移**：支持新标准的设备改用 `stage: tls` 和 `listen_tls`，配置内部 CA/mTLS；老旧 UDP 设备继续留在审计/MA 阶段，不做全局一刀切。

## 关键代码

- `internal/radius/packet.go`：RADIUS 编解码、MA HMAC-MD5、Response/Accounting Authenticator。
- `internal/radius/password.go`：RFC 2865 PAP `User-Password` 解密与跨密钥重加密。
- `internal/detect/detect.go`：BlastRADIUS IDS 规则和 Proxy-State 回显比对。
- `internal/policy/policy.go`：CIDR/设备策略和阶段定义。
- `internal/session/table.go`：重传缓存、ID 复用代际、上游 ID 分配。
- `internal/proxy/proxy.go`：请求/响应安全流水线。
- `internal/proxy/udp.go`：UDP NAS 监听和 UDP 上游。
- `internal/proxy/radsec.go`：RADIUS/TCP、RadSec/TLS 与断线重连。
- `internal/config/config.go`：JSON 配置、环境变量密钥和 TLS 配置。

## 测试覆盖

```bash
go test -race ./...
```

覆盖：

- MA 签名/校验、Response Authenticator、Accounting Authenticator。
- 畸形长度、属性越界和尾部字节。
- 重传缓存、在途重发、相同 ID 不同报文的 ID 复用。
- 256 个上游 ID 耗尽行为。
- 插入/篡改 Proxy-State 的响应被丢弃。
- 有正确 Response Authenticator 但缺少 MA 的伪造 Accept 被丢弃。
- UDP 端到端旧设备请求、MA 重签、响应校验和重放。
- PAP `User-Password` 跨密钥重加密。
- Accounting 端到端认证符重算和 Proxy-State 回显。
- `proxy_state: strip` 对插入属性的清洗、重签和放行。
- RadSec/TLS 帧交换。

## 生产注意事项

- 共享密钥应足够长且随机；BlastRADIUS 不依赖猜密钥，但弱密钥还会带来离线破解风险。
- RadSec 证书建议使用内部 CA，并在 `tls.client_ca_file` 中开启 mTLS。
- 一个 UDP 上游 socket 最多同时占用 256 个上游 ID；超高并发场景应按 AAA 域扩展多个上游 socket/实例，并结合外部负载均衡。
- 代理是可信路径组件，应部署在受控管理网络或使用 IPsec/TLS 的路径上。
- 高熵 Proxy-State 是弱启发式信号，不能单独作为阻断依据；优先依据 MA 有效性和 Proxy-State 回显一致性处置。
- 本实现覆盖 PAP `User-Password` 的跨密钥重加密；`Tunnel-Password`、MS-MPPE/VSA 等依赖字典和厂商派生密钥的属性，在两段密钥不同且需要代理改写时，应先在实验环境验证，或让代理与上游使用同一高强度密钥/经 RadSec 消除该段密钥差异。
- 本实现没有覆盖所有 RADIUS 属性的业务语义，也不替代 AAA 服务器本身的补丁；长期方向仍是 RADIUS/(D)TLS。

## 参考资料

- [BLAST RADIUS 官网与攻击细节](https://www.blastradius.fail/)
- [CVE-2024-3596 / VU#456537 说明](https://www.blastradius.fail/)
- [IETF draft-ietf-radext-deprecating-radius：缓解、Proxy-State 与 IDS 规则](https://www.ietf.org/archive/id/draft-ietf-radext-deprecating-radius-03.txt)
- [RFC 2865：RADIUS](https://www.rfc-editor.org/rfc/rfc2865)
- [RFC 2866：RADIUS Accounting](https://www.rfc-editor.org/rfc/rfc2866)
- [RFC 2869：Message-Authenticator](https://www.rfc-editor.org/rfc/rfc2869)
- [RFC 6614：RADIUS over TCP/TLS](https://www.rfc-editor.org/rfc/rfc6614)
