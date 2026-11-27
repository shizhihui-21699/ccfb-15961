# radguard 设计说明

## 1. 威胁模型：Blast-RADIUS（CVE-2024-3596）

### 1.1 协议弱点

RADIUS（RFC 2865）响应的完整性只依赖一个原始 MD5：

```
Response-Authenticator = MD5(Code || ID || Length || Request-Authenticator
                              || Attributes || Shared-Secret)
```

它不是 HMAC，没有对密钥做内外两层填充。2024 年公开的改进型 MD5 **选择前缀碰撞**
让中间人可以构造两个前缀不同、但 MD5 相同的报文：

1. 攻击者把 Access-Request 转发给服务器，服务器返回 Access-Reject；
2. 碰撞块需要约百字节级的自由空间，攻击者把它塞进 **Proxy-State（33）**
   这类语义不透明、服务器会原样回显的属性；
3. 离线计算碰撞（公开论文给出的量级约 200 CPU 小时、约 200 核并行数分钟、
   云成本约 50 美元），把拒绝报文的前缀改成 Access-Accept 并追加授权属性；
4. 伪造的 Accept 与真实 Reject 的 MD5 相同，传统客户端/服务器校验全部通过。

### 1.2 为什么 Message-Authenticator 能挡住

Message-Authenticator（属性 80，RFC 2869/3579）是覆盖**整个报文**的
`HMAC-MD5(Shared-Secret, 全报文（认证符字段清零）)`。HMAC 的结构使得在不知道
共享密钥的情况下，任何属性字节的改动都会使校验失败——选择前缀碰撞无法同时
满足 HMAC 约束。这是 UDP 传输腿上的根本缓解；长期方案是用 TLS 取代 UDP
（RadSec，RFC 6614 及其 bis 草案 `draft-ietf-radext-radiusdtls-bis`），
IETF radext 工作组的 `draft-ietf-radext-deprecating-radius` 正在正式弃用
RADIUS/UDP 的不安全用法。

### 1.3 代理的定位

```
老旧交换机/WLC ──UDP(腿A, 密钥Snas)──▶ radguard ──UDP 或 RadSec(腿B, 密钥Sup)──▶ RADIUS 服务器
                                       │
                                       ├─ 强制/校验 Message-Authenticator
                                       ├─ 碰撞特征启发式检测（BR-001 ~ BR-006）
                                       ├─ 逐设备策略：monitor → relaxed → strict
                                       └─ 重传缓存 + 标识符复用仲裁
```

代理在两条腿上分别是 RADIUS 客户端和服务器，**终止每一跳**：请求认证符重新
随机生成、PAP 口令用新认证符和新密钥重加密、MA 用本跳密钥重签。原始请求
认证符不会跨代理传播。

## 2. 核心模块

| 包 | 职责 |
|---|---|
| `internal/radius` | 零依赖编解码；MD5 认证符、HMAC-MD5（MA）、PAP 加解密；严格帧校验，拒绝重复 MA |
| `internal/detect` | Blast-RADIUS 启发式指标（双 Proxy-State、超大不透明属性、EAP 缺 MA 等） |
| `internal/table` | 会话表（源+ID 键）、精确重传识别、歧义标识符复用拒绝、上游 256 ID 分配器 |
| `internal/config` | JSON 配置、NAS 前缀/密钥/策略匹配（最长前缀）、RadSec TLS 校验 |
| `internal/proxy` | UDP 与 RadSec 两种上游传输、认证流水线、计费快路径、合成 Reject |
| `internal/observability` | slog 结构化日志（敏感字段脱敏）、Prometheus 文本指标 |

## 3. 逐设备收紧策略（避免一刀切断网）

每个 NAS 前缀可配三档，`nas_policies` 可在不改密钥条目的情况下覆盖策略：

| 档位 | 无 MA 的 PAP/CHAP | 无 MA 的 EAP | MA 错误 | 启发式 critical |
|---|---|---|---|---|
| `monitor`（默认） | 放行，仅记录 | 放行+告警（BR-005） | 拦截+合成 Reject | 按全局开关拦截 |
| `relaxed` | 放行 | **拦截**（RFC 3579 强制要求） | 拦截 | 拦截 |
| `strict` | **拦截** | 拦截 | 拦截 | 拦截 |

推荐上线节奏：

1. **全员 monitor 跑 1–2 周**，用 `/metrics` 和日志确认哪些设备发 MA、
   哪些永远不发（老固件）；
2. 支持 802.1X/EAP 的设备先切 `relaxed`（EAP 本来就必须带 MA，兼容风险低）；
3. 逐台/逐网段切 `strict`，每批观察一个重传周期无 `policy_drops` 再推进；
4. 无法升级的 legacy 设备保留 monitor，靠腿 B 升级 RadSec + 启发式检测补偿，
   并推动网络层隔离（独立管理 VRF、ACL 限定源地址）。

## 4. 重传与标识符复用

RADIUS 标识符只有 1 字节，NAS 会激进复用并自行重传。代理以
`(源地址, 标识符)` 为键维护会话表：

- **字节级相同的重复报文** → 认定重传；若响应已完成则从缓存回放（不再打上游，
  避免服务器对同一请求产生两个不一致应答）；未完成则由上游客户端自己的
  重试循环负责，不重复发往服务器。
- **同一活跃键下内容不同的报文** → 歧义复用，直接丢弃计数
  （`radguard_id_reuse_dropped_total`）。这正是伪造工具制造响应混淆所需的
  前提条件，宁可丢也不制造二义性。
- 上游标识符由独立分配器管理，会话空闲超时（默认 60s）后随 sweep 释放，
  防止 256 个 ID 被僵死会话耗尽。

## 5. 计费（Accounting）路径

记账报文不能因认证策略被阻断（丢包 = 账单缺失）。因此计费快路径：

- 畸形帧、未知 NAS 仍丢弃（没有可用密钥就无法安全签名）；
- MA 缺失/错误和启发式命中**只记录不拦截**；
- 重新生成 RFC 2866 认证符后立即转发，不引入任何策略性延迟；
- Accounting-Response 同样做 MD5 与 MA 校验，校验失败不伪造应答，
  留给 NAS 自己的重传机制。

## 6. RadSec（RFC 6614）

- 帧格式：2 字节大端长度前缀 + 原始 RADIUS 报文，TCP 上承载 TLS；
- 强制双向证书认证、TLS 1.2 起步，启动时即校验信任链（失败在启动期暴露，
  而不是第一个请求才报错）；
- 单连接复用 + 按标识符多路分解，读泵独立 goroutine；连接死亡触发一次
  重连重试，语义对齐 UDP 客户端的重传循环；
- 即便走 TLS，代理仍保留 MD5/MA 校验作为纵深防御（TLS 保证传输完整性，
  MA 提供逐跳应用层断言）。

## 7. 已知边界与后续工作

- **CHAP 不支持代理重哈希**：CHAP 的挑战响应是端到端的，代理无法用新
  请求认证符重算，只能原样转发。当前实现对此正确（不动 CHAP 属性），
  但意味着 CHAP 场景下腿 A 仍只能靠启发式 + 策略补偿。
- **Tunnel-Password（69）等其它绑定认证符的属性**尚未做逐跳重加密，
  隧道认证场景启用前需要补齐。
- 启发式阈值（64/200 字节、50 属性）是经验值，应在真实流量上用 monitor
  数据校准，避免误伤带合法长 VSA 的厂商设备。
- 尚未实现 DTLS（RFC 6614 的 UDP 侧）与 RADIUS/TCP 明文模式；管理面
  （动态改策略、热加载配置）也未包含在本里程碑内。
- 所有密码学原语均为标准库实现；HMAC-MD5 本身因 MD5 退役属于过渡方案，
  最终目标是全链路 RadSec 后移除 UDP 腿。
