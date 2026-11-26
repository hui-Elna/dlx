# dlx

跨生态的"取件与策略层"：把同一份字节在 pip / HF / 任意 HTTP 源之间复用，把"什么算合法源、什么时候换源"变成一条可审计的策略，并把进度输出成 Agent 能消费的稳定 JSON 事件流。

本仓库是 `dlx-design_v2.md` 的可运行实现。**当前主实现为纯 Python（仅标准库）**，目标是"本机直接可用"；`go-impl/` 保留了一份同构的 Go 实现（需要 Go 工具链，未作为本次交付主路径）。

## 快速开始

要求：Python 3.9+（本机已验证 3.11），**无任何第三方依赖**。

```powershell
python dlx.py --help
python dlx.py doctor --audit
python dlx.py get https://example.com/file.bin --sha256 <64位hex> --output .\file.bin
```

也可以作为模块运行：`python -m dlx doctor`。

## 命令

| 命令 | 作用 |
| --- | --- |
| `dlx get <url>` | 通用 HTTP(S) 大文件取件，`--sha256/--sha512` 给定期望哈希 |
| `dlx pip install <req>...` | 预取 wheel 后用真实 pip 安装（**不接管版本解析**） |
| `dlx pip fetch <req>` | 只取 wheel 到 `--dest` |
| `dlx hf get <repo>[@rev] [paths...]` | 拉取 HuggingFace 模型文件（`trees/` 清单 + `no_exist/` 负缓存） |
| `dlx hf ls <repo>[@rev]` | 列出文件、大小、哈希可得性 |
| `dlx cache ls/verify/clean/prune` | 逃生阀：查、验、按包清理、LRU 回收 |
| `dlx cache mirror` | 可选 M8 回环镜像（默认关闭，显式运行才启动） |
| `dlx config show --origin` | 逐项显示每个值来自哪一层配置 |
| `dlx config get/set/path` | 读写配置（用户级写入属 L2，需 `--yes`，自动备份） |
| `dlx doctor [--audit] [--net]` | 自检 + 能力清单审计 |
| `dlx rollback [--list] [--dry-run]` | 回滚环境写入（配置变更） |

全局参数：`--json`、`--progress auto|plain|json`、`--cache-dir`、`--policy-mode`、`--policy-fallback`、`--policy-pin`、`--max-conn-per-host`、`--refresh`、`--refresh-package <name>`、`--allow-unverified`。

## 三个加速杠杆 + 保障层

只有三条算"加速"（F02）：

1. **分片并发**：`size ≥ 64 MiB` 且服务端返回 `Accept-Ranges: bytes` 才分片；单片 32 MiB，最多 8 片并发；`并发片数 × 单片 ≤ 256 MiB` 的背压规则保证内存上限。
2. **内容寻址缓存 + 跨进程单飞**：`blobs/<sha256>` 唯一真相；下载前用文件锁串行化同一逻辑对象，等待方订阅持有方的事件日志，而不是各自重新出网。
3. **策略化选源**：`official-first` 默认；`strict` 只允许 404/410 换源，`availability` 才允许任何源错误换源；`policy.pin` 永远压过测速评分。

重试、事件流、配置管理是**保障层**，不是加速能力：重试最多 4 次、指数退避 1s 起、jitter 0.3、遵守 `Retry-After`；429/503 后该源降为 1 连接并进入冷却。

## 缓存布局（`format_version = 1`）

```
<cache.dir>/
  marker.json          owner=dlx + format_version（缺失或未知 → 拒绝读取，不做“尽力解析”）
  blobs/<sha256>       内容寻址对象
  refs/                命名引用（GC 引用计数）
  trees/<repo>@<rev>   不可变 revision 的文件清单，永不失效
  no_exist/            负缓存（TTL 短于正缓存）
  quarantine/          校验失败对象隔离区
  state/               审计、manifest、单飞事件、评分
```

M5a 只读复用 HF hub cache / uv cache / pnpm store：只读句柄、不创建不删除，候选必须重新校验哈希后才复用（N01/R9）。

交付链接：`reflink > hardlink > copy`，仅同卷；任何降级都会发 `code=LINK_FALLBACK` 事件，禁止静默复制（N04/R8）。

## 事件流与退出码

JSON 事件（每行一个）固定 **9 个必选字段**：`ts task_id phase bytes_done bytes_total speed_bps source attempt code`；**4 个可选字段**：`eta_s chunk_index retry_in_ms fallback_from`。进度事件 1 秒节流，带 `code` 的事件永不被节流。

退出码：`0` 成功 / `2` 参数或配置错 / `3` 校验失败 / `4` 无可用源或出口被阻断 / `5` 权限拒绝 / `6` 磁盘不足。

## 权限边界

| 级别 | 例子 | 策略 |
| --- | --- | --- |
| L0 只读 | 读缓存、探测源、读其他软件缓存 | 直接执行 |
| L1 用户域写 | 写自有缓存、写项目 `.dlx.toml` | 默认允许并登记 manifest |
| L2 用户环境改 | 写 `~/.config/dlx/config.toml` | 需 `--yes`，写前备份，`dlx rollback` 可还原 |
| L3 拒绝项 | 改系统配置、DNS/hosts/防火墙、装根证书、提权、写其他软件缓存 | **不实现，无开关** |

镜像：默认关闭，只能绑 `127.0.0.1`（非回环直接拒绝启动），必须携带 token，上游 host 必须在 allowlist 内，**不实现 CONNECT**。

## 残余风险（必须知悉）

1. 第三方镜像可能滞后或篡改：靠哈希拒收兜底；**无法取得期望哈希的资源无法校验**，只能标 unverified 并默认拒绝入库（`--allow-unverified` 可交付但不缓存）。
2. 分片并发可能触发源站风控（429 / 临时封 IP）：靠门控与退避缓解，不能完全避免。
3. 企业内网镜像的使用需自行获得授权，工具不代为判断合规。
4. 模型权重受各自许可证约束，加速不改变许可义务。
5. **Windows / 跨卷场景硬链接不可用，磁盘占用可能翻倍**：这是设计取舍，不是 bug，但会通过 `LINK_FALLBACK` 事件显式告知。
6. 缓存目录被手工改动或部分删除：只能靠 `dlx cache verify` 发现，无法预防。

## 非目标

不做 VPN / 代理 / 隧道 / 流量伪装；不改 DNS、hosts、路由、防火墙；不做 TLS 中间人；不接管依赖解析；不做系统级包安装加速；不破解或绕过授权；不读取用户源码或提示词；不做后台常驻与开机自启；不替代任何包管理器。

## 测试

全部离线（本地 HTTP 服务器模拟分片、ETag、429、哈希不符）：

```powershell
python -m unittest discover -s tests -t .
```

覆盖点：分片门控与背压、断点续传跳过已完成分片、429 降并发、哈希不符退出 3 且只请求一次、`format_version` 缺失/未知拒绝、配置 5 层优先级与 `--origin`、strict/availability 降级语义、`pin` 压过评分、索引 ETag 10 分钟 TTL、跨进程单飞事件订阅、镜像非回环拒绝 / token / CONNECT 405、`config set` 备份与回滚。

## 与设计文档的已知差异

* 设计事实表要求"Go 单静态二进制"；本次按需求改为**纯 Python + 仅标准库**，以便本机直接运行。Go 版本保留在 `go-impl/`，行为与目录结构对齐。
* Python 的 `urllib` 不提供连接池复用，分片并发靠多连接；这不改变门控/并发/背压语义。
* reflink 仅在 Linux（`FICLONE`）尝试；Windows/macOS 按设计降级为 hardlink → copy，并显式发 `LINK_FALLBACK`。
* 遥测仅保留配置位，未实现采集（C04）。

## 许可证

[MIT](LICENSE) © 2026 hui-Elna

