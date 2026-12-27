# 更新日志

本文件记录 CrowdBastion 的版本基线及重要变化，格式参考 Keep a Changelog。当前版本号见根目录 `VERSION`。

> 说明：`[0.1.0]` 条目保留 2026-12-19 发布时的历史记录原文；2026-12-27 文档整理后的主线计划、待办与阻断项见 [开发路线图](docs/development-roadmap.md)。

## [0.1.1] - 2026-12-27

工程化、测试与文档维护版本，无新增功能，产品行为与 `0.1.0` 保持一致。

### Added

- 本地验证辅助脚本 `tools/verify-change.sh`（静态检查 + 按基线对比回归），与测试运行器可选的按模块 `--jobs` 并行执行。
- 固定版本专项依赖清单与准备脚本，CI `full` 门禁在准备完成的固定资源上运行（含 Lua Nginx 运行时 9 个 Debian 包）。
- 开发路线图 [docs/development-roadmap.md](docs/development-roadmap.md)，顶层旧审计报告归档至 `docs/audit/` 并补全索引。

### Changed

- CI 静态检查改为 ShellCheck 默认严重级（info 及以上）。
- 继续 `core` 非 root 分层，安装／卸载、防火墙、AppSec、WebUI、Hub 维护、Telegram 等大段逻辑迁至 `lib/` 子模块，行为与对外入口保持不变。
- 文档链接检查器支持内部锚点（含 Setext 标题与 HTML 标签剥离）。

### Fixed

- 凭据经标准输入传递，不再出现在命令行参数中。
- 健康摘要保留防火墙续封三态；维护副本的 `network-status` 入口恢复可用；移除 `lib` 中写死的宿主兜底路径。
- 修复测试与校验脚本的多处问题：验证脚本基线对比与并行报告、debs 成员校验、Nginx 快照计时在慢速 CI 下的稳定性。

## [0.1.0] - 2026-12-19

首个版本基线。产品代码与 [2026-11-07 基线](docs/audit/2026-11-07-kernel-docker-validation.md)（提交 `4bb7d7e`，完整回归 1,846 项严格零跳过通过）保持一致；在此之上合入工程化与文档改动：CI 静态／快速／夜间完整门禁与文档相对链接检查、`core` 非 root 回归分层及测试运行器支持、A-02 现场验收清单与审计索引补全、`crowdsec_bot.py` 行为保持拆分（卡片格式化与菜单元数据移至独立模块）。

### 历史节点

- 2026-10-10：初始导入 CrowdSec 管理脚本与 README，完成第一轮官方配置核查（[验证记录](docs/verification.md)，此时尚无独立审计报告）。
- 2026-10-12：VPS 兼容性矩阵、低配模拟与隔离客机中的中转／远端 Bouncer 验收（[远端 Bouncer 验证](docs/audit/2026-10-12-remote-bouncer-validation.md)、[兼容性矩阵](docs/audit/2026-10-12-vps-compatibility.md)）。
- 2026-10-13：V2bX 诊断与仅观察告警落地，自定义 Telegram 机器人修复与接入（[V2bX 常驻仅观察告警闭环](docs/audit/2026-10-13-v2bx-observation-alerts.md)、[自定义 TG 机器人](docs/2026-10-13-custom-telegram-bot.md)）。
- 2026-10-19／20：多台 VPS 问题回流加固与仓库整合，默认使用 iptables/ipset、故障策略改为 deny、修复 Nginx worker 重生误报（[多台 VPS 问题回流加固](docs/audit/2026-10-19-vps-script-hardening.md)、[仓库整合验收](docs/audit/2026-10-20-repository-consolidation.md)）。
- 2026-11-04：智能首页与任务流程（目标设置、单步推荐、暂缓续办）及循环复审（[交付记录](docs/audit/2026-11-04-intelligent-user-flow.md)、[循环复审](docs/audit/2026-11-04-intelligent-flow-review.md)）。
- 2026-11-07：功能回归、验收阻断清单与真实内核／Docker 链路验证，1,846 项严格零跳过通过（[功能回归](docs/audit/2026-11-07-functional-regression.md)、[真实内核与 Docker 链路验证](docs/audit/2026-11-07-kernel-docker-validation.md)）。

### Added

- 一键安装与日常维护：CrowDsec 核心、Firewall Bouncer、AppSec／Web Bouncer、WebUI、Hub 规则更新与备份恢复。
- 智能首页与任务流程：先只读识别现有部署，再按防护目标推荐当前一步，支持暂缓、待办恢复与退出续办。
- 网站防护：AppSec 与 Web Bouncer 接入（1Panel、LDNMP、NPM、宿主机 Nginx/OpenResty）、真实 IP 核验与日志排查。
- 中转与远端执行节点：gost／realm／socat／Nginx Stream／NAT 中转检测，Bouncer-only 执行中心决策。
- V2bX 落地节点：配置与日志诊断、持久观察与仅观察告警（不自动封禁）。
- Telegram：自定义交互机器人（卡片导航、取证、执行证据）与分级降噪通知。
- 防火墙维护与迁移、可选 TCP 配置、入口端口策略及暂存回滚事务。
- 工程化：GitHub Actions 门禁（static／quick／nightly full）、文档相对链接检查器 `tools/check-doc-links.py`、`core` 非 root 回归分层、`VERSION` 与 `CHANGELOG.md`。
- 文档：A-02 现场验收清单 `docs/audit/acceptance-checklist.md` 与完整的验收索引。

### Changed

- 项目更名 `crowdsec-1key` → `CrowdBastion`，保留旧入口兼容链接与服务标识，见 [更名与升级](docs/project-rename.md)。
- README 重组为入口页，详细内容拆分至 `docs/` 指南。
- 原始审计证据、日志与工作计划仅本地保留，不随仓库分发，见 [仓库发布范围](docs/repository-layout.md)。
- `lib/crowdsec_bot.py` 拆出 `lib/crowdsec_bot_cards.py` 与 `lib/crowdsec_bot_menu.py`，对外符号与行为保持不变。
- `tests/run_tests.py` 新增 `core` 分层（29 个模块、487 项，不依赖 root）；CI 的固定资源路径支持环境变量覆盖。

### Fixed

- 防火墙续封缺口：新装默认使用 iptables/ipset 后端，安装与配置修复前拒绝已知存在续封缺陷的 0.0.36／0.0.38 nftables 后端。
- 托管 Web Bouncer 的 AppSec／LAPI 故障策略由 `passthrough` 改为 `deny`。
- Nginx worker 自动重生被误报为策略重载成功的重载证据问题。
- 自定义 Telegram 机器人取证使用无效 `--no-metrics` 参数及空输出误判的问题。
- Hub 快照内存占用：format 3 分块存储，支持大快照与低配环境。
- 健康检查结论、配置回滚与中断恢复、执行证据核对的多轮修正（各轮记录见 [验收索引](docs/audit/README.md)）。

### Known limitations

- A-02「当前版本的现场业务闭环未验收」仍开放：真实 VPS 安装／卸载、生产网站重载、冷启动、公网 IPv4／IPv6 TCP／UDP 允许与阻断对照、真实访客 IP 关联、Telegram 真实送达等需按 [A-02 现场验收清单](docs/audit/acceptance-checklist.md) 在指定节点完成。
- ARM64 默认启动存在已知超时阻断（A-02-09）：默认 90 秒启动前检查超时，未修改默认超时。
- 1 小时／24 小时长时稳定性轮次尚未完成（A-02-10），仅有 120 秒短测通过记录。
- V2bX 规则仅观察、未在生产部署，不自动封禁或限速；QUIC 认证事件依赖固定版本实验补丁。
- 源码回归与隔离客机实验不等于公网吞吐或生产放行；CI 夜间完整回归在固定官方资源可复现前保持观察状态（`continue-on-error`）。
