# A-02 现场验收清单（指定 VPS／公网业务闭环）

> **本清单是现场验收模板，不是已完成结论。** 每一项都必须在明确的测试节点和业务入口上由操作者实际执行、记录并复核；源码回归、隔离客机和本地模拟 API 不能替代这里的公网现场证据。当前各项状态与主线待办汇总见 [开发路线图](../development-roadmap.md)，本清单负责逐项关闭条件与最小证据。
>
> **安全与恢复前提：** 只在可恢复的测试节点或经授权的测试窗口执行，不直接在承载生产业务的节点上做攻击探测、封禁试验或破坏性重启。开始前保存节点快照或控制台／恢复入口、确认可用的独立 SSH 来源和正常对照来源、备份配置与规则；测试结束后清理测试决策、临时规则、测试容器和测试账号，并保留失败轮次与原始证据。不要用管理员 SSH 来源、共享出口或上游中转做封禁测试。
>
> 证据分层以 [优化边界](../optimization-boundary.md) 第 3 节为准：服务/监听正常 → LAPI 认证 → 日志读取与解析增长 → 正常请求日志 IP 与 Bouncer IP 一致 → AppSec 计数增长 → 独立外部请求命中规则、返回阻断响应且未到达业务后端。低层证据不能替代高层证据，一个入口或站点的结果不能推广到其他入口、协议、地址族或站点。

## 背景与编号

本清单拆自 [2026-11-07 功能回归与阻断项](2026-11-07-functional-regression.md) 中的 A-02（第 44–45 行）及 [2026-11-07 真实内核与 Docker 链路验证](2026-11-07-kernel-docker-validation.md) 第 88 行的未放行范围。A-01（真实内核／容器链路验收条件不足）已由后者关闭；A-02 仍开放。

| 编号 | 验收项 | 当前状态 |
| --- | --- | --- |
| A-02-01 | 真实 VPS 软件包安装、重复安装与卸载 | 已关闭 |
| A-02-02 | 生产网站接入与重载 | 部分 |
| A-02-03 | 冷启动／重启恢复 | 已关闭 |
| A-02-04 | 公网 IPv4／IPv6 TCP／UDP 允许与阻断对照 | 部分 |
| A-02-05 | 真实访客 IP 与拦截证据关联 | 部分 |
| A-02-06 | Telegram 真实送达 | 部分 |
| A-02-07 | 官方 Console 注册同步（如适用） | 已关闭（不适用） |
| A-02-08 | 真实 LAPI 中心同步 | 部分 |
| A-02-09 | ARM64 默认启动（已知超时） | 未关闭（已知阻断） |
| A-02-10 | 1 小时／24 小时长时稳定性 | 未关闭 |
| A-02-11 | 网络／端口策略真实回滚 | 部分 |

“部分”表示仓库已有历史或隔离证据，但当前基线在指定 VPS／公网路径上仍未满足全部关闭条件；“未关闭”表示缺少关闭所需的现场证据。每项关闭时应新增一份带日期、提交版本、节点范围、命令与原始证据摘要的报告，并保留失败轮次，不改写历史报告正文。

---

## A-02-01 真实 VPS 软件包安装、重复安装与卸载

- **关闭条件**：在目标发行版／架构的真实 VPS 上，使用当前仓库版本完成首次安装、重复安装和卸载：首次安装后服务 active/enabled 且配置校验通过；重复安装不新增账号、不升级已有软件包、不无故重启核心或重复重载网站；卸载前按提示撤销网站接入，卸载后无受管软件包、服务、链和残留（备份、系统日志和软件源按文档保留）。
- **需要的最小证据**：节点发行版、内核、架构、内存与仓库提交版本；安装前后 `dpkg-query`／`rpm -q`、`systemctl status/is-enabled`、`crowdsec -t`、`cscli bouncers list` 输出；重复安装前后的服务 PID／启动时间和配置指纹对比；卸载后 `--check-clean` 与包查询结果；失败轮次的退出码和恢复结果。
- **对应命令／工具**：`sudo bash crowdbastion.sh --install-core`（网站）或 `--install-relay`（本地中转）／`--install-relay-bouncer`（远端执行）；重复执行同一安装入口；`--status`、`--status-details`、`--status-json`、`--check-logs`、`--runtime-status`、`--check-clean`；卸载使用 `--uninstall`（等同 `--deep-clean`／`--purge`），先按提示撤销 `--restore-real-ip`／`--restore-host-real-ip`、`--disable-appsec`、`--remove-web-bouncer`；隔离预演可用 `tests/verify_vps_systemd.py`、`tests/verify_vps_rpm_arm.py`、`tests/prepare_vps_deb.py`、`tests/prepare_vps_rpm_arm.py`、`tests/verify_vps_matrix.py`（分支夹具，不等于真实发行版）。回归入口：`python3 tests/run_tests.py --tier quick`、`python3 tests/run_tests.py --tier archive`。
- **不可替代的低层证据**：真实包管理器事务与 systemd 启动结果（第 1 层）；真实 LAPI 认证与决策同步（第 2 层及后续）。模拟包管理器和分支夹具不能替代真实 apt/rpm、真实 systemd 和真实节点重启后的服务状态；卸载后的残留检查必须来自目标节点本身。
- **当前状态**：已关闭（2026-12-28 关闭，证据见 [2026-12-28 vps216 现场验收](2026-12-28-vps216-field-acceptance.md)）。历史 QEMU 客机已有 Debian 12／13、Ubuntu、RPM 系列和 ARM64 的首次／重复安装与部分移除／迁移保护证据（见 [2026-10-12 兼容性矩阵](2026-10-12-vps-compatibility.md)、[安装失败定位](2026-10-12-core-install-diagnosis.md)、[ARM64 后续诊断](2026-10-12-arm64-followup.md)）；当前基线在指定真实 VPS 的首次安装、重复安装与完整卸载未关闭，且 [2026-11-07 真实内核与 Docker 链路验证](2026-11-07-kernel-docker-validation.md) 明确保留“生产软件包安装”。2026-12-28 已在真实 Debian 12 x86_64 测试 VPS 完成首次安装、重复安装（不新增账号、不升级包、不重启核心）与完整卸载并满足关闭条件。

## A-02-02 生产网站接入与重载

- **关闭条件**：在真实 VPS 的生产网站运行实例（1Panel OpenResty、科技lion LDNMP、NPM 或宿主机 Nginx/OpenResty，按实际布局）上完成当前版本的接入、重复接入、配置校验和重载：原 WAF／日志钩子保留，master 接受重载且新 worker 稳定；接入失败或重载失败时按文档恢复原配置并重新加载；不把“配置文件已写入”当作网站已生效。
- **需要的最小证据**：网站运行位置与实例、`nginx -t`／配置校验结果、重载前后的配置哈希和 master／worker PID 与启动时间、可读取的 master 重载日志证据、接入前后站点正常页面响应；若发生回滚，记录失败退出码、恢复后的配置哈希和重载结果；同一实例多域名的实际影响范围。
- **对应命令／工具**：`--install-appsec`、`--install-web-bouncer`、`--appsec-status`、`--verify-appsec`、`--appsec-policy`、`--disable-appsec`、`--remove-web-bouncer`、`--check-logs`、`--repair-logs`、`--status-details`；`--configure-docker-endpoints`（仅 Docker bridge 私有端点，登记不创建转发）；隔离验证可用 `tests/verify_web.py`、`tests/verify_adapters.py`、`tests/verify_real_ip.py`，回归入口 `python3 tests/run_tests.py --tier integration --require-no-skips`、`python3 tests/run_tests.py --module test_web_install --module test_nginx_reload`。
- **不可替代的低层证据**：真实 Web 服务的重载日志与 worker 稳定性（第 1 层）；正常请求日志 IP 与 Bouncer 实际 IP 一致（第 4 层）；AppSec 计数增长（第 5 层）；独立外部请求被阻断且未到达业务后端（第 6 层）。隔离 OpenResty／适配器夹具不能替代目标生产网站的原 WAF、持久化挂载和真实重载。
- **当前状态**：部分。历史隔离真实 OpenResty／Lua／NPM 适配器和部分生产站点检查已记录（见 [2026-11-01 使用体验](2026-11-01-user-experience.md)、[2026-10-30 VPS 修复与复审](2026-10-30-vps1-cycle-repair.md) 等）；当前基线在指定真实 VPS 上的生产网站接入、重载与失败回滚未关闭，[2026-11-07 真实内核与 Docker 链路验证](2026-11-07-kernel-docker-validation.md) 明确保留“生产网站重载”。

## A-02-03 冷启动／重启恢复

- **关闭条件**：在测试节点实际重启（优先完整冷启动）后，CrowdSec 核心、Firewall Bouncer 及适用网站组件在截止时间内恢复为 active/enabled；LAPI 认证正常；已有效的测试决策在内核集合中重新出现，删除决策后集合与业务恢复；不依赖手工补启，不把重启前的 active 或瞬时 active 当作恢复完成。
- **需要的最小证据**：重启前后时间、节点 uptime／启动 ID、服务 `ActiveState`／`SubState`／`NRestarts`／`Result` 与 journal 摘要；`crowdsec -t`、`cscli decisions list`、内核集合／规则计数；重启后正常来源可达、被封测试来源的新连接失败、解封后恢复；任何 OOM、超时或失败服务日志。
- **对应命令／工具**：重启后在节点执行 `sudo bash crowdbastion.sh --status`、`--status-details`、`--status-json`、`--relay-status-details`、`--relay-path`、`--verify-relay`／`--verify-relay-lifecycle`（真实外部对照由操作者确认）、`--relay-acceptance`；防火墙启动检查与修复用 `--firewall-check`、`--firewall-maintenance`、`--repair-existing`；隔离客机预演可用 `tests/verify_vps_systemd.py`、`tests/verify_vps_rpm_arm.py`（含三次重启断言）。回归入口：`python3 tests/run_tests.py --tier quick`、`python3 tests/run_tests.py --module test_firewall_startup`。
- **不可替代的低层证据**：真实 systemd 冷启动后的服务状态和实际决策入核（第 1、2 层）；重启后的正常对照与封禁来源外部新连接对照（第 6 层）。QEMU 客机通过只证明该版本、镜像和配置；ARM64 默认启动另见 A-02-09。
- **当前状态**：已关闭（2026-12-28 关闭，证据见 [2026-12-28 vps216 现场验收](2026-12-28-vps216-field-acceptance.md)）。历史 QEMU 客机空白本地核心的三次重启及决策增删同步有通过记录（Debian 12 1 GiB、CentOS Stream 9 1 GiB，见 [2026-10-12 修复进度](2026-10-12-vps-repair-progress.md)、[Hub 快照内存修复](2026-10-12-hub-blob-memory-repair.md)）；指定真实 VPS 的冷启动恢复未关闭。2026-12-28 已在真实测试 VPS 执行完整重启，验证核心与 Firewall Bouncer 自动恢复、有效决策保留入核与删除后清理。

## A-02-04 公网 IPv4／IPv6 TCP／UDP 允许与阻断对照

- **关闭条件**：在目标公网入口上，分别对实际启用的 IPv4／IPv6 与 TCP／UDP 路径，用两个独立来源（测试来源与正常对照来源，且不同于管理员 SSH 来源）完成：封禁前正常可达；短时测试决策同步入核后测试来源新连接被阻断、正常来源仍可达；续封越过原期限后仍阻断；精确删除与自然到期后双方恢复；分别覆盖 INPUT 与适用 FORWARD／Docker 路径。
- **需要的最小证据**：入口 IP／端口、协议、地址族与声明路径；两侧来源（脱敏记录）；决策命令与原因、决策 ID／有效期、同步前后集合与规则计数、内核规则／集合快照；外部客户端连接结果（UDP 需取得应用响应，单纯发送成功或超时不算正常）；阻断响应或连接失败、正常对照可达及恢复结果；测试决策清理记录。
- **对应命令／工具**：`--relay-path`（菜单 `4 → 4 → 3 → 2`）、`--verify-relay`（菜单 `4 → 4 → 3 → 3`）、`--verify-relay-lifecycle`（菜单 `4 → 4 → 3 → 4`）、`--relay-acceptance`、`--relay-status`／`--relay-status-details`、`--status-details`、`--firewall-check`；隔离真实内核预演可用 `tests/verify_relay_network.py`、`tests/verify_relay_iptables.py`、`tests/verify_docker_network.py`（均要求隔离命名空间，结果不等于公网验收）；回归入口 `python3 tests/run_tests.py --module test_relay_verification --module test_relay_lifecycle --module test_relay_paths`。
- **不可替代的低层证据**：独立外部请求命中规则、得到阻断响应且未到达业务后端（第 6 层）；规则计数增长与集合成员是辅助证据，不能替代外部对照。隔离客机和本地命名空间通过不能替代公网线路、云安全组／上游策略和真实入口。
- **当前状态**：部分。隔离 QEMU 客机已完成真实 nftables／iptables 各 12 项、Docker 相关 8 项及续封／自然到期复验（见 [2026-11-07 真实内核与 Docker 链路验证](2026-11-07-kernel-docker-validation.md)）；历史现场仅记录过受控 INPUT 路径的短时封禁案例（见 [2026-10-19 Bouncer 实际执行验证](2026-10-19-bouncer-enforcement.md)），当前基线在指定公网入口的完整双栈 TCP／UDP 允许与阻断对照未关闭。

## A-02-05 真实访客 IP 与拦截证据关联

- **关闭条件**：对目标站点和真实代理链路（直连、CDN、反向代理或多层容器），确认访问日志中的访客 IP、Web Bouncer 实际使用的 IP 与真实外部访客一致；随后用独立测试来源发起受控请求，关联到具体规则／决策、访问日志和 Bouncer 实际拦截证据，证明被阻断请求未到达业务后端。管理员 AllowList 的旁路影响需明确记录。
- **需要的最小证据**：站点与代理链路声明、可信来源／Header 配置与实际加载配置哈希；正常请求的唯一标记、访问日志行、连接对端、传给 Bouncer 的 IP；`--verify-real-ip`／`--verify-host-real-ip` 生成的 24 小时绑定记录；受控请求的告警／规则、阻断响应、后端未收到请求的证据；真实访客的公开来源与脱敏样本。
- **对应命令／工具**：`--diagnose-real-ip`、`--repair-real-ip`、`--verify-real-ip`、`--restore-real-ip`（Docker）；`--diagnose-host-real-ip`、`--repair-host-real-ip`、`--verify-host-real-ip`、`--restore-host-real-ip`（宿主机）；`--appsec-status`、`--verify-appsec`、`--admin-allowlist`；真实拒绝回执与查询卡说明见 [Telegram 查询卡片与实际拦截证据](../2026-10-13-telegram-query-cards.md)；隔离验证 `tests/verify_real_ip.py`，回归 `python3 tests/run_tests.py --module test_real_ip --module test_real_ip_workflows --module test_appsec_verification`。
- **不可替代的低层证据**：正常请求日志 IP 与 Bouncer IP 一致（第 4 层）、AppSec 计数增长（第 5 层）、独立外部请求被阻断且未到后端（第 6 层）。健康检查、页面 200、规则存在或累计计数都不能替代这些关联证据；本机 loopback 或绕回请求不能代替真实访客。
- **当前状态**：部分。历史有本机 1Panel 站点正常请求日志／Bouncer IP 关联、隔离真实 OpenResty 请求验证及部分 VPS 真实 IP 核验（见 [2026-11-01 VPS 64 修复](2026-11-01-vps64-repair.md)、[2026-10-30 VPS 修复](2026-10-30-vps1-cycle-repair.md) 等）；当前基线在指定真实 VPS／CDN／反代路径上的真实访客 IP 与独立拦截证据闭环未关闭，[2026-11-07 真实内核与 Docker 链路验证](2026-11-07-kernel-docker-validation.md) 明确保留“真实访客 IP／CDN”。

## A-02-06 Telegram 真实送达

- **关闭条件**：在已配置真实 Telegram Bot 的测试节点上，当前基线版本完成：`--telegram-test` 经官方插件生成消息并由 Telegram API 返回 `ok` 回执；真实告警（或明确触发的事件）经官方通知通道送达真实用户；交互机器人的按钮／命令（如 `/status`、执行核验刷新）得到真实用户确认；分级降噪启用时，普通汇总与紧急提醒的队列、去重、重启恢复和送达可核对。
- **需要的最小证据**：配置指纹与脱敏配置；`--telegram-test` 退出码、HTTP 响应和 Telegram JSON 回执；用户端实际收到消息的时间、类型和内容摘要（不公开 Token、Chat ID 和完整私有卡片）；交互回调确认；通知服务／机器人进程状态与重启记录；失败轮次保留。
- **对应命令／工具**：`--telegram`（菜单 `4 → 5 → 3`）、`--telegram-test`、`--telegram-smart`、`--telegram-smart-status`、`--telegram-smart-disable`、`--custom-bot`（菜单 `5` 保留配置更新／代码检查）、`--status-details`；隔离验证 `tests/verify_engine.py`、`tests/verify_telegram_batch.py`、`tests/verify_custom_bot.py`，回归 `python3 tests/run_tests.py --module test_telegram --module test_notify --module test_notify_integration`。
- **不可替代的低层证据**：真实 Telegram API 接受与真实用户收件确认。本地模拟 API、loopback 接收器、插件渲染通过或 `cscli` 退出码 0 只能证明流程或 API 接受，不能替代真实送达与交互确认。
- **当前状态**：部分。历史现场已有真实 API `sendMessage`／`editMessageText` 和重启限流复核记录（见 [2026-10-20 Telegram 更新与真实 API 验收](2026-10-20-telegram-live-upgrade.md)、[2026-10-21 重启限流等待复核](2026-10-21-telegram-restart-backoff-verification.md)），但当时管理员对按钮刷新和 `/status` 的交互确认尚未收到；当前基线版本的完整真实送达与交互未关闭。

## A-02-07 官方 Console 注册同步（如适用）

- **关闭条件**：若节点需要官方 CrowdSec Console，使用当前版本在节点执行注册并完成 Console 端接受；`cscli console status` 显示已登记／同步状态符合预期，控制台可见实例及决策／告警同步；重新注册、错误 enrollment key 和离线实例处理不破坏现有身份与配置。若明确决定不使用 Console，在验收记录中标记“不适用”并写明原因与适用边界，不默认记为通过。
- **需要的最小证据**：节点注册前身份与配置哈希；`cscli console enroll` 输出与退出码、`systemctl status crowdsec`、`cscli console status`；Console 控制台接受后的实例状态；错误 key 或已注册实例的拒绝结果；凭据不回显。
- **对应命令／工具**：菜单 `4 → 5 → 2`（`bind_crowdsec_console`，内部调用 `cscli console enroll` 并提示运行 `sudo cscli console status`）；`--status-details`、`--check-clean`；卸载时提示在控制台移除离线实例。当前版本没有独立 Console 命令行参数；本地测试只覆盖注册流程和错误传播，不能替代 Console 接受。
- **不可替代的低层证据**：官方 Console 服务端接受结果与节点 `cscli console status` 的一致状态。本地模拟、注册请求返回 0 或配置写入成功都不等于 Console 已接受或决策管理已启用。
- **当前状态**：已关闭（不适用）（2026-12-28 关闭，依据见 [2026-12-28 vps216 现场验收](2026-12-28-vps216-field-acceptance.md)）。用户确认测试节点不使用官方 Console，按验收清单“明确决定不使用 Console”记为“不适用”并关闭；原因：测试专用节点，无 Console 管理用途，Console 注册同步能力不适用于该节点。历史只读检查见到 Console 未登记提示（见 [2026-11-02 VPS 216 只读复查](2026-11-02-vps216-readonly.md)），未发现真实 Console 接受注册与同步的验收记录；本项按“不适用”关闭，不默认记为通过。

## A-02-08 真实 LAPI 中心同步

- **关闭条件**：在真实中心与真实节点（不同主机／网络）之间，使用独立 Bouncer 账号和可信通信路径完成接入；中心创建、续封、删除决策后，节点内核集合与规则按预期同步；中心断连期间既有决策按本地到期规则处理、恢复后重新同步；节点与中心重启后仍保持认证与同步；不把本地模拟 API 或单机命名空间实验当作真实中心同步。
- **需要的最小证据**：中心与节点版本、配置哈希（脱敏）；中心 `cscli bouncers list`、`cscli decisions list` 与节点内核集合／规则计数；节点 Bouncer 的认证与 last_pull／日志；断连、恢复和重启的时间线与结果；密钥轮换后旧账号撤销结果；错误密钥拒绝记录。
- **对应命令／工具**：节点 `--install-relay-bouncer`、`--configure-relay-bouncer`、`--relay-bouncer-status`、`--remove-relay-bouncer`、`--relay-status-details`、`--relay-path`、`--verify-relay`、`--verify-relay-lifecycle`、`--relay-acceptance`；中心侧按 [中心运维说明](../remote-bouncer-operations.md) 使用 `cscli bouncers list`、`cscli decisions list`；隔离真实官方 LAPI 实验 `tests/verify_remote_bouncer.py`（仅证明隔离环境，不关闭本项）；回归 `python3 tests/run_tests.py --module test_remote_bouncer --module test_remote_bouncer_lab`。
- **不可替代的低层证据**：真实中心 LAPI 的认证、决策流与真实节点内核执行（第 2 层及第 6 层）；节点 Bouncer 自主同步与业务新连接对照。隔离实验中的合成决策或本地命名空间不能替代跨主机真实中心同步。
- **当前状态**：部分。隔离 QEMU 客机中真实官方 LAPI 与 Bouncer 的远端矩阵、断连、过期、重启和错误密钥已有通过记录（见 [2026-10-12 远端 LAPI 与 Bouncer-only 实际验收](2026-10-12-remote-bouncer-validation.md)）；当前基线在指定真实 VPS 中心与节点之间的真实 LAPI 同步未关闭，[2026-11-07 真实内核与 Docker 链路验证](2026-11-07-kernel-docker-validation.md) 明确保留“真实 LAPI 中心同步”。

## A-02-09 ARM64 默认启动（已知超时）

- **关闭条件**：在原生 ARM64 测试环境（真实 ARM64 主机或可确认的等价环境）使用当前默认安装与默认 systemd 配置完成重启自启验证：核心启动前检查在默认 `TimeoutStartSec` 内完成，核心与 Bouncer active/enabled，LAPI 认证和实际决策增删同步通过。若仍保留 90 秒默认预算，需记录真实硬件上的启动耗时与余量；诊断性的 `TimeoutStartSec=300` drop-in 对照不能算作默认配置通过。若无法取得 ARM64 环境，保持未关闭并明确阻断，不修改默认超时来掩盖。
- **需要的最小证据**：架构、内核、镜像或硬件型号、CPU／内存；实际 unit 的 `TimeoutStartUSec` 与是否修改默认；重启后 journal 中的启动前检查耗时与结果、服务状态和重启计数；实际决策添加／删除同步；失败轮次和恢复操作。
- **对应命令／工具**：`--status-details`、`--status-json`、`--firewall-check`、`--relay-bouncer-status`、`--relay-status-details`；ARM64 客机运行器 `tests/verify_vps_rpm_arm.py --distro ... --scope ...`（配合 `tests/prepare_vps_rpm_arm.py --arm` 等参数；参数以脚本 `--help` 为准），历史记录见 [2026-10-12 ARM64 后续诊断](2026-10-12-arm64-followup.md)；回归 `python3 tests/run_tests.py --module test_vps_rpm_arm --module test_vps_systemd`。
- **不可替代的低层证据**：真实 ARM64 上默认 unit 的启动完成与服务状态（第 1 层）、LAPI 认证（第 2 层）和实际决策同步（第 6 层前的执行证据）。TCG 慢启动、诊断 drop-in 对照或 amd64 结果不能替代原生 ARM64 默认启动结论。
- **当前状态**：未关闭（已知阻断）。历史真实 ARM64 QEMU TCG 客机中默认 90 秒启动前检查超时，Bouncer 随后连接被拒绝；`TimeoutStartSec=300` 诊断对照通过但未改生产默认超时，且对照后未再次重启（见 [2026-10-12 ARM64 后续诊断](2026-10-12-arm64-followup.md)、[2026-10-12 修复进度](2026-10-12-vps-repair-progress.md)）。

## A-02-10 1 小时／24 小时长时稳定性

- **关闭条件**：在可丢弃的测试节点上，用当前基线版本分别执行独立的 1 小时和 24 小时连续轮次（各自重新安装、重复安装和三次重启，失败计时不得拼接）；轮次期间四条 loopback 转发路径（gost TCP／UDP、realm TCP／UDP）持续正常，每小时决策增删同步成功，内存和 RSS 趋势稳定、无内核 OOM，最终观察和 QEMU／进程退出证据完整。120 秒短测通过不授予长测资格。
- **需要的最小证据**：每轮固定源码、seed 和观察器摘要；清单中的时长、模式、端点；逐小时同步记录、逐分钟采样、最低 MemAvailable、峰值 RSS、OOM 记录；最终观察与退出码；完整串口／日志及失败轮次。中断的轮次保留为失败／未完成，不能拼接或补算。
- **对应命令／工具**：`tests/relay_soak_guest.py`（只读观察器与有界决策探针）、`tests/vps_soak_stage.py`、`tests/prepare_vps_rpm_arm.py --core-only --soak-duration 120|3600|86400 --gost ... --realm ...`、`tests/verify_vps_rpm_arm.py`、`tests/benchmark_relay.py`（短基准，不替代长测）；说明见 [中转性能测量](../relay-benchmark.md)；回归 `python3 tests/run_tests.py --module test_relay_soak --module test_vps_rpm_arm --module test_vps_systemd`。
- **不可替代的低层证据**：真实内核、真实服务与持续流量下的资源、OOM、同步和恢复记录（第 1、2 层及执行层）；短测、模拟时钟或单元测试不能替代连续 1 小时／24 小时真实运行证据。
- **当前状态**：未关闭。历史 512 MiB 120 秒短测通过（soak-v5），但 1 小时轮次缺少最终报告、负载完成标记和 QEMU 退出证据，24 小时无执行证据；两者均保持未完成／未通过验收（见 [2026-10-12 修复进度](2026-10-12-vps-repair-progress.md)、[2026-10-12 Hub 快照内存修复](2026-10-12-hub-blob-memory-repair.md)）。

## A-02-11 网络／端口策略真实回滚

- **关闭条件**：在测试节点实际应用网络 TCP 默认值事务和／或端口策略事务，分别验证：暂存后 15 分钟定时回退真实触发并恢复原配置／运行值；手工 `rollback` 可恢复未提交变更；提交后定时器取消且配置持久；外部漂移被保留并明确报告；回滚过程中 SSH 管理连接不中断，业务外部客户端允许／阻断结果符合预期并恢复；不把本地规则构造、单元测试或隔离命名空间回放当作真实回滚演练。
- **需要的最小证据**：私有 JSON 配置、事务 ID 与 manifest／journal 摘要；apply 前后运行值、文件哈希、systemd unit／timer 状态；定时回滚或手工回滚的时间线、退出码和恢复后的规则／值；外部客户端对照；外部漂移场景；SSH 连接与业务恢复记录；失败与重试记录。
- **对应命令／工具**：`--network-status`、`--network-plan`、`--network-apply`、`--network-verify`、`--network-commit`、`--network-rollback`（菜单 `4 → 4 → 7`）；`--port-policy-status`、`--port-policy-plan`、`--port-policy-apply`、`--port-policy-verify`、`--port-policy-commit`、`--port-policy-rollback`（菜单 `4 → 4 → 8`）；直接 Python 入口 `python3 lib/crowdbastion_network.py status|plan|apply|verify|commit|rollback`、`python3 lib/crowdbastion_port_policy.py plan|apply|status|verify|commit|rollback|reapply`、`python3 lib/crowdbastion_change.py rollback --root ROOT --id ID`；防火墙后端迁移回退使用 `--firewall-maintenance`（菜单 `4 → 4 → 5 → 5`）或 `sudo python3 /var/lib/crowdbastion/firewall-migration/crowdsec_firewall_migrate.py rollback`；说明见 [网络配置](../network-configuration.md)、[端口策略](../port-policy.md)、[防火墙维护](../firewall-maintenance.md)；回归 `python3 tests/run_tests.py --module test_network --module test_network_cli --module test_port_policy --module test_port_policy_cli --module test_change_transactions`。
- **不可替代的低层证据**：真实内核规则／运行值、真实 systemd 定时器回退、真实外部客户端允许／阻断对照（第 1 层与第 6 层）以及回滚后业务和 SSH 可用性。本地命名空间、夹具或规则构造通过不能替代生产式事务的真实定时回滚和外部流量验收。
- **当前状态**：部分。规则构造、事务、漂移保护、15 分钟回退定时器和隔离网络命名空间回放已有回归及部分现场应用／提交记录（如 [2026-11-03 VPS 216 TCP 复审](2026-11-03-vps216-tcp-review.md) 明确未执行生产回退演练）；当前基线在真实测试节点的网络／端口策略完整事务与定时回滚未关闭，[2026-11-07 真实内核与 Docker 链路验证](2026-11-07-kernel-docker-validation.md) 明确保留“网络／端口策略完整事务及定时回滚”。2026-12-28 已在 vps216 补做 15 分钟定时自动回退与手工回退实证（端口策略 + 网络 TCP 各一组，含运行值 45→60→45 与 60 恢复、外部 IPv4 来源 NAT-22 对 19001 的阻断／恢复及 19002 对照、SSH 全程可用；详见 [2026-12-28 vps216 现场验收](2026-12-28-vps216-field-acceptance.md) 第 4.1 节）；仍缺外部漂移演练，且未做 IPv6／独立多来源对照与 SSH 连续性专项记录，故仍记部分未关闭。

---

## 保留边界与失败记录

- 本清单关闭不自动扩展为以下范围：生产 Docker 自动恢复、Docker overlay 存储驱动、已有长连接被中断、真实 CDN 全路径、日志攻击检测覆盖、公网吞吐与实际攻击负载、跨发行版全部版本、所有 VPS 厂商／线路、LXC/OpenVZ 权限限制。以上仍按各自入口和证据单独验收。
- 失败轮次必须保留：记录日期、提交版本、节点范围、执行命令、退出码、关键日志、是否恢复现场以及后续对照结果；不得用重跑覆盖、删除或改写历史报告。修复后重新验收应新增报告并在索引中注明与旧报告的关系。
- 本清单只定义现场验收条件，不修改产品代码、历史报告正文或既有证据哈希；相关命令、参数与菜单路径以当前仓库 `crowdbastion.sh --help` 和各专项脚本 `--help` 为准。
