# 上游版本兼容矩阵（只读）

本表汇总 CrowdBastion 当前仓库固定或已知验证过的上游组件版本及仓库内证据位置，仅作只读参考。**不自动升级**；上游发布新版本后，是否兼容、固定值（URL、SHA256、版本前缀、缺陷判断）是否变化需人工核实，再同步更新本表与对应代码／清单。

| 组件 | 当前固定／已知版本 | 仓库内证据位置 | 说明 |
| --- | --- | --- | --- |
| CrowdSec | 1.8.1 | `tests/specialist-deps.json`（`crowdsec-release`，SHA256 来源 `docs/audit/2026-11-04-specialist-dependency-validation.md:19`）；`tests/README.md` 专项资源表；`tests/verify_*.py` 用法示例（如 `verify_engine.py`、`verify_web.py`、`verify_relay.py`） | 测试只读取 config、`cscli` 与 `notification-http`，不运行厂商安装脚本 |
| CrowdSec Firewall Bouncer | 0.0.36（Docker／真实内核验收使用）；0.0.38 同列存在已知 nftables 续封缺陷 | `lib/crowdsec_firewall.py:65-71`（`('0.0.36', '0.0.38')` 判定）；`tests/test_firewall_startup.py`、`tests/test_vps_hardening.py`；`docs/audit/2026-11-07-kernel-docker-validation.md:14` | 0.0.36 与 0.0.38 的 nftables 后端内核集合条目可能先于有效决策到期，检查结果返 `fault` 并提示迁移 iptables/ipset；其他版本续封修复状态保持 `unknown`，需实测 |
| OpenResty | 1.25.3.2（Debian 包 `1.25.3.2-2~bookworm1`） | `tests/verify_web.py:36`（含 SHA256）、`:95` 版本断言；`tests/specialist-deps.json`（`openresty`）；`tests/README.md` 专项资源表 | 仅离线缓存或 `dpkg-deb -x` 隔离解包，不安装到宿主 |
| CrowdSec OpenResty (Lua) Bouncer | 1.2.3 | `lib/crowdsec_web.py:13`（`BOUNCER_SHA`）、`:175` 版本字符串 `crowdsec-openresty-bouncer/v1.2.3`、`:307` 归档前缀、`:329` 失败拒绝行为说明；`lib/native_web_bouncer.sh:141` 下载地址；`tests/specialist-deps.json`（`openresty-bouncer`） | 生产安装前校验固定 SHA256；归档不随仓库分发 |
| lua-resty-http | 0.17.1 | `lib/crowdsec_web.py:14`（`HTTP_SHA`）、`:308` 归档前缀；`lib/native_web_bouncer.sh:143` 下载地址；`tests/specialist-deps.json`（`lua-resty-http`） | 与 Bouncer 同一安装流程内校验固定 SHA256 |
| gost | 3.3.3（linux amd64） | `tests/specialist-deps.json`（`gost`，SHA256 来源 `docs/audit/2026-11-04-specialist-dependency-validation.md:20`）；`docs/audit/2026-11-07-kernel-docker-validation.md:14`；`tests/verify_relay_network.py`、`tests/verify_relay_iptables.py`、`tests/verify_remote_bouncer.py` 版本采集 | 仅用于隔离中转／远端数据面验证与 UDP 转发基准，不代替公网或内核封禁验收 |
| realm | 2.9.6 | `docs/audit/2026-11-07-kernel-docker-validation.md:14`；`tests/verify_relay_network.py:197`、`tests/verify_relay_iptables.py:63`、`tests/verify_remote_bouncer.py:175` 以 `--version` 采集实际版本 | 仅用于隔离中转／远端数据面验证，仓库不固定二进制下载 |
| Nginx / Lua（发行版运行时） | Nginx 1.22.1-9+deb12u10 + libnginx-mod-http-lua 1:0.10.23-1+deb12u1 等 9 个 Debian 12 amd64 包 | `tests/specialist-deps.json`（`nginx-lua-runtime`，`kind: "debs"`，每个包的 `sha256_source` 指向 `docs/audit/2026-12-20-specialist-dependency-completion.md:11-19`）；`tests/README.md` 专项资源表 | 固定 snapshot.debian.org URL 与 SHA256，脚本逐个校验后 `dpkg-deb -x` 解包到 `tests/.deps/nginx-root`，不安装系统服务；必须用 `libluajit2-5.1-2`（含 `lua_setexdata`），不能用 `libluajit-5.1-2` |
| Docker | 27.5.1 | `docs/audit/2026-11-07-kernel-docker-validation.md:14`；`tests/test_docker_network_acceptance.py:38`（版本字段）、`:153-157`（daemon 版本探测） | 仅用于隔离客机真实 Docker 发布端口与续封验收；`verify_docker_network.py` 不连接既有 Docker daemon |
| pycdlib | 1.14.0 | `tests/requirements-integration.txt:2`；`tests/specialist-deps.json`（`pycdlib`） | 仓库未记录 wheel SHA256，`prepare_specialist_deps.py` 仅检查可导入，不自动安装 |
| CrowdSec WebUI 镜像 | `ghcr.io/theduffman85/crowdsec-web-ui:latest`（部署时拉取后按摘要固定） | `lib/crowdsec_config.py:636-642`（默认 compose 镜像）；`lib/crowdsec_maintenance.py:280`（仅接受 `@sha256:<64位>` 摘要）；`tests/test_audit_ops.py:247` | 部署固定到拉取摘要，检查器拒绝可变的 `:latest`；升级即变更摘要，需人工核实 WebUI 兼容性后再更新 |

只读提示：

- 本表不构成升级计划或自动更新入口；`tests/specialist-deps.json` 仅用于准备固定版本的测试资源。
- 新版本兼容变化需人工核实后，再同步更新本表、`tests/specialist-deps.json`、`lib/crowdsec_web.py` 固定 SHA、`lib/crowdsec_firewall.py` 版本判定或 `tests/verify_web.py` 固定值及对应文档。
- 历史验证结论只适用于对应日期、版本与环境，见 [验收索引](audit/README.md) 与 [验证记录](verification.md)。
