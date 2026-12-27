# 测试入口与范围

2026-11-07 当前完整回归为 1,846 项严格零跳过通过，原 1,828 项全部保留。另在隔离 QEMU 客机执行真实 nftables／iptables 各 12 项及 Docker 相关 8 项，完成 Docker 重启后的续封和内核自然到期复验；版本、失败轮次和边界见[真实链路验收](../docs/audit/2026-11-07-kernel-docker-validation.md)。本地单测与客机实验分开记录。

仓库沿用 unittest。默认完整测试，不根据旧耗时自动排除用例；现有 `python3 -m unittest discover -s tests` 仍可用。先准备现有依赖：

```bash
python3 -m venv .venv
.venv/bin/pip install -r tests/requirements.txt
```

## 持续集成

`.github/workflows/ci.yml` 在 push 到 `main` 或 pull_request 时运行三个 job，同分支旧运行会被并发组取消：

- `static`：`bash -n crowdbastion.sh lib/*.sh`；`python3 -m py_compile lib/*.py tests/*.py tools/check-doc-links.py`；ShellCheck（沿用 `-x -e SC2317,SC2329,SC2120,SC2119`，以默认严重级（style 及更高全部级别，即报告所有发现）运行；原 info 级 SC2030/SC2031/SC2015 已于 2026-12-19 清理）；`git diff --check`；`python3 tools/check-doc-links.py` 检查 `readme.md`、`SECURITY.md`、`docs/**/*.md` 的相对链接，并校验 Markdown 链接中的内部锚点（`path.md#anchor` 与同文件 `#anchor`）是否匹配目标文档的 GitHub 风格标题 slug（识别 ATX 与 Setext 标题，ASCII 小写、去行内标记、剥除 HTML 标签但保留标签内文本、去标点、保留中文、空格转 `-`、重复标题按 GitHub 顺序加 `-1`/`-2`）。脚本只读，目标是已发布文档；`tmp/`、`private-audit/`、`superpowers/`、`local-files.json` 等仅本地保留的路径按 `docs/repository-layout.md` 忽略，外部 URL 的 fragment 不校验，规则见脚本 docstring，回归为 `tests/test_doc_links.py`（已加入 quick 分层）。
- `quick`：安装 `tests/requirements.txt`，以 `sudo env "PATH=$PATH" python3 tests/run_tests.py --tier quick --timings /tmp/quick-timings.json` 运行并上传耗时 JSON。GitHub 托管 runner 以普通用户 `runner` 登录，而 CLI 的 root 校验、锁/权限用例和 chown 夹具需要 root；runner 有免密 sudo，`env "PATH=$PATH"` 保留带 PyYAML 的 setup-python 解释器。`core` 分层面向快速本地回归（不依赖 root，可在 PR 前手动运行，不替代 `quick` 门禁）。
- `full`：仅在 `workflow_dispatch` 或每日定时（nightly，`30 19 * * *` UTC / 北京时间 03:30）运行 `--tier full --require-no-skips`（同样使用 sudo+env PATH）。运行前执行 `python3 tests/prepare_specialist_deps.py --dest tests/.deps` 准备清单固定的全部专项资源（CrowdSec v1.8.1 发布包、gost、官方 Web 归档、OpenResty 包与 Lua Nginx 运行时的 9 个 Debian 包），测试命令在 `sudo env "PATH=$PATH" ... bash -c 'source tests/.deps/env.sh && exec python3 tests/run_tests.py --tier full --require-no-skips'` 中加载 `tests/.deps/env.sh` 后运行；资源版本、URL 与 SHA256 均由 `tests/specialist-deps.json` 固定、可复现，缺失或摘要不匹配会使准备步骤失败，不再设置 `continue-on-error`，该 job 是发布门禁。

本机运行与 CI 等价的非 root 回归不需要 sudo；在非 root 环境下 quick/full 中约 40 项依赖 root 或权限语义的用例会失败，这是环境限制，不应通过放宽断言或改产品代码绕过。官方 Web 归档路径可用 `CROWDBASTION_TEST_BOUNCER_ARCHIVE`、`CROWDBASTION_TEST_HTTP_ARCHIVE` 覆盖，默认仍为 `/tmp/crowdsec-official-openresty.tgz` 与 `/tmp/crowdsec-http`。

从仓库根目录执行：

```bash
# 快速本地回归（core，非 root 可运行，约数分钟）：智能流程、通知、自定义 Bot、V2bX、Real IP 与原生安装事务
.venv/bin/python tests/run_tests.py --tier core

# 日常核心回归：防误封、凭据、事务、锁、双栈、转发证据与生命周期
.venv/bin/python tests/run_tests.py --tier quick

# 修改功能后的相关模块；可重复 --module，名称不含 .py
.venv/bin/python tests/run_tests.py --module test_workflows --module test_maintenance

# 发布或跨模块变更前：完整发现，包括专项与历史节点回归
.venv/bin/python tests/run_tests.py --timings /tmp/crowdbastion-full-timings.json

# 环境依赖专项；缺少条件时显示每种跳过原因
.venv/bin/python tests/run_tests.py --tier integration

# 已备齐该专项全部依赖时，禁止用跳过项冒充验收通过
.venv/bin/python tests/run_tests.py --tier integration --require-no-skips

# 特定节点历史脚本的回归；所需的两份脚本仍随仓库分发
.venv/bin/python tests/run_tests.py --tier archive

# 只看清单，不运行 setUp/用例
.venv/bin/python tests/run_tests.py --tier quick --list

# 可选并行：按模块分组，最多 N 个子进程（默认 1 串行，--list 忽略 --jobs）
.venv/bin/python tests/run_tests.py --tier core --jobs 4
```

`--jobs N`（N>1）把已选用例按模块分组，每个模块在独立子进程中运行，最多同时 N 个，先完成的模块先补位；子进程的 stdout/stderr 重定向到临时文件（不经过管道，避免大输出阻塞）。父进程合并各子报告为同一结构的 `--timings` JSON 并汇总 `counts`、跳过原因、慢项与失败详情；子进程异常退出、缺少可用报告或子报告结构非法（非对象、缺 `tests`/`counts`、计数非整数、`version != 1`、`tier` 或 `modules` 与请求不一致）返回 2 并打印诊断。`--jobs 1` 保持原串行路径不变。实测本机 8 核非 root（2026-12-19，机器相关）：`--tier core` 串行约 170 秒，`--jobs 4` 约 80 秒（523 项全过、零跳过，tests ID/状态与串行一致），`--jobs 8` 约 68 秒；`--tier quick --jobs 4` 约 40 秒（缓存基线 `main-ccc32e6-quick.json` 331 项串行实测 55 秒，`main-d6d4743-quick.json` 376 项并行 40 秒）。新增 `test_test_runner` 回归覆盖并行与串行结构/副作用一致、失败/夹具错误/严格跳过退出码、非法参数、子进程大输出不死锁及子报告结构校验。

本地开发验证脚本 `tools/verify-change.sh`（浏览器无关，bash ≥ 4.4）把改动感知的静态检查（`git diff --check HEAD`、`bash -n`、单次 `shellcheck -x -e SC2317,SC2329,SC2120,SC2119`、改动 Python 的 `py_compile`）与测试运行合并为一条命令：检测到 `tests/run_tests.py --help` 含 `--jobs` 时透传 `--jobs N`（或 `VERIFY_CHANGE_JOBS`）。`--baseline PATH` 可对比 main 上保存的 `--timings` 快照：按测试 ID 与状态类别比较，本次 failed/error/unexpected_success 的 ID 必须与基线中该 ID 的状态类别一致（例如基线 failed 变为 error 计为新增失败）、skipped 只能是基线已 skipped 的 ID、无基线用例缺失且运行数量不少于基线时判为通过；同一用例失败原因或消息变化不检测。`--baseline` 与 `--timings` 指向同一路径会被拒绝（退出码 2，不删除基线）；每次运行前会删除 `--timings` 路径上的陈旧文件；`tests/run_tests.py` 退出 2（配置/选择错误）即使已写出 timings 也不会进入基线比较并判失败；基线或候选报告若 `version != 1`、`counts.run != len(tests)`、计数与行状态不自洽或有重复 ID 会被拒绝；模块过滤下夹具错误 ID（如 `setUpModule (test_mod)`、`setUpClass (test_mod.C)`）按括号内模块名归入所属模块。`--tests {core,quick,full,none}`、`--module`（作为额外一次模块运行）、`--timings PATH`、`--all-static`、`--keep-timings` 见 `--help`；退出码 0 通过、1 检查失败、2 用法/配置错误。回归为 `tests/test_verify_change.py`（quick 分层）。

`test_tiers.json` 显式列出 core、quick、integration、archive 的模块，四者不重叠。`core` 选取非 root 友好且改动频率高的功能模块，用于提交前快速回归；`quick` 保留防误封、锁、权限等 root 相关精选用例，作为 CI 门禁；`integration` 为外部依赖专项；`archive` 为历史节点脚本。full 包含全部发现的测试，包括未列入清单的新模块。各分层均为精选子集，不能代替完整验证；普通功能模块在 full 中，通过 `--module` 单独运行。模块筛选与 `--tier` 取交集；未知模块、重复清单、空选择或导入失败返回 2，避免静默漏测。只列清单仍会导入测试模块。

建议命令：提交前或 PR 迭代用 `--tier core` 加改动模块 `--module`；合并前用 `--tier quick`；发布或跨模块变更前运行 full（`--require-no-skips`）；`core` 不改变 `quick`/`full` 的语义与数量。

专项入口复用已有测试：integration 包含 Lua Nginx、官方通知插件和本地 TLS worker 等环境依赖模块；其中部分测试在普通主机上也能运行。常见依赖由现有用例检查，包括 `CROWDBASTION_TEST_NGINX`、`CROWDBASTION_TEST_LUA_PREFIX`、`CROWDSEC_TEST_RELEASE`、openssl 和预备好的固定版本资源。严格检查某一专项可加 `--module`，不必为无关模块备齐依赖。

## 准备固定版本专项资源

专项测试依赖固定版本的官方资源，不随仓库分发。`tests/specialist-deps.json` 记录资源名、版本、上游 URL、可信 SHA256 及其仓库来源、约定放置路径和对应测试环境变量；`kind: "debs"` 条目用 `packages[]` 列出多个 Debian 包（各自 `name`/`version`/`url`/`sha256`/`sha256_source`/`archive`），统一校验并解包到同一个 `extract_dir`。`tests/prepare_specialist_deps.py` 只依赖 Python 标准库，按清单下载、校验 SHA256、解包/放置并生成环境变量脚本。资源目录默认 `tests/.deps/`（已加入 `.gitignore`），可用 `--dest` 或 `CROWDBASTION_TEST_DEPS_DIR` 覆盖。

```bash
# 下载并校验全部有可信 SHA256 的资源，解包到 tests/.deps/ 并写入 tests/.deps/env.sh
python3 tests/prepare_specialist_deps.py --dest tests/.deps

# 只处理部分资源，或只校验已有文件（不联网、不写入 env.sh）
python3 tests/prepare_specialist_deps.py --dest tests/.deps --only openresty-bouncer --only lua-resty-http
python3 tests/prepare_specialist_deps.py --dest tests/.deps --verify-only

# 只用本地已下载文件（禁止下载），可同时把 export 行打印到标准输出
python3 tests/prepare_specialist_deps.py --dest tests/.deps --offline --print-env

# 在仓库根目录启用环境变量后运行环境依赖专项
source tests/.deps/env.sh
python3 tests/run_tests.py --tier integration --require-no-skips
```

清单中的校验值只取自仓库已有可信记录，脚本不编造、不跳过校验：

| 资源 | 固定版本 | 校验值来源 | 环境变量 / 用途 |
| --- | --- | --- | --- |
| CrowdSec 发布包 | v1.8.1 | `docs/audit/2026-11-04-specialist-dependency-validation.md:19` | `CROWDSEC_TEST_RELEASE`（`test_telegram`、`test_notify_integration`） |
| gost | v3.3.3 linux amd64 | `docs/audit/2026-11-04-specialist-dependency-validation.md:20` | `GOST_TEST_BINARY`（`test_relay_benchmark`） |
| CrowdSec OpenResty Bouncer | v1.2.3 | `lib/crowdsec_web.py:13`（`BOUNCER_SHA`） | `CROWDBASTION_TEST_BOUNCER_ARCHIVE` |
| lua-resty-http | v0.17.1 | `lib/crowdsec_web.py:14`（`HTTP_SHA`） | `CROWDBASTION_TEST_HTTP_ARCHIVE` |
| OpenResty 及 openssl111/pcre/zlib 包 | 1.25.3.2-2~bookworm1 等 | `tests/verify_web.py:36-39` | 解包到 `tests/.deps/openresty/`，供 `verify_web.py --cache tests/.deps` 离线缓存或隔离解包 |
| Lua Nginx 运行时（9 个 Debian 12 包） | Nginx 1.22.1-9+deb12u10、libnginx-mod-http-lua 1:0.10.23-1+deb12u1 等 | `docs/audit/2026-12-20-specialist-dependency-completion.md:11-19`（每个包独立记录，`kind: "debs"`） | `CROWDBASTION_TEST_NGINX`、`CROWDBASTION_TEST_LUA_PREFIX` |
| pycdlib | 1.14.0 | 仓库无记录，`"sha256": null` | 由 `pip install -r tests/requirements-integration.txt` 安装，脚本仅检查能否导入 |

仍需人工确认的资源：仅 `pycdlib`；其 wheel 摘要未入库，不通过本脚本安装。`nginx-lua-runtime` 的 9 个包摘要、版本与固定 URL 已记录在 `docs/audit/2026-12-20-specialist-dependency-completion.md` 与清单 `packages[]` 中，脚本按顺序校验并在首个失败处报告，全部包校验通过后统一 `dpkg-deb -x` 解包，全部解包成功并二次核验符号链接后替换目标目录 `tests/.deps/nginx-root`（`nginx` 位于 `usr/sbin/nginx`，不安装系统服务；替换为先删除旧目录再 `os.replace` 换入，存在极短缺失窗口，非原子切换）；解包前拒绝含任何原始 `..` 分量的成员路径、绝对或越出前缀的符号链接、硬链接与设备/管道等特殊文件，只保留前缀内解析的相对符号链接（如 LuaJIT、cjson、pcre 的 soname 链接），解包后再用 `realpath` 核验所有符号链接仍位于解包目录内。必须使用 `libluajit2-5.1-2`（提供 `lua_setexdata` 符号），不能用 `libluajit-5.1-2`。`--verify-only` 按顺序校验有可信 SHA256 的归档（含 `debs` 的每个包，首个失败即报告并停止该资源的后续校验），并要求目标为常规可执行文件、`debs` 解包目录包含关键模块文件（如 `ngx_http_lua_module.so`、`ndk_http_module.so`），对 `sha256` 为 `null` 的条目只报告缺失/存在，不视为摘要通过。`tests/.deps/env.sh` 只导出本次已就绪且带可信 SHA256 的资源（`debs` 资源校验通过后导出 `CROWDBASTION_TEST_NGINX` 与 `CROWDBASTION_TEST_LUA_PREFIX`）；未就绪的条目不会写入。上游 URL 以清单为准，`lua-resty-http` 的 codeload URL 与 `lib/native_web_bouncer.sh` 使用的 GitHub 归档地址内容 SHA256 相同。`pycdlib` 缺失时整套命令返回非零，新克隆可先 `--only` 准备其余资源并用 `pip install -r tests/requirements-integration.txt` 安装 pycdlib，再运行整套命令。`docs/audit/2026-11-04-specialist-dependency-validation.md` 引用的本地 `environment.sh` 仍仅存在于原工作区，新克隆不能直接使用。

真实内核网络、容器/虚拟机、官方 Bouncer 与 realm/gost 的数据面验收，仍使用已有 `verify_relay_network.py`、`verify_relay_iptables.py`、`verify_remote_bouncer.py`、`verify_vps_matrix.py` 等隔离实验入口，按各脚本 `--help` 和相关文档准备条件。普通 unittest 通过不代表这些实验已执行，也不代表公网 UDP、重启或攻击流量验收通过。实际执行的版本、范围和结果以对应验收报告为准。

真实 Docker 发布端口实验使用 `verify_docker_network.py`：

```bash
sudo .venv/bin/python tests/verify_docker_network.py \
  --docker /path/to/docker --dockerd /path/to/dockerd \
  --bouncer /path/to/crowdsec-firewall-bouncer \
  --output /tmp/crowdbastion-docker-packets.json
```

需要具备网络／挂载命名空间权限的隔离 Linux 测试机或虚拟机，以及 Python/PyYAML、Docker CLI/daemon/runtime、iproute2、iptables/ip6tables、ipset、nftables、mount/unshare 和兼容的官方 Bouncer。入口始终先进入私有网络和挂载命名空间，再创建专属 Docker 数据目录和 daemon；不会连接已有 Docker socket。使用 vfs 存储驱动，从客机的 Python 与依赖库离线导入回显镜像，不拉取镜像。

矩阵包含 IPv4/IPv6 × TCP/UDP 的本机 INPUT 与 Docker 发布端口共 8 项。发布端口与容器端口不同，关闭 userland-proxy，核对实际 DNAT、原始来源、封禁前后计数、正常对照及解除恢复；随后核对 Docker daemon 重启并恢复容器后的续封和内核自然到期。决定来自本地模拟 API，Bouncer、内核、daemon、bridge 和容器流量均须真实运行。缺少依赖或无法隔离返回未验证，空矩阵、缺项、失败对照或清理不完整不能作为通过。它不代表公网入口、真实 LAPI 同步、既有连接或生产 Docker 服务自动恢复已验收。

`--timings PATH` 输出 JSON，记录选择范围、总墙钟时间、每项状态和耗时、跳过原因、失败/错误/预期失败/意外成功计数，以及最终是否被接受。逐项耗时包含用例 setUp、测试本体、tearDown 与 cleanup；模块/类夹具与导入耗时只计入总时间，夹具失败单独记录且耗时为 null。跳过的子测试会让父用例标记 skipped；跳过计数按 unittest 事件计，可能与 skipped 状态的父用例数不同。`--top N` 控制控制台慢项摘要，默认 10；`--top 0` 关闭摘要。失败返回 1，严格模式遇到 skip 也返回 1，报告写入失败返回 2；`--list` 不能与 `--timings` 合用。

`workflow_fixture.py` 只保存公共夹具，不继承 TestCase，也没有测试方法。每项仍创建独立临时目录；不要让功能测试继承包含测试方法的类。`Workflows` 保留为原回归类，并继承该 mixin；少量现有测试内直接调用它继承来的辅助方法保持兼容，以保留原测试方法源码。新测试应直接使用 `WorkflowFixtureMixin`。

耗时用于定位维护成本，不能直接证明用例冗余。优先优化反复启动进程、真实等待和重复准备；仅在输入、风险路径、断言和失败可定位性都等价时才合并用例。共享可变目录、缓存被测配置或按历史耗时跳过测试会削弱隔离性，不作为本轮提速手段。

2026-11-03 测试分层与耗时优化时，quick 为 311 项全部通过、无跳过、约 33 秒；full 为 1669 项、1580 通过、89 项因环境条件跳过、约 487 秒。原有覆盖保留，入口和夹具行为自测合计新增 14 项。三项显式虚拟时钟回归从 40.49 秒降至 3.19 秒，十项显式事务夹具回归从 29.79 秒降至 7.50 秒；这些局部收益不代表整仓按相同比例提速。不能以 quick 替代相关功能回归或发布验证。

`reload_clock.virtual_reload_clock()` 仅供三项使用同步假命令的重载业务回归显式启用。它让假 sleep 推进每个临时树自己的逻辑时间，仍执行真实的 PID、日志证据与回滚代码。真实命令、线程、截止时间和子进程清理测试继续使用实钟；不要把该辅助函数设为默认夹具。支持的 sleep 参数为 0–60 秒的单个十进制数，转义、负值、单位后缀及科学计数法会被拒绝。

`WorkflowFixtureMixin.run_optimizer()` 供只验证优化事务的测试显式使用：前置健康诊断固定为待验证（返回 2），事务仍运行原来的锁、依赖、YAML、确认、写入、校验、服务加载与回滚。调用者的 overrides 在该替换后执行。健康报告本身、诊断依赖、交互摘要或完整集成行为测试应继续使用 `run_shell()`。原有取消测试、两项缺少 YAML 的诊断测试、完整优化测试和独立健康报告测试保留真实诊断。

2026-11-03 官方 Web 归档定向补验时，已在本机准备并校验 `/tmp/crowdsec-official-openresty.tgz`（OpenResty Bouncer v1.2.3）和 `/tmp/crowdsec-http`（lua-resty-http v0.17.1）。此前因这两份资源缺失而跳过的 45 项全部补跑通过，当时剩余 44 项仍需其它环境依赖。该次为定向补跑，未产生新的整仓运行结果；测试总数仍为 1669。资源未随仓库分发，/tmp 清理后需从上游重新下载，并按 `lib/crowdsec_web.py` 固定 SHA256 校验。

2026-11-04 专项依赖补验时，剩余 44 项已补齐依赖并全部实际通过（Lua Nginx18、官方通知21、种子/gost5）。原工作区可先 `source docs/audit/2026-11-04-specialist-dependency-validation/environment.sh`，再运行 `tests/run_tests.py --tier integration --require-no-skips`；该环境脚本仅保留在本地，引用已校验的 /tmp 资源。新克隆需按上文准备依赖并设置对应变量，不能直接使用该路径。可选 Python 依赖在 `tests/requirements-integration.txt`。设置该环境后的发现阶段没有依赖跳过；该次是分组验证，未重新运行完整套件。详细版本、SHA256 和边界见对应审计记录。

原始验收输出、临时脚本与计划仅在本地归档。现有回归直接引用的两份节点脚本和一份脱敏 JSON 仍随仓库分发，见 [发布范围](../docs/repository-layout.md)，普通测试不依赖未跟踪的本地证据。

智能流程回归：`test_user_flow` 验证目标与任务依赖、私有状态和证据有效性，`test_user_flow_probe` 验证只读探测、预算及实例证据，`test_user_flow_shell` 验证真实 shell 导航、确认、续办、失败和锁内拒绝过时计划。普通单测使用临时树和系统命令替身，不代表已执行生产流量验收。

智能流程回归入口映射表（六个模块，均包含在 full 中；核心非 root 回归可用 `--tier core`，改动对应文件时建议加跑相关 `--module`）：

| 模块 | 覆盖内容 | 建议何时运行 |
| --- | --- | --- |
| `test_user_flow` | 业务目标与任务依赖、阻塞任务与暂缓/续办状态、私有状态校验、证据指纹与结论边界（`lib/crowdbastion_flow.py`） | 修改任务模型、状态格式、推荐/结论逻辑时 |
| `test_user_flow_probe` | 只读探测、时间预算、实例与来源证据、快照脱敏与未知项保留（`lib/crowdbastion_flow_probe.py`） | 修改探测项、预算、配置读取或快照结构时 |
| `test_user_flow_shell` | 真实 shell 导航、确认、续办、失败记录、锁内拒绝过时计划与 `guard` 调用（`lib/user_flow.sh`、`lib/crowdbastion_flow_cli.py`） | 修改 shell 流程入口、锁顺序、确认/交互或 CLI 协议时 |
| `test_flow_probe_review` | 复审发现的探测回归：AppSec 端点与监听、配置指纹、容器/单击实例识别、来源与日志证据 | 修改 `crowdbastion_flow_probe*.py` 或接入状态判定时 |
| `test_flow_remote_plan` | 远端接收中心计划、凭据/配置准备与执行前核对（与智能流程远端目标相关） | 修改远端计划、凭据传递或远端流程衔接时 |
| `test_flow_review_regressions` | 六轮复审回归：事务扫描完整性、配置链接与指纹、来源前提、暂缓不能绕过阻塞、共享时间预算与 merge-health 等 | 智能流程任意改动提交前，或修复复审问题时 |

另：`test_flow_probe_module_layout`（quick 分层）验证 `crowdbastion_flow_probe.py` 拆分后的单向导入与显式 re-export；改动模块布局时一并运行。映射对应 `docs/audit/2026-11-04-intelligent-flow-review.md` 的各轮修复记录。

2026-11-04 智能流程变更后完整发现 1,728 项：1,684 通过、44 因环境条件跳过、无失败或错误，约 534 秒；新增智能流程 59 项全部通过。跳过和真实网络验收边界见 [交付记录](../docs/audit/2026-11-04-intelligent-user-flow.md)。

2026-11-04 六轮复审修复后的 full：1,826 项，1,782 通过、44 环境跳过、0 失败或错误，624.44 秒。六个智能流程模块共 157 项，包含原三个模块及 `test_flow_review_regressions`、`test_flow_probe_review`、`test_flow_remote_plan`，均已纳入完整运行；覆盖事务扫描完整性、来源前提、逐实例执行、远端计划、Docker 实际 AppSec 端点和共享时间预算。详见[循环复审记录](../docs/audit/2026-11-04-intelligent-flow-review.md)。

2026-11-04 提交前补充修复 Nginx 发行版模块链接误拒绝及宿主机 AppSec 端点误判后，full 为 1,828 项：1,788 通过、40 环境跳过、0 失败或错误，583.15 秒；六个智能流程模块共 159 项通过。跳过项为 Lua Nginx 18 项、可选官方 gost 1 项、未设置 `CROWDSEC_TEST_RELEASE` 的官方插件 16 项和回执检查 5 项。214 个源码及测试文件在完整运行期间无变化；跳过项及真实网络验收仍不视为通过。详情见上述循环复审记录的提交前补充复核。
