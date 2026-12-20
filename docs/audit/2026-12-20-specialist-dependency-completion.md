# 2026-12-20 专项依赖补全：Lua Nginx 运行时固定摘要

本轮把 `tests/specialist-deps.json` 中原先为 `kind: manual`、`"sha256": null` 的 `nginx-lua-runtime` 改为可自动准备的 `kind: debs` 多包资源，并将 CI `full` job 作为真门禁：运行前执行 `tests/prepare_specialist_deps.py` 准备全部固定资源，删除 `continue-on-error`。未修改产品代码（`crowdbastion.sh`、`lib/`），未改写历史审计报告正文。

## 固定包清单

9 个 Debian 12 (bookworm) amd64 包由脚本按顺序逐个校验 SHA256 并在首个失败处报告，全部校验通过后再统一用 `dpkg-deb -x` 解包到 `tests/.deps/nginx-root`（不安装系统服务）。版本、固定 URL 与 SHA256 如下；SHA256 已与 snapshot.debian.org 文件信息及 Debian 官方 `Packages` 索引核对：

| 包 | 版本 | 固定 URL | SHA256 | 摘要来源 |
| --- | --- | --- | --- | --- |
| nginx | 1.22.1-9+deb12u10 (amd64) | https://snapshot.debian.org/archive/debian-security/20260918T012310Z/pool/updates/main/n/nginx/nginx_1.22.1-9%2Bdeb12u10_amd64.deb | cc7ae36d024f602861eeefe64656d14481b3bd224d81f8d69f789de49f16375a | snapshot `debian-security` `20260918T012310Z` `Packages` 与 snapshot 文件信息（first_seen 20260918T012310Z） |
| libnginx-mod-http-lua | 1:0.10.23-1+deb12u1 (amd64) | https://snapshot.debian.org/archive/debian/20251222T025334Z/pool/main/libn/libnginx-mod-http-lua/libnginx-mod-http-lua_0.10.23-1%2Bdeb12u1_amd64.deb | c6060e48e01172b6a04fc9b13271cb056bc8377199292d6b03f2207f15b0c598 | snapshot 文件信息（first_seen 20251222T025334Z）与 Debian 官方 `bookworm` main `Packages` 索引 |
| libnginx-mod-http-ndk | 1:0.3.2-3 (amd64) | https://snapshot.debian.org/archive/debian/20230214T212225Z/pool/main/libn/libnginx-mod-http-ndk/libnginx-mod-http-ndk_0.3.2-3_amd64.deb | 1ba51305af78458549aa587bfaae2555f950ffd11ebebacf8f7a9e5cfe1a583e | snapshot `debian` `20230214T212225Z` `Packages` 与 snapshot 文件信息 |
| libluajit2-5.1-2 | 2.1-20230119-1 (amd64) | https://snapshot.debian.org/archive/debian/20230202T212152Z/pool/main/l/luajit2/libluajit2-5.1-2_2.1-20230119-1_amd64.deb | 83f4cb79e75286a1100ed7fd0f849b5823c911067fc9d6a1e29dfbdc84353909 | snapshot `debian` `20230202T212152Z` `Packages` 与 snapshot 文件信息 |
| libluajit2-5.1-common | 2.1-20230119-1 (all) | https://snapshot.debian.org/archive/debian/20230202T212152Z/pool/main/l/luajit2/libluajit2-5.1-common_2.1-20230119-1_all.deb | bff99b1b6fe144bce4f3466a18a3984a2e66af7a7e249382aa6d38241af2e9fb | snapshot `debian` `20230202T212152Z` `Packages` 与 snapshot 文件信息 |
| lua-resty-core | 0.1.25-1 (all) | https://snapshot.debian.org/archive/debian/20230224T204535Z/pool/main/l/lua-resty-core/lua-resty-core_0.1.25-1_all.deb | ec3474d16db332c6deb9c35c13ff3e09f10773705e3b42c0e80cb318b67dc9e5 | snapshot `debian` `20230224T204535Z` `Packages` 与 snapshot 文件信息 |
| lua-resty-lrucache | 0.13-10 (all) | https://snapshot.debian.org/archive/debian/20230213T151507Z/pool/main/l/lua-resty-lrucache/lua-resty-lrucache_0.13-10_all.deb | 74b1a5621936fa0aac1e85dfe2ee49f8fa9dad1856bdbc52e4109528916a8400 | snapshot `debian` `20230213T151507Z` `Packages` 与 snapshot 文件信息 |
| lua-cjson | 2.1.0+dfsg-2.2 (amd64) | https://snapshot.debian.org/archive/debian/20221206T212905Z/pool/main/l/lua-cjson/lua-cjson_2.1.0%2Bdfsg-2.2_amd64.deb | ccb427f4941cd3871fc77237d81b93cef326a49cb80ecb8d5f33ad69a8b274d4 | snapshot `debian` `20221206T212905Z` `Packages` 与 snapshot 文件信息 |
| libpcre3 | 2:8.39-15 (amd64) | https://snapshot.debian.org/archive/debian/20221223T031011Z/pool/main/p/pcre3/libpcre3_8.39-15_amd64.deb | 993ea623ce5b42d67f653f2faaa7ef15e7c9d72bfcb93e22a1eaff7aa3532303 | snapshot `debian` `20221223T031011Z` `Packages` 与 snapshot 文件信息 |

说明：

- 必须使用 `libluajit2-5.1-2` / `libluajit2-5.1-common`（不是 `libluajit-5.1-2`）；后者缺少 `lua_setexdata` 符号，nginx Lua 模块 `dlopen` 失败。
- 本次未采用备选 `nginx 1.22.1-9+deb12u12`（`https://security.debian.org/debian-security/pool/updates/main/n/nginx/nginx_1.22.1-9+deb12u12_amd64.deb`，sha256 `1a1014cd0dcc0b46b5c9369713d5781493d7effc9b4c25c78ac6369cb4bb71b2`）；固定 URL 与 SHA256 均指向 `deb12u10` 快照，与 `tests/specialist-deps.json` 的版本字符串一致。
- `libnginx-mod-http-lua` 的 `0.10.23-1+deb12u1` 包在 snapshot 的 `20251222T025334Z` 索引中尚未登记（索引仍列 `1:0.10.23-1`，摘要不同），但 snapshot 文件信息显示该二进制已于 `20251222T025334Z` 入库，且 Debian 官方 `bookworm` main `Packages` 索引给出完全一致的 SHA256 `c6060e48e01172b6a04fc9b13271cb056bc8377199292d6b03f2207f15b0c598` 与版本 `1:0.10.23-1+deb12u1`。
  2026-12-20 复审已实际请求固定 URL `https://snapshot.debian.org/archive/debian/20251222T025334Z/pool/main/libn/libnginx-mod-http-lua/libnginx-mod-http-lua_0.10.23-1+deb12u1_amd64.deb`（跟随 302 到 `https://snapshot.debian.org/file/fbe98bc7e4eca68c25d71e645c198989673f848f/libnginx-mod-http-lua_0.10.23-1+deb12u1_amd64.deb`），HTTP 200，156896 字节，下载文件 SHA256 实测为 `c6060e48e01172b6a04fc9b13271cb056bc8377199292d6b03f2207f15b0c598`，与清单一致（非仅由索引推断）。
- 其余 8 个包的版本与 SHA256 均与对应 snapshot 快照时刻的 `Packages` 索引及 snapshot 文件信息一致。

## 资源准备与隔离

- `tests/prepare_specialist_deps.py` 新增 `kind: "debs"`：`packages[]` 每项包含 `name`、`version`、`url`、`sha256`、`sha256_source`、`archive`、`notes`；顶层仅保留 `extract_dir`、`target`、`env`、`tests` 与汇总 `version`。下载仍仅 HTTPS、先写临时文件、校验 SHA256 后才落盘；`--verify-only`/`--offline` 按顺序校验 9 个包的摘要并在首个缺失/不匹配处报告（不继续校验后续包），同时要求目标 `nginx-root/usr/sbin/nginx` 是常规可执行文件且 `nginx-root/usr/lib/nginx/modules/ngx_http_lua_module.so`、`ndk_http_module.so` 存在；`--print-env` 输出 `CROWDBASTION_TEST_NGINX` 与 `CROWDBASTION_TEST_LUA_PREFIX`。
- 解包前用 `dpkg-deb --fsys-tarfile` 逐个检查成员：拒绝绝对路径、含任何原始 `..` 分量的路径（不再只依赖 `normpath` 归一化）、硬链接、设备/管道等特殊类型，以及指向绝对路径或越出 `extract_dir` 的符号链接；仅保留前缀内解析的相对符号链接（如 `libluajit-5.1.so.2`、`lua/5.1/cjson.so`、`libpcre.so.3`），因为运行时库依赖这些 soname 链接。全部包解包成功后再用 `os.walk(..., followlinks=False)` 对所有符号链接做 `os.path.realpath` 二次核验，必须仍位于 staging 目录内，否则删除 staging 并报错；随后替换目标目录：先删除旧 `nginx-root` 再 `os.replace(staging, extract_dir)`，不是原子切换，存在极短的目标目录缺失窗口。不执行安装脚本、不写入系统目录。

## 验证记录

2026-12-20 在隔离 worktree（分支 `kettu/ci-full-lua-nginx`，基线 `9481d0c`）的非 root 容器内执行（Linux 6.12、非 root 用户 `node`、Python 3.11.18、dpkg-deb 1.21.23）：

| 项目 | 命令 | 结果 | 说明 |
| --- | --- | --- | --- |
| 全量准备 | `python3 tests/prepare_specialist_deps.py --dest /tmp/deps-full` | 退出 0，约 27 秒 | 9 个 Debian 包、CrowdSec v1.8.1、gost、官方 Web 归档与 OpenResty 4 包全部下载、校验并解包；生成 6 个环境变量的 `env.sh`；`pycdlib` 仅报告模块可导入 |
| 离线校验 | `python3 tests/prepare_specialist_deps.py --dest /tmp/deps-full --verify-only --offline` | 退出 0 | 9 个包摘要与目标 `nginx-root/usr/sbin/nginx` 均通过；显式输出 `[verified] nginx-lua-runtime: 9 个包与目标 …` |
| Lua Nginx/Web/种子/转发专项 | `source /tmp/deps-full/env.sh && python3 tests/run_tests.py --module test_web_install --module test_native_workflows --module test_web_bouncer_runtime --module test_nginx_reload --module test_relay_benchmark --module test_vps_seed` | 81 项全部通过，0 跳过，216.636 秒 | 含真实 Nginx master/worker 重载与 Lua Bouncer 运行时（13 项）、Nginx 重载（19 项）、native workflows（14 项） |
| 准备脚本自测 | `python3 tests/run_tests.py --module test_specialist_deps` | 22 项全部通过，1.967 秒 | 新增多包资源摘要/离线/摘要不匹配/解包/路径穿越与链接拒绝/清单校验/env 测试 |
| 文档与索引 | `python3 tools/check-doc-links.py`、`python3 tools/check-audit-index.py` | 均退出 0 | 143 个文档无缺失相对链接；110 份审计报告均已索引 |
| 静态检查 | `python3 -m py_compile …`、`bash -n tools/verify-change.sh`、`shellcheck -x -e SC2317,SC2329,SC2120,SC2119 tools/verify-change.sh`、`git diff --check` | 全部通过 | 未改产品 shell 脚本；ShellCheck 0.10.0 默认严重级（含 style）零发现 |

未覆盖边界：

- 本容器以非 root 用户运行，`test_telegram` 与 `test_notify_integration` 中依赖 CrowdSec 官方 notification-http 插件 fork/exec 的 20 项因环境限制失败（`fork/exec …/plugins/notification-http: operation not permitted`），不是资源缺失或代码缺陷；未放宽任何测试断言或跳过条件，相关 root 路径由 CI `full` job（root）验证。
- 本次未在 CI 实际触发 GitHub Actions 运行，也未执行 `full` 整仓套件；`tools/accept-merge.sh` 的 quick/core 验收覆盖了仓库常规门禁。
- `tests/README.md` 中 ShellCheck 严重级描述一并更正为“默认严重级（style 及更高全部级别）”；命令本身未变。

## 复审修复记录（2026-12-20）

针对上述提交合入后的独立只读复审，在同一组文件内完成以下修复，未改产品代码、未改写历史审计报告正文：

- 成员路径检查改为直接拒绝任何原始成员路径含 `..` 分量的成员（按 `/` 拆分判断），并保留前缀内相对符号链接规则；`extract_debs` 解包完成后用 `os.walk(staging, followlinks=False)` 与 `os.path.realpath`/`os.path.commonpath` 二次核验所有符号链接，越界则清理 staging 并报错。`libnginx-mod-http-lua` 固定 URL 实测下载与摘要证据见上文说明。
- `--verify-only` 与普通准备路径改为检查目标为常规可执行文件（`is_file()` 且 `os.access(..., os.X_OK)`），并对 `nginx-lua-runtime` 额外核对 `usr/lib/nginx/modules/ngx_http_lua_module.so` 与 `ndk_http_module.so` 存在；目标或关键文件缺失时重新解包（`--verify-only` 报告缺失）。
- 清单校验显式拒绝 `.` 与 `..` 作为 archive 名（`tar`/`deb`/`archive` 顶层与 `debs` 的 `packages[]`），返回退出码 2。
- `tests/test_specialist_deps.py` 补充负向/正向回归：原始 `..` 分量与 `./usr/a -> .` 组合、FIFO/字符/块设备成员、前缀内相对 soname 符号链接、staging 符号链接 `realpath` 越界、`extract_debs` 中途失败后的 staging 清理、`.`/`..` archive 清单拒绝、非文件/不可执行目标与关键文件缺失触发重解包。
- 验证（隔离 worktree 非 root 容器，Python 3.11.18，dpkg-deb 1.21.23）：`python3 tests/run_tests.py --module test_specialist_deps` 30 项全部通过；`python3 -m py_compile tests/prepare_specialist_deps.py tests/test_specialist_deps.py`、`python3 tools/check-doc-links.py`、`python3 tools/check-audit-index.py` 均退出 0。
