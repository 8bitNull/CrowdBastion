# 验收报告模板

本文件是后续新增 `docs/audit/YYYY-MM-DD-主题.md` 的最小模板，不记录任何验收结论。使用方式：复制到 `docs/audit/` 下按日期与主题命名的新文件，逐项填写并把占位内容替换为真实结果；不要直接把本文件当作报告修改。

说明：`tools/check-audit-index.py` 统计“未索引报告”时排除 `README.md` 与本模板，本文件自身不需要被索引。

## 1. 基本信息

- **日期**：YYYY-MM-DD
- **基线提交**：`<commit>`（说明是否包含未提交改动）
- **版本**：`VERSION` 内容或分支状态
- **环境**：操作系统／内核／架构、执行用户（root 或非 root）、是否隔离环境（临时目录、命名空间、客机、容器）

## 2. 范围

- **触发条件与行为变化**：本次验证对应的改动或问题（对应 `docs/optimization-boundary.md` 第 7 节的允许范围）。
- **覆盖内容**：逐项列出验证的功能、路径或回归模块。
- **明确未覆盖的边界**：真实 VPS／公网、生产服务、未安装组件、因环境条件跳过的用例；不得用单测通过替代现场验收。

## 3. 执行命令

```bash
# 按实际执行顺序列出命令（含环境变量与工作目录）
python3 tests/run_tests.py --module test_example
```

## 4. 结果

| 项目 | 命令／入口 | 结果 | 说明 |
| --- | --- | --- | --- |
| 回归 | `--module test_example` | N 项通过／N 跳过／0 失败 | 时长与范围 |
| 文档与索引检查 | `python3 tools/check-doc-links.py`、`python3 tools/check-audit-index.py` | 0 问题 | 涉及文档改动时填写 |
| 现场／专项（如适用） | `verify_*.py` | 通过／未验证 | 版本与摘要 |

只写实际执行得到的结果；未执行的检查写“未执行”，跳过项写明原因与数量。

## 5. 失败轮次保留

按时间顺序记录复现失败、修复过程与复验结果（RED → 修复 → GREEN）。失败日志摘要、错误信息与修正点保留原文，不删除失败轮次；原始日志仅在本地归档时注明“本地归档”，不写主机配置或凭据。

## 6. 未覆盖边界与后续

列出本次仍未验证的事项、依赖的本地资源（如 `/tmp` 归档、官方发布包、`CROWDSEC_TEST_RELEASE`、`CROWDBASTION_TEST_NGINX`）以及需要人工或真实现场跟进的条目；与 `docs/audit/acceptance-checklist.md` 相关的阻断项写明确状态。

## 7. 索引更新

- [ ] 已在 `docs/audit/README.md` 追加本报告条目（只新增，不改写已有条目），或已在 `docs/README.md`、`docs/verification.md`、`readme.md` 之一以相对链接引用。
- [ ] 已运行 `python3 tools/check-audit-index.py` 并返回 0。
- [ ] 已运行 `python3 tools/check-doc-links.py` 并返回 0（涉及文档改动时）。
