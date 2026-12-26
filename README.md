# Agy_Fix — Antigravity language_server 地区锁修复

Antigravity 2.0（x64，已实测 2.40.0 / 2.43.1）的 `language_server.exe` 有两层地区锁。本工具自动处理这两层锁，全部为等长字节替换，可逐字节还原。

## 两层门控

| 层 | 位置 | 说明 |
|---|---|---|
| ① `hasValidAuth` (manager gate) | 代码段 | 2.40 把 token 加载从 disp8（`48 8b <reg> 24`）改成了 disp32（`48 8b 94 24 ....`），旧签名匹配失败。本工具对 disp32 位移通配，同时兼容 2.40 的 `[rsp+0x90]` 与后续版本的 `[rsp+0x88]` 等变体，并保留 2.39 及更早的 disp8 签名。 |
| ② unified sign-in 拒绝 | 数据段字面量 + 代码段 | Google 服务端返回 `license_required`，客户端按字段名比较。本工具做等长长重命名：`license_required → licenxe_required`（含 JSON `licenseRequired`）、`ineligible → inexigible`（全部出现位置，2.40 为 30 处、2.43.1 为 26 处），并在签名存在时处理 `plans` 拒绝跳转（`jne` → 6× `nop`；2.40 有，2.43.1 已无此签名）。 |

## 用法

需要 Python 3.9+（只用标准库）。

```powershell
# 查看状态（自动查找安装路径）
python agy_fix.py status

# 打补丁（先备份，后写入，写完自动校验）
python agy_fix.py patch

# 先预演，不写文件
python agy_fix.py patch --dry-run

# 从 .agybak 还原
python agy_fix.py restore

# 诊断：检查客户端门控 + 读取 language_server.log 里的服务端拒绝记录
python agy_fix.py doctor

# 手动指定二进制路径
python agy_fix.py --path "C:\...\language_server.exe" status
```

或直接双击 `patch.cmd` / `status.cmd` / `restore.cmd` / `doctor.cmd`——它们会自动探测可用的 Python 3（PATH、py、常见安装路径、本机已有的 venv）。

## 备份与还原

- 首次打补丁前会在同目录创建 `language_server.exe.agybak`（原始未打补丁字节）。
- 已存在 `.agybak` 时不会被覆盖（避免把已打补丁的字节写进原始备份）。
- `restore` 从 `.agybak` 逐字节恢复。
- 所有修改等长：文件大小、PE 偏移、节布局均不变。

## 重要：客户端补丁不够时

如果 `doctor` 显示日志中有：

```
refusal="Your current account is not eligible for Antigravity, because it is not currently available in your location."
failure_kind=license_required
```

这是 Google 服务端按出口 IP / 账号地区给出的判定，**客户端补丁无法绕过**。需要：

- 让 `daily-cloudcode-pa.googleapis.com`、`cloudcode-pa.googleapis.com`、`aicode.googleapis.com` 等域名走支持地区的出口（VPN 或 geo-DNS），或
- 更换地区合规的 Google 账号。

## 测试

测试只在临时副本上运行，不会修改真实文件：

```powershell
python test_agy_fix.py
```

测试覆盖：原始未打补丁检测 → 打补丁（文件大小不变、按二进制内容计算的差异字节数、备份创建）→ 重复打补丁为 no-op → 还原逐字节一致 → 已打补丁检测为 no-op → partial 状态补齐 → dry-run 不写文件。

## 适配记录

- **2.40.0 (2026-12-12)**：auth disp32 `[rsp+0x90]` 签名修复；第二层 `ineligible` 30 处、`license_required`/`licenseRequired` 4 处、`plans` 跳转。
- **2.43.1 (2026-12-26)**：auth disp32 位移变为 `[rsp+0x98]`，通配签名仍唯一匹配（`0x2588002`）；`ineligible` 26 处；`plans` 门控签名不再存在（脚本按可选门控跳过，状态显示 `unknown`，不影响整体 `patched`）。

## 文件

| 文件 | 说明 |
|---|---|
| `agy_fix.py` | 核心工具（单文件、纯标准库） |
| `test_agy_fix.py` | 自测脚本（只碰临时副本） |
| `patch.cmd` / `status.cmd` / `restore.cmd` / `doctor.cmd` | 双击封装，自动找 Python |

## 来源与致谢

签名与思路来自社区（均已在本地用真实二进制验证）：

- [trustybird/AvenCores-open-antigravity-patcher](https://github.com/trustybird/AvenCores-open-antigravity-patcher)（GPL-3.0）：`MANAGER_GATE_X64` 2.40 disp32 修复（上游 PR #24 未合并）
- [trustybird/agy-unlock](https://github.com/trustybird/agy-unlock)：第二层门控（`ineligible → inexigible`、`license_required → licenxe_required`、`plans` 跳转）
- [ZyphrZero/AgDeck](https://github.com/ZyphrZero/AgDeck)：disp32 位移动态宽匹配的验证
- 社区 Issue #23 / PR #24：2.40 签名分析（上游未合并的 PR #24 正是本修复）
