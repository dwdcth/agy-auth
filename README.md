# agy-auth

`agy-auth` 是一个用于 Antigravity CLI (`agy`) 的多账号切换及凭据同步命令行工具。它直接对接本地的账号存储体系 (`~/.agy_auth`)。

---

## 1. 安装方法 

从 [GitHub Releases](https://github.com/dwdcth/agy-auth/releases) 下载对应平台的压缩包，解压后将二进制放入 `PATH` 即可：

| 平台 | 资产文件 |
| --- | --- |
| Linux x64 | `agy-auth-linux-x86_64.tar.gz` |
| Linux ARM64 (aarch64) | `agy-auth-linux-aarch64.tar.gz` |
| Linux LoongArch64 | `agy-auth-linux-loongarch64.tar.gz` |
| macOS x64 (Intel) | `agy-auth-macos-x86_64.tar.gz` |
| macOS ARM64 (Apple Silicon) | `agy-auth-macos-aarch64.tar.gz` |
| Windows x64 | `agy-auth-windows-x86_64.zip` |

```bash
# 示例：Linux x64
curl -LO https://github.com/dwdcth/agy-auth/releases/latest/download/agy-auth-linux-x86_64.tar.gz
tar -xzf agy-auth-linux-x86_64.tar.gz
install -m 755 agy-auth-linux-x86_64 ~/.local/bin/agy-auth
```

或者使用 Cargo 从源码安装：

```bash
cargo install --git https://github.com/dwdcth/agy-auth --locked
```

支持的平台：macOS x64 / ARM64、Windows x64、Linux x64 / ARM64 / LoongArch64（glibc）。
不适用于 Android / Termux 或 Alpine / musl。

Linux 切换系统凭据的行为：存在可用的 Secret Service 时优先使用（需要 `secret-tool`，
Debian/Ubuntu 包名为 `libsecret-tools`）；headless 环境没有 Secret Service 时，自动
写入 AGY CLI 的 token 文件（`~/.gemini/antigravity-cli/antigravity-oauth-token`），
无需安装额外依赖。注意：正在运行的 `agy` 会话会缓存旧凭据，切换后需重启会话生效。

凭据槽协议（对齐官方语言服务 2.35–2.41 / CLI 1.5.16–1.5.31 的二进制实证）：系统凭据
位于 keyring 服务 `gemini` 下的 `antigravity` 账号；桌面 2.39+ / CLI 1.5.25+ 的
统一会话模式改用 `antigravity-unified` 账号，以旗标文件
`~/.gemini/antigravity-unified-session` 的存在为准。读取/写入/导入自动跟随当前活跃
槽；`token: null` 的载荷视为已登出。Linux 无 Secret Service 时的文件回落链为：
`~/.gemini/jetski-standalone-oauth-token(-unified)`（桌面语言服务）→
`~/.gemini/antigravity-cli/antigravity-oauth-token`（AGY CLI）；语言服务写入
`~/.gemini/cache/antigravity-*-keyring-unavailable` 标记后的 1 小时内也会优先读文件
（keyring 内容可能已过期）。

---

## 2. 命令行参考 (CLI Subcommands)

* **列出所有已登录账号**：
  ```bash
  agy-auth list  # 或者 agy-auth ls

  # 输出结构化 JSON（含 id/index/active/email/tier/tags 等元数据，
  # 绝不包含任何 token），方便脚本或 GUI 封装调用
  agy-auth list --json
  ```

* **添加账号（支持浏览器登录）**：
  ```bash
  # 启动本地服务器捕获浏览器 OAuth 登录回调
  agy-auth add   # 或者 agy-auth login
  
  # 或者直接传入已有的 refresh_token 进行静默添加
  agy-auth add "<refresh_token>"

  # 从 stdin 传入 refresh_token（避免敏感 token 进入 shell history / ps）
  echo "$TOKEN" | agy-auth add --stdin
  ```

* **切换激活账户**：
  ```bash
  agy-auth switch <account_email_or_id> # 或者 agy-auth use <email_or_id>
  ```
  `<account>` 既可以是邮箱 / UUID，也可以是 `agy-auth list` 显示的行号
  （`switch` / `delete` / `tier` 均支持行号指定）。
  切换时会同步系统凭据及 `~/.gemini/google_accounts.json`：更新 `active`，
  将原账号加入 `old`，移除目标账号的历史记录并去重，保留其他字段。
  缓存文件使用原子替换写入（Unix 权限 `0600`）；不存在时自动创建，格式损坏时不会覆盖。
  两项同步成功后才更新本工具的当前账号；若系统凭据已写入但缓存同步失败，会明确提示重试。

* **查看当前激活的账号详情**：
  ```bash
  agy-auth current  # 或者 agy-auth whoami

  # 输出结构化 JSON（无账号时输出 null，退出码仍为 0）
  agy-auth current --json
  ```

* **给账号打标签**：
  ```bash
  # 给全部账号打 tag
  agy-auth tag --all "xxx"

  # 给指定账号打 tag，序号来自 `agy-auth list` 的 ID 列（逗号分隔）
  agy-auth tag --id 1,3,5 "xxx"

  # 直接按邮箱 / UUID / 行号定位单个账号
  agy-auth tag --account user@gmail.com "xxx"

  # 移除 tag（大小写不敏感匹配）
  agy-auth tag --account user@gmail.com --remove "xxx"

  # 空 tag = 清除目标账号的全部标签
  agy-auth tag --all ""
  agy-auth tag --id 1,3 ""
  ```
  tag 追加到账号已有标签里并自动去重（大小写不敏感）；`--id` 的序号
  对应 `list` 显示的行号，账号增删后行号会变，使用前先 `agy-auth list`
  确认。

* **查询 / 设置账号订阅级别**（free / pro / ultra）：
  ```bash
  # 自动探测所有账号的订阅级别（刷新 token 并调用 Google API）
  agy-auth tier  # 或者 agy-auth plan

  # 只探测指定账号
  agy-auth tier <account_email_or_id>

  # 手动设置（离线可用，值为 free/pro/ultra 等）
  agy-auth tier <account_email_or_id> --set ultra

  # 清除已存的级别
  agy-auth tier <account_email_or_id> --clear
  ```
  探测走 `cloudcode-pa.googleapis.com` 的 `loadCodeAssist` 端点（与
  Antigravity IDE 启动时的查询一致，只读）：优先取 `paidTier`，例如
  `g1-pro-tier` → `pro`、`free-tier` → `free`。结果持久化在账号文件里，
  `list` 的 Tier 列、`current`、交互式 `switch` 选择列表都会显示；
  `add` / `import` 新账号时会自动探测一次（失败不影响添加）。

* **删除账号**：
  ```bash
  agy-auth delete <account_email_or_id> # 或者 agy-auth remove <email_or_id>

  # 跳过交互确认（脚本 / 非交互终端下必传，否则拒绝删除）
  agy-auth delete <account> -y   # 等价于 --yes
  ```

* **退出码约定**：命令执行成功返回 `0`；任何失败（账号不存在、网络
  错误、JSON 解析失败等）都会输出 `Error: ...` 并以非零退出码结束，
  方便在脚本中用 `&&` / `$?` 判断结果。

* **导入账号**：
  ```bash
  # 交互选择：本机 Antigravity 或 JSON 文件
  agy-auth import

  # 从本机当前 Antigravity / AGY 登录态导入
  # （按顺序尝试：系统钥匙串 → CLI token 文件 → IDE state.vscdb）
  agy-auth import --local

  # 从 JSON 文件导入（支持 cockpit / agy-auth 导出格式）
  agy-auth import ./accounts.json
  ```

  JSON 示例（简化格式，可单对象或数组）：

  ```json
  [
    {
      "email": "user@gmail.com",
      "refresh_token": "1//0e...",
      "tags": ["work"],
      "notes": "optional"
    }
  ]
  ```

