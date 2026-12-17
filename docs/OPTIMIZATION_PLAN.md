# agy-auth 全栈优化改造计划 (Technical Design & Execution Plan)

> **角色分工**：本文档由技术经理（Tech Lead）制定并把控架构边界、代码审查与验收标准；各阶段任务分批派发给 Claude Code 实施，每阶段结束后均执行 `git diff` 人工级 Code Review 与自动化测试验收，发现偏差即刻纠偏，通过后再进入下一阶段。

---

## 0. 项目背景与工程红线（所有阶段必须严格遵守）

1. **架构边界**：`agy-auth` 是纯 Rust CLI 工具（无独立 Web SPA），包含：
   - **交互与分发层**：CLI 参数与终端展示 (`src/main.rs`)、内嵌 OAuth 浏览器回调 HTML 页 (`src/main.rs`)、历史遗留 Node.js npm 启动器 (`npm/bin/agy-auth`) 与发布脚本 (`scripts/release.sh`)。
   - **核心逻辑层**：OAuth 与 HTTP (`src/oauth.rs`)、本地凭据存储 (`src/storage.rs`)、Google 账号缓存 (`src/google_accounts.rs`)、跨平台系统凭据同步 (`src/credential.rs`)、多源导入 (`src/import.rs`)、IDE SQLite 注入 (`src/ide_db.rs`)、手写 Protobuf (`src/protobuf.rs`)。
2. **交叉编译零破坏红线**（参考 commit `60bf4ad`）：
   - Release 支持 6 平台：`linux-{x86_64,aarch64,loongarch64}`（`cargo-zigbuild`）、`macos-{x86_64,aarch64}`、`windows-x86_64`。
   - **严禁引入新的 C 库或 OpenSSL 依赖**；保持 `reqwest` 使用 `rustls-tls`；优先**零新增第三方 crate**，充分利用标准库与现有依赖（`tempfile`、`tokio`、`uuid`、`base64`、`rusqlite`、`serde_json` 等）。
3. **协议兼容性红线**（参考 commit `7578271` & `1d89b86`）：
   - 必须完整保留原生 Antigravity 凭据槽协议：`gemini` / `antigravity` vs `antigravity-unified`（以 `~/.gemini/antigravity-unified-session` 为准）、`token: null` 视为已登出、Linux 文件回落链（`jetski-standalone-oauth-token(-unified)` -> `antigravity-cli/antigravity-oauth-token`）及 1 小时 `keyring-unavailable` 标记行为。
   - macOS Keychain 写入保留 `-A`（因为 `agy` / language server 是独立二进制，需要无弹窗读取同一条目），仅修复其原子性问题。
4. **代码质量与验证门禁**：
   - 每个 Phase 结束后必须满足：
     - `cargo fmt --check`（不无故大面积重排未修改文件，但新改代码须符合 rustfmt）
     - `cargo clippy --locked --all-targets -- -D warnings` 零警告（如修改 `Cargo.toml` 需同步更新 `Cargo.lock` 后再验 `--locked`）
     - `cargo test --locked` 全部通过
     - 保持现有数据目录 `~/.agy_auth` 序列化格式向后兼容（不能破坏已有用户的 `accounts.json` / `accounts/<uuid>.json`）。

---

## Phase 1：P0 止血、文件安全、Protobuf 防护与核心 Bug 修复

### 目标
消除安全漏洞（明文 Token 文件过宽权限、TOCTOU 权限窗口、Windows 命令注入）、修复静默吞错与死代码 Bug、加固手写 Protobuf 防崩溃。

### 详细改造清单

#### 1.1 新增统一安全文件工具模块 — `src/fs_util.rs`（新建并在 `src/main.rs` 声明）
- `pub fn ensure_private_dir(path: &Path) -> Result<(), String>`：创建目录，在 Unix 平台将权限设为 `0o700`。
- `pub fn atomic_write_private(path: &Path, content: &[u8]) -> Result<(), String>`：
  - 确保父目录存在（但不强行修改父目录权限，避免误改 `~/.gemini` 等公共父目录）。
  - 使用 `tempfile::NamedTempFile::new_in(parent)`（Unix 下默认 `0o600`），写入内容、`sync_all()`，然后 `persist(path)` 原子替换。
  - 在 Unix 下显式确保临时文件权限为 `0o600`（防御异常配置）。
- `pub fn validate_account_id(account_id: &str) -> Result<(), String>`：
  - 拒绝空字符串、包含 `/`、`\`、`..` 或路径分隔符的 ID，防止路径遍历。

#### 1.2 本地账号存储加固 — `src/storage.rs` & `src/models.rs` & `src/google_accounts.rs`
- `storage.rs`：
  - 将内部目录定位抽成可测试的基于 `base_dir: &Path` 的函数（方便单测使用 `tempfile::tempdir()`，公共 API 仍指向 `~/.agy_auth`）。
  - `get_data_dir()`、`get_accounts_dir()` 使用 `fs_util::ensure_private_dir`（`0o700`）。
  - `save_account_index` 与 `save_account` 改为使用 `fs_util::atomic_write_private`（`0o600` 原子替换）。
  - `load_account` / `save_account` / `delete_account` 先调用 `fs_util::validate_account_id`。
  - `upsert_account`：**原地更新** `index.accounts` 中匹配的已有条目（`iter_mut().find(...)`），仅当不存在时 `push` 到末尾，保持列表行号稳定。
  - `list_accounts()`：加载单个账号文件失败时，不要完全静默，通过 `eprintln!("Warning: ...")` 提示损坏/缺失文件（避免无声漂移）。
- `models.rs`：为 `AccountIndex` 实现 `Default`。
- `google_accounts.rs`：复用 `fs_util::atomic_write_private`（保持所有既有测试 100% 通过，注意保持文件尾部 `\n`）。

#### 1.3 进程退出码、删除死代码与 Windows 浏览器打开 Bug — `src/main.rs`
- **非零退出码**：将 `main()` 的分发逻辑提取为 `async fn run(cli: Cli) -> anyhow::Result<()>`；`main()` 在捕获 `Err(e)` 时输出红色 `Error: ...` 并返回 `std::process::ExitCode::FAILURE`（成功返回 `ExitCode::SUCCESS`）。
- **修复 `delete_account` 死代码 Bug**：
  - 在调用 `storage::delete_account(&target.id)` **之前**读取 `let was_active = storage::get_current_account_id().as_deref() == Some(target.id.as_str());`。
  - 删除后若 `was_active` 为 `true`，打印明确提示：当前活跃账号已被删除，本地已无选中账号（并提醒系统 keyring 中可能仍残留旧凭据，可通过 `agy-auth switch` 切换）。删除冗余的二次加载/写入 `index`。
- **修复 Windows `open_browser` Bug**：
  - `#[cfg(target_os = "windows")]` 改用 `Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn()`（不经过 `cmd.exe` 解析，彻底避免 `&` 截断和命令注入）。

#### 1.4 手写 Protobuf 解析安全加固 — `src/protobuf.rs`
- `read_varint`：当 `shift >= 64`（或读取超过 10 字节，第 10 字节 > 1）时立即返回 `Err("Protobuf varint overflow".to_string())`，杜绝 Debug panic 和 Release 移位回绕。
- `skip_field`：
  - `wire_type == 1`：`offset.checked_add(8).filter(|&end| end <= data.len()).ok_or(...)`
  - `wire_type == 5`：`offset.checked_add(4).filter(|&end| end <= data.len()).ok_or(...)`
  - `wire_type == 2`：`usize::try_from(length)` + `content_offset.checked_add(len).filter(|&end| end <= data.len()).ok_or(...)`
- 统一所有长度切片检查（`remove_unified_topic_entry`、`unified_topic_entry_key`、`extract_refresh_token_via_sentinel`、`extract_refresh_token_from_unified_entry`、`extract_string_field`、`scan_refresh_token_strings`）使用 `checked_add` 与 `<= data.len()`，杜绝任何恶意/损坏输入触发 panic。
- 简化 `create_oauth_info_with_metadata` 中 timestamp field 1 改用 `encode_varint_field(1, expiry as u64)`；删除 `scan_refresh_token_strings` 中第 343-347 行不可达冗余代码；消除 `clippy::identity_op` 和 `clippy::needless_borrow` 警告。
- 在 `protobuf.rs` 中新增 `#[cfg(test)] mod tests`：覆盖编码/解码 round-trip、`remove_unified_topic_entry` 保留其他 sentinel、`extract_refresh_token_from_unified_oauth_token`、varint 溢出、长度越界、截断输入等用例。

#### 1.5 跨平台系统凭据加固 — `src/credential.rs`
- **macOS**：去掉写入前的 `delete-generic-password`，改为在 `add-generic-password` 中增加 `-U` 参数实现原子更新（保留 `-A` 并保留注释说明原因）。
- **Windows**：
  - 将 `FileTime`、`CredentialW`、`extern "system"` 和常量统一抽取到 `#[cfg(target_os = "windows")] mod win_cred` 中，消除读写双份拷贝。
  - 写入分支去掉 `CredWriteW` 前多余的 `CredDeleteW`；用 `u32::try_from(secret.len())` 替代直接 `as u32`。
  - 读取分支为 `credential_ptr` 封装 RAII `Drop` guard 确保 `CredFree` 必然释放。
- **Linux**：
  - `keyring_marker_fresh()`、`marker_fresh()`、`KEYRING_MARKER_TTL_SECS` 加上 `#[cfg(target_os = "linux")]` 消除非 Linux 平台 `dead_code` 警告；`keyring_marker_fresh()` 改为只检查**当前活跃槽** `active_keyring_account()` 对应的 `*-keyring-unavailable` 标记。
  - `write_token_profile_file`：使用 `fs_util::atomic_write_private`（消除 `0644 -> 0600` TOCTOU 窗口与非原子截断）；对 `~/.gemini/antigravity-cli` 目录调用 `ensure_private_dir`（`0o700`），但写入 `~/.gemini/jetski-standalone-oauth-token*` 时**仅 `create_dir_all` 不改动 `~/.gemini` 权限**。
  - `write_antigravity_system_credential` 写入活跃 LS fallback 文件失败时输出 `eprintln!("Warning: ...")` 而非 `let _ = ...`。
  - `read_credential_fallback_files()` 改为尝试解析每个非空文件：如果某个候选文件解析为 `Ok(None)`（即 `{"token": null}` 已登出），继续尝试下一个候选文件，直到找到有效凭据或全部耗尽。
  - `secret-tool` lookup 和 store 增加子进程超时保护（如 10 秒，轮询 `try_wait()`，超时后 `kill()` + `wait()` 并返回超时错误，防止无 GUI/锁死 keyring daemon 时永久卡住）。
- 补充 `credential.rs` 单元测试（至少覆盖多文件 fallback 跳过 `token: null`、marker TTL 校验）。

### Phase 1 验收标准
- `cargo test --locked` 全部通过（含新增 `protobuf` 与 `credential` 测试）
- `cargo clippy --locked --all-targets -- -D warnings` 零警告（或仅剩后续 Phase 清理的模块外项，优先全部清零）
- 失败命令返回退出码 `1`，成功返回 `0`

---

## Phase 2：OAuth 协议升级（PKCE）、HTTP 复用与超时、回调服务与批量并发

### 目标
彻底消除网络挂死和性能瓶颈，补齐 RFC 8252/7636 PKCE 安全标准，加固本地 OAuth 回调服务器与内嵌 HTML，消除冗余网络与磁盘 I/O。

### 详细改造清单

#### 2.1 OAuth 客户端与 PKCE — `src/oauth.rs`
- **全局单例 `reqwest::Client`**：使用 `std::sync::OnceLock<reqwest::Client>` 构造共享客户端，配置 `.connect_timeout(Duration::from_secs(10))` 与 `.timeout(Duration::from_secs(30))`，所有 OAuth/UserInfo/Tier 请求复用连接池。
- **环境变量健壮性**：`GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` 仅在非空（`trim()` 非空）时覆盖内置默认值。
- **纯 Rust 零依赖 PKCE (`S256`)**：
  - 新增 `pub struct PkcePair { pub verifier: String, pub challenge: String }` 与 `pub fn generate_pkce() -> PkcePair`：使用 2 个 `uuid::Uuid::new_v4()` 的 32 字节（OS CSPRNG）做 `URL_SAFE_NO_PAD` 编码生成 43 字符 `verifier`；内置纯 Rust FIPS 180-4 SHA-256 计算 `challenge = URL_SAFE_NO_PAD(SHA256(verifier))`。
  - `get_auth_url(redirect_uri: &str, state: Option<&str>, code_challenge: Option<&str>)`：当提供 `code_challenge` 时附加 `code_challenge` 与 `code_challenge_method=S256`。
  - `exchange_code(code: &str, redirect_uri: &str, code_verifier: Option<&str>)`：当提供 `code_verifier` 时在表单参数中附加 `code_verifier`。
  - 新增单元测试：验证内置 SHA-256（NIST 标准向量 `""`、`"abc"`）及 PKCE RFC 7636 Appendix B 标准测试向量。
- **Token 刷新完善**：
  - `ensure_fresh_token` 返回 `Result<(TokenData, bool), String>`（`bool` 表示是否实际向远端刷新了 token）。
  - 刷新时若 `response.refresh_token` 返回非空新值，优先保存新的 `refresh_token`，否则沿用旧值。
- 清理 `oauth.rs` 中 clippy 警告（`useless_vec`、`len_zero`）。

#### 2.2 本地 OAuth 回调服务器与内嵌 HTML 改造 — `src/main.rs`
- **连接隔离与防阻塞**：
  - `accept_and_extract_code` 对每个 `accept()` 到的连接使用 `tokio::spawn`（或带 `tokio::time::timeout(Duration::from_secs(5), ...)`）读取 HTTP 请求，避免浏览器 preconnect 空连接阻塞后续真实回调！通过 `tokio::sync::oneshot` 或 `mpsc` 渠道将最终结果（`Ok(code)` 或致命错误如 OAuth `error=access_denied`）回传给主监听循环。
  - 循环读取直到见到 `\r\n\r\n` 或达到 16KB 上限；正确处理 `bytes_read == 0`。
- **完整 OAuth 回调状态处理**：
  - 识别 `?error=...&error_description=...`（如 `access_denied`）：立刻返回友好的错误 HTML 页面（含 HTML 转义防 XSS），并立即结束等待返回清晰错误给终端，不再死等 5 分钟。
  - `state` 不匹配：返回 400 错误 HTML 页面，但**继续等待**后续合法回调，不被旧标签页误触中断。
  - 成功/错误 HTML 响应补齐准确的 `Content-Length` 头、统一简洁现代样式与语言风格（英文或中英双语一致），明确提示用户可关闭标签页返回终端。
- **消除 `add_account` 冗余请求与磁盘重读**：
  - `run_interactive_login()` 返回 `TokenResponse`（含刚换到的 `access_token`、`refresh_token`、`expires_in`、`id_token`、`oauth_client_key`），`add_account` 直接复用该 `TokenResponse` 调 `get_user_info` 并落盘，不再多打一次 `refresh_access_token`！
  - `upsert_account` 已返回 `mut account`，直接对其做 tier 检测，去掉多余的 `storage::load_account(&account.id)`。
- **`refresh_account_tier` 持久化修复**：
  - 若 `ensure_fresh_token` 返回 `refreshed == true`，先将刷新后的 token 保存（或在 `fetch_tier` 失败时仍保存新 token），防止轮换后的 token 丢失。

#### 2.3 `tier` 与 `import` 批量有界并发 — `src/main.rs` & `src/import.rs`
- **`tier_command` 多账号探测**：
  - 使用 `tokio::sync::Semaphore`（并发度 `5`）+ `tokio::task::JoinSet` 并发执行多账号探测，收集结果后按原账号顺序汇总打印（或者每完成一个打印并最终汇总）。
  - 注意单账号只操作各自的 `accounts/<id>.json`（无共享索引写竞争）。
- **`import_from_json_content` 批量导入**：
  - 网络阶段（refresh + userinfo + best-effort tier）使用 `Semaphore`（并发度 `5`）并发执行；
  - 落盘阶段集中串行写入账号文件并一次性批量更新 `accounts.json`（每账号仅写 1 次账号 JSON，全部完成后写 1 次索引 JSON），彻底消除并发写索引竞态与 O(N) 重复写盘。

### Phase 2 验收标准
- `cargo test --locked` 全部通过（含 SHA-256 + PKCE 向量测试、回调请求解析测试）
- `cargo clippy --locked --all-targets -- -D warnings` 零警告
- 确认交互登录链路不再有二次 `refresh_access_token` 调用

---

## Phase 3：CLI 交互体验、`import.rs` 与 `ide_db.rs` 深化优化

### 目标
统一 CLI 心智模型与脚本友好度，修复导入邮箱错配与重复解析，加固 IDE SQLite 读写事务与路径发现。

### 详细改造清单

#### 3.1 CLI 交互一致性与新能力 — `src/main.rs`
- **统一账号解析器 `resolve_account<'a>(accounts: &'a [Account], reference: &str) -> anyhow::Result<&'a Account>`**：
  - 匹配顺序：
    1. 精确 UUID (`acc.id == reference`)
    2. 忽略大小写 Email (`acc.email.eq_ignore_ascii_case(reference)`)
    3. 1-based 行号（`reference.parse::<usize>()` 在 `1..=accounts.len()` 内，与 `agy-auth list` 的 `ID` 列完全一致）
  - `switch`、`delete`、`tier` 全部复用 `resolve_account`，消除三处重复 `.find()`。
- **`add --stdin` 安全传入 Token**：
  - `Add` 增加 `#[arg(long, conflicts_with = "refresh_token")] stdin: bool`，支持 `echo "$TOKEN" | agy-auth add --stdin`，避免敏感 token 进入 shell history 和 `ps`。
- **`delete --yes / -y` 交互确认**：
  - `Delete` 增加 `#[arg(long, short = 'y')] yes: bool`。未传 `-y` 且处于交互终端（`std::io::IsTerminal`）时用 `dialoguer::Confirm` 确认后再删；非交互环境未传 `-y` 时给出明确提示并退出失败（防止误删）。
- **`tag` 增强**：
  - 增加 `#[arg(long)] remove: bool` 支持从目标账号移除指定单个 tag（大小写不敏感匹配）；
  - 保持既有 `--all`、`--id 1,3,5` 和空串清空行为完全兼容，新增 `--account <email_or_id>` 可直接按邮箱/UUID 打标。
- **`list --json` 与 `current --json`**：
  - 输出结构化 JSON（包含 `id`, `index`, `active`, `email`, `name`, `tier`, `tier_name`, `tags`, `notes`, `created_at`, `last_used`，**绝不包含 `access_token` / `refresh_token` / `id_token`**），方便脚本或 GUI 封装调用。
- **交互细节打磨**：
  - `switch` 交互选择列表增加 `[Active]` 绿色高亮与 `[tags]` 展示；切换成功后输出提示：`Note: Restart any running agy session for the new credentials to take effect.`
  - `import` 交互输入路径时，去除首尾成对单/双引号并展开开头的 `~/`。
  - 修复 `list_accounts` 中 `Table::new(display_list).to_string()` 的 clippy 警告。

#### 3.2 导入模块重构与纠偏 — `src/import.rs`
- **邮箱权威性修正**：`import_from_refresh_token` 以 Google OAuth 返回的 `user_info.email` 为权威邮箱；若调用方提供的 `email_hint` 非空且与 `user_info.email` 不一致（忽略大小写），返回/记录一条 warning（提示文件里的邮箱与 token 实际所属账号不一致，已采用实际邮箱），杜绝错配覆盖。
- **单次 JSON 解析与清洗统一**：
  - `collect_import_entries` 统一先解析一次为 `serde_json::Value`，再支持数组/单对象提取（兼顾简化格式、完整 `Account` 格式、`refreshToken` 驼峰格式），不再连续调用 5 次 `serde_json::from_str`。
  - 所有分支统一做 `refresh_token.trim()`、去重、以及 `tags` 去空白/大小写不敏感去重。
  - `apply_metadata` 合并已有 tags（大小写不敏感去重追加），不再粗暴覆盖原有标签。
- **消除重复的本地凭据文件读取**：
  - 将本地 CLI/LS token 文件探测逻辑收口（复用到 `credential.rs` 提供的统一路径列表与解析函数，包含 `.gemini/antigravity/antigravity-oauth-token` 兼容路径），避免 Linux 下同一批文件读两遍。
- **IDE DB 只读打开**：`read_ide_db_refresh_token` 改用 `rusqlite::Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)` 并设置 `busy_timeout(Duration::from_secs(3))`。
- **解耦输出**：尽量减少库函数内部硬编码 `println!`，将必要进度/告警信息通过结构化返回值（如 `ImportSummary` 增加 `warnings: Vec<String>`）交由 `main.rs` 渲染。

#### 3.3 IDE SQLite 注入加固 — `src/ide_db.rs` & `src/main.rs`
- **多平台路径补全**：
  - macOS：依次探测 `Library/Application Support/Antigravity IDE/...` 和 `Library/Application Support/Antigravity/...`。
  - Linux：优先检查 `$XDG_CONFIG_HOME`（非空时），再 fallback `~/.config`，依次探测 `Antigravity IDE` 和 `Antigravity`。
  - Windows：保持 `Antigravity IDE` 和 `Antigravity` 探测。
- **事务与锁超时**：`inject_account_to_ide_db` 设置 `conn.busy_timeout(Duration::from_secs(3))`，使用 `conn.unchecked_transaction()` 或 `mut conn; let tx = conn.transaction()?;` 在单个事务中原子更新 `oauthToken`、`userStatus`、`antigravityOnboarding`，最后 `tx.commit()`。
- **保留 `userStatus` 其他 Sentinel**：与 `oauthToken` 保持一致——先查询现有 `antigravityUnifiedStateSync.userStatus`，decode 后仅移除 `userStatusSentinelKey`，再追加新条目，避免清空 IDE 同 key 下其他状态。
- **暴露错误告警**：`src/main.rs` 中不再 `let _ = ide_db::inject_account_to_ide_db(...)`，改为失败时打印 `Warning: Failed to sync Antigravity IDE database (...); close IDE and retry if needed.`（不阻断 CLI 切换成功）。

### Phase 3 验收标准
- `cargo test --locked` 全部通过
- `cargo clippy --locked --all-targets -- -D warnings` 零警告
- 手动验证 `--help` 与子命令参数兼容无回归

---

## Phase 4：测试覆盖补齐、构建体积瘦身、脚本与 CI 治理

### 目标
为所有核心无测模块补齐高置信度单元测试，精简依赖与 Release 二进制体积，修复遗留脚本与 CI 盲区。

### 详细改造清单

#### 4.1 补齐核心单元测试
- `src/storage.rs`：
  - 基于临时目录测试 `upsert_account`（新增 + 原地更新保持顺序）、`load/save/delete`、Unix 目录 `0700` / 文件 `0600` 权限验证、非法 `account_id` 路径遍历拦截、删除当前活跃账号清空 `current_account_id`、损坏账号文件跳过不崩。
- `src/import.rs`：
  - 测试简化格式单对象/数组、完整 `Account` 格式、驼峰 `refreshToken`、文件名 `_at_` fallback、重复 `refresh_token`（含首尾空格）去重、tags 合并去重。
- `src/ide_db.rs`：
  - 使用临时 SQLite 文件创建 `ItemTable`，测试 `inject_account_to_ide_db` 后能正确保留原有其他 sentinel（包括 `oauthToken` 与 `userStatus`），并用 `protobuf::extract_refresh_token_from_unified_oauth_token` 回读出完全一致的 `refresh_token`。
- `src/main.rs`：
  - 测试 `resolve_account`（UUID / 忽略大小写 Email / 1-based 行号 / 越界报错）、OAuth 回调 query 解析与 HTML 转义、路径 `~/` 与引号清洗。

#### 4.2 依赖瘦身与 Release 优化 — `Cargo.toml` & `Cargo.lock`
- 将 `tokio = { version = "1.0", features = ["full"] }` 精简为最小所需 feature 集（如 `["macros", "rt", "rt-multi-thread", "net", "io-util", "time", "sync"]` 或使用 `current_thread` 时去掉 `rt-multi-thread`；以全部测试和并发行为稳定通过为准）。
- 添加 Release Profile 优化：
  ```toml
  [profile.release]
  lto = "thin"
  codegen-units = 1
  strip = true
  ```
- 运行 `cargo check` 同步 `Cargo.lock`，再以 `cargo test --locked` 与 `cargo build --locked --release` 验证。

#### 4.3 发布脚本与遗留 npm 启动器修复 — `scripts/release.sh`, `npm/bin/agy-auth`, `scripts/test-launcher.cjs`
- `scripts/release.sh`：
  - 增加工作区干净检查（`git status --porcelain` 非空则中止）。
  - 改为从 `Cargo.toml` 读取并递增 patch 版本（对齐当前 Cargo-only 发布流程，不再被停在 `1.0.7` 的 `package.json` 倒退版本号）。
  - 把危险的 `git add .` 改为显式 `git add Cargo.toml Cargo.lock`。
  - 增加 `cargo clippy --locked --all-targets -- -D warnings` 检查。
- `npm/bin/agy-auth`（不删除 `npm/` 目录，仅修明显缺陷）：
  - 增加 `child.on('error', ...)` 报错退出 `1`。
  - `child.on('close', (code, signal) => ...)` 正确处理信号终止退出码（`code === null` 时按非零退出，不再 `process.exit(0)`）。
  - 转发 `SIGINT` / `SIGTERM` 到子进程。
  - 更新 `scripts/test-launcher.cjs` 验证信号退出与 `error` 事件处理并确保 `node scripts/test-launcher.cjs` 通过。

#### 4.4 CI 加固与文档同步 — `.github/workflows/ci.yml`, `README.md`
- `.github/workflows/ci.yml`：
  - `test` job 增加 `cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings` 与 `node scripts/test-launcher.cjs`。
  - 新增 `check-cross-os` job（矩阵 `macos-latest`、`windows-latest`），执行 `cargo check --locked --all-targets`（和 `cargo test --locked`），确保平台条件编译代码在每次 PR 都被验证。
- `README.md`：
  - 补充新增选项说明（`add --stdin`、`delete -y`、`tag --remove` / `--account`、`list/current --json`、行号支持及非零退出码说明）。

### Phase 4 验收标准
- `cargo fmt --check` 通过
- `cargo clippy --locked --all-targets -- -D warnings` 零警告
- `cargo test --locked` 全部通过（单测数量大幅提升，核心模块全覆盖）
- `cargo build --locked --release` 编译成功并核对产物体积与基本 CLI 冒烟测试
- `node scripts/test-launcher.cjs` 通过

---

## 执行记录与评审追踪表（由技术经理维护）

| Phase | 状态 | Claude Code 执行 | Tech Lead Review & 纠偏记录 | 验收结果 |
| --- | --- | --- | --- | --- |
| Phase 1 | ✅ 已签收 | 完成 1.1~1.5 全部改造 + 28 个新增单测 | 纠偏 3 处：Linux `secret-tool lookup` 超时回落文件、`store` 断管必 reap 保留 stderr、`validate_account_id` 拦截空白/控制字符 | ✅ 41 passed，改动文件 0 clippy 警告 |
| Phase 2 | ✅ 已签收 | 完成 2.1~2.3（OnceLock Client/超时、零依赖 PKCE S256、并发回调服务、tier/import 并发与批量落盘）+ 21 个新单测 | 纠偏 4 处：回调服务器从 `oneshot` 假并发改为 `mpsc + select!` 真并发并补保持连接测试、`OAuthError` 校验 `state`、`sha256` 改 `chunks_exact`、`upsert` 保留已有 `name` | ✅ 62 passed，全仓库 0 clippy 警告 |
| Phase 3 | ✅ 已签收 | 拆分为 3A（`ide_db` 事务/多平台路径/sentinel、`import` 邮箱权威性/单次解析/只读 SQLite、`storage` tags 合并）+ 3B（`resolve_account`、`--json`、`add --stdin`、`delete -y`、`tag --remove/--account`、IDE 告警） | 3A Review 纠偏 2 处：非 Linux 候选文件优先顺序恢复、空顶层 `refresh_token` 防短路；3B 1 处小抛光（空列表 `1-0` 文案）并入 Phase 4 | ✅ 74 passed，fmt/clippy 全绿 |
| Phase 4 | ✅ 已签收 | 完成 2 处前置抛光 + 7 项新增单测 + 精简 `tokio` 与 Release Profile 优化（`Cargo.lock` 净减 59 行，产物 6.2 MiB）+ 修复 `release.sh` 与 npm 启动器 + 加固多平台 CI 与 README | 独立复跑全部 6 道门禁与隔离 HOME 端到端冒烟，均零警告零失败 | ✅ 81 passed，fmt/clippy/release/launcher 全绿 |
