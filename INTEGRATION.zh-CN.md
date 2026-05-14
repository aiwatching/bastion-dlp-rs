# 集成指南 — `bastion-dlp`

> 一个可嵌入的 Rust DLP(数据防泄漏)库,专为 MCP server 输出脱敏设计
> (也适用于任何把文本返回给 LLM 的 Rust 服务)。一次加载 YAML 规则,
> 在返回 tool result 前调用 `redact()` 即可。无需独立服务。
>
> English version: [INTEGRATION.md](./INTEGRATION.md)

---

## 1. 你拿到的是什么

| | |
|---|---|
| **Crate 名** | `bastion-dlp` |
| **仓库** | https://github.com/aiwatching/bastion-dlp-rs |
| **规则包仓库** | https://github.com/aiwatching/bastion_signature/tree/v0.1/patterns |
| **License** | Apache-2.0 |
| **当前版本** | v0.1.0 |

> 本 crate **不内置生产规则**,规则在另一个 `bastion_signature` 仓库,
> 这样规则更新和代码版本可以解耦。

---

## 2. 5 分钟快速上手

### 2.1 加依赖

```toml
# Cargo.toml
[dependencies]
bastion-dlp = { git = "https://github.com/aiwatching/bastion-dlp-rs", tag = "v0.1.0" }
```

### 2.2 拉规则包

```bash
mkdir -p patterns
curl -L https://raw.githubusercontent.com/aiwatching/bastion_signature/v0.1/patterns/high-confidence.yaml -o patterns/high-confidence.yaml
curl -L https://raw.githubusercontent.com/aiwatching/bastion_signature/v0.1/patterns/validated.yaml      -o patterns/validated.yaml
curl -L https://raw.githubusercontent.com/aiwatching/bastion_signature/v0.1/patterns/context-aware.yaml  -o patterns/context-aware.yaml
```

> 另外还有 3 种方式拉规则(submodule、单独 clone、自己写) — 见 §6。

### 2.3 跑一次

```rust
// src/main.rs
use bastion_dlp::Engine;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::from_yaml_dir("./patterns")?;
    let r = engine.redact("contact me at alice@example.com or sk-ant-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    println!("{}", r.redacted);
    Ok(())
}
```

```text
$ cargo run
contact me at [EMAIL_ADDRESS] or [ANTHROPIC_API_KEY]
```

完事。

---

## 3. 集成到 MCP server

本 crate **与 MCP 协议无关**,不绑定 `rmcp` / `mcp-sdk-rs` 等任何框架。
你只需要在准备返回 tool result 之前,对那个字符串调一下
`engine.redact()`。

### 3.1 推荐用法:共享 `Arc<Engine>`

启动时构建一次,跨所有 handler 共享。

```rust
use bastion_dlp::Engine;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub dlp: Arc<Engine>,
}

impl AppState {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            dlp: Arc::new(Engine::from_yaml_dir("./patterns")?),
        })
    }
}
```

`Engine` 实现了 `Send + Sync`,克隆 `Arc` 开销极小。

### 3.2 包一个 tool handler

```rust
async fn list_customers(state: &AppState, args: ListArgs) -> Result<String, Error> {
    let raw = db::query_customers(&args).await?;   // 可能含邮箱、SSN 等
    let result = state.dlp.redact(&raw);
    Ok(result.redacted)
}
```

### 3.3 常见坑

| 坑 | 现象 | 解决 |
|---|---|---|
| 每个 handler 里都加载一次规则 | 首次请求慢、内存浪费 | 启动时构建一次,`Arc` 共享 |
| 把整个 JSON 当字符串脱敏 | 能工作 — 但数组/对象内的值是按字符串匹配,不识别 key | v0.1 可接受;带 `requireContext` 的规则会用上下文文本 |
| 流式响应忘记脱敏 | 敏感数据分块泄漏 | 缓冲或在 stream 结束时一次性脱敏(目前没有 streaming API) |

### 3.4 看看脱敏掉了什么

`redact()` 同时返回脱敏后的字符串和命中明细:

```rust
let r = state.dlp.redact(&raw);
for f in &r.findings {
    tracing::info!(
        pattern = %f.pattern_name,
        category = %f.pattern_category,
        offset = f.start,
        len = f.value.len(),
        "DLP redacted",
    );
}
return r.redacted;
```

**不要打 `f.value`** — 那是原始密文。

---

## 4. API 速查

```rust
pub struct Engine { /* ... */ }

impl Engine {
    pub fn from_yaml_dir<P: AsRef<Path>>(dir: P) -> Result<Self>;
    pub fn from_yaml_file<P: AsRef<Path>>(path: P) -> Result<Self>;
    pub fn pattern_count(&self) -> usize;
    pub fn scan(&self, text: &str) -> Vec<Finding>;
    pub fn redact(&self, text: &str) -> RedactResult;
}

pub struct Finding {
    pub pattern_name: String,
    pub pattern_category: String,
    pub value: String,         // 命中的子串(原始密文!)
    pub start: usize,          // 字节偏移
    pub end: usize,            // 字节偏移(不含)
}

pub struct RedactResult {
    pub redacted: String,
    pub findings: Vec<Finding>,
}
```

**脱敏占位格式:** `pattern_name.replace('-', '_').to_uppercase()`,外面套 `[...]`。
示例:`openai-api-key` → `[OPENAI_API_KEY]`,`credit-card` → `[CREDIT_CARD]`。

**重叠命中:** 起点靠前的赢,后者会被静默丢弃。

---

## 5. 规则 schema

完整 schema 见[官方文档][schema]。本 crate 实现的是以下子集:

| 字段             | 必填 | 说明 |
|------------------|------|------|
| `name`           | 是   | 决定占位符文本 |
| `category`       | 是   | 自由标签 |
| `regex`          | 是   | 用 `fancy-regex` 编译(支持 lookahead / lookbehind) |
| `flags`          | 否   | 支持 `i` / `m` / `s` / `x`;`g` 被忽略(本库总是遍历) |
| `description`    | 是   | 自由描述 |
| `validator`      | 否   | 内置:`luhn`、`ssn` |
| `requireContext` | 否   | 命中点 ±200 字符范围内必须出现其中一个词,否则丢弃 |
| `contextVerify`  | 否   | **v0.1 仅解析不执行**(no-op) |

[schema]: https://github.com/aiwatching/bastion_signature/blob/v0.1/patterns/schema.yaml

### 自定义规则

```yaml
# patterns/custom.yaml
patterns:
  - name: my-internal-token
    category: high-confidence
    regex: 'INT-[A-Z0-9]{24}'
    flags: g
    description: 内部服务 token

  - name: employee-id
    category: context-aware
    regex: '\bE\d{6}\b'
    flags: g
    description: 员工号
    requireContext:
      - employee
      - staff
      - 员工
      - HR
```

把文件丢到 `patterns/` 目录,`from_yaml_dir` 会自动加载。

---

## 6. 规则包的 4 种获取方式

### 方式 A. 直接复制文件(最简单)

见 §2.2。适合:试用、小项目。

### 方式 B. Git submodule(随上游同步)

```bash
git submodule add -b v0.1 https://github.com/aiwatching/bastion_signature.git \
    patterns/bastion_signature
```

```rust
Engine::from_yaml_dir("patterns/bastion_signature/patterns")?
```

上游有更新时:`git submodule update --remote`。

### 方式 C. 单独 clone

```bash
git clone -b v0.1 https://github.com/aiwatching/bastion_signature \
    ~/.local/share/bastion_signature
```

```rust
Engine::from_yaml_dir(
    dirs::data_local_dir().unwrap().join("bastion_signature/patterns"),
)?
```

### 方式 D. 只用自己写的 YAML

完全不要 `bastion_signature`,自己在 `./patterns/` 里写规则。本 crate
不关心规则来自哪里。

---

## 7. 测试你的集成

### 7.1 给脱敏层写单元测试

```rust
// tests/dlp.rs
use bastion_dlp::Engine;

fn engine() -> Engine {
    Engine::from_yaml_dir("./patterns").unwrap()
}

#[test]
fn email_is_redacted() {
    let r = engine().redact("contact alice@example.com please");
    assert!(!r.redacted.contains("alice@example.com"));
    assert_eq!(r.findings.len(), 1);
}

#[test]
fn clean_text_passes_through() {
    let r = engine().redact("nothing to see here");
    assert_eq!(r.findings.len(), 0);
    assert_eq!(r.redacted, "nothing to see here");
}
```

跑:`cargo test`。

### 7.2 手动测试一段字符串

最快的方式:

```bash
cargo run --example mcp_redact   # 在 bastion-dlp-rs checkout 内
```

或者在你自己项目里写个小 binary,从 stdin 读,打印脱敏后的输出。

### 7.3 规则没命中?排查清单

1. 规则有 `requireContext`?测试文本 ±200 字符内得出现其中一个上下文词。
2. 规则带 validator(如 `credit-card` 用 `luhn`)?测试号码必须通过校验。
3. 正则用了 `(?<!...)` / `(?!...)`?能用 — 本库基于 `fancy-regex`。
4. 大小写不敏感?检查规则有没有 `flags: gi`。

---

## 8. 本 crate 目前**没有**的能力

对比完整的 Node.js 引擎(`bastion/src/dlp/`):

- ❌ 不抽取结构化字段(不遍历 JSON key)
- ❌ 没有 Shannon 熵的通用密钥检测
- ❌ 没有 AI 复核(LLM 二次验证)
- ❌ `contextVerify` 仅解析,不执行
- ❌ 没有流式 API — 只接收 `&str`,返回 `String`
- ❌ 规则不能热加载 — 改了 YAML 要重启

需要这些功能,请提 issue。

---

## 9. 常见问题

**Q: 能配合 `rmcp` / `mcp-sdk-rs` / 别的框架用吗?**
能。纯字符串进出,跟框架无关。

**Q: 一个 `Engine` 能多线程 / tokio 任务共享吗?**
能。`Arc<Engine>` 包一下。`Engine` 实现 `Send + Sync`,`scan` / `redact`
都是 `&self`。

**Q: 性能怎么样?**
典型 tool output(几 KB)耗时在微秒到个位数毫秒级,瓶颈在正则迭代。
引擎构建(YAML 解析 + 正则编译)是启动时一次性的成本,完整加载
`bastion_signature` 包通常 <50ms。

**Q: 能改占位符格式吗?**
v0.1 写死成 `[PATTERN_NAME_UPPER]`,需要可配置请提 issue。

**Q: 会发到 crates.io 吗?**
API 稳定后会发。当前请用 git tag(`v0.1.0`)锁版本。

**Q: 怎么报告误报或缺失的规则?**
规则在 https://github.com/aiwatching/bastion_signature,在那个仓库提
issue / PR。

---

## 10. 支持

- Bug / 需求:https://github.com/aiwatching/bastion-dlp-rs/issues
- 规则包问题:https://github.com/aiwatching/bastion_signature/issues
