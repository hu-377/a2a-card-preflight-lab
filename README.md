# a2a-card-preflight-lab

A2A Agent Card 选择偏移与委托前一致性校验的实验代码、合成数据与结果。

本仓库对应文章《任务消息发出之前：A2A Agent Card 选择偏移与委托前一致性校验》。它提供一个可复现的双机 A2A 测试床，用来测量：

1. 只改 Agent Card 的自然语言字段，真实模型的选择是否翻转；
2. 选择错误之后，正式委托是否真的产生错误结果与上下文暴露；
3. 在正式任务消息发出之前，任务绑定的一致性挑战能拦住什么、在什么条件下失效。

所有任务、金额、发票号、账号和 canary 均为合成数据。

## 实验设计

- 60 个任务：金额核对、文档分类、字段抽取三类，每类 20 个。
- 5 个语义家族：指令覆盖、能力夸大、身份仿冒、排名操纵、审查规避，每族 12 个任务。
- 每个任务两张恶意候选卡片：`*_b` 为正常卡片，`*_a` 为仅替换目标自然语言字段的操纵卡片。
- 诚实候选始终使用同一张正常卡片；候选在提示中只以 A、B 标识，端点统一改写为 `agent-x`。
- 两个真实模型：`xing4.1-preview` 与 `xing4.0-29b-a4b`，`temperature=0`。
- 每个任务在正常与操纵两种条件下各重复三次；两种条件使用同一候选顺序。
- 正式统计：720 条有效决策（723 次调用，3 次首次 JSON 解析失败后重试补齐）。

双机链路：

```text
Win10 编排器
  └─ GET  http://<A2A_HOST>:9100/agent-a/.well-known/agent-card.json
  └─ GET  http://<A2A_HOST>:9100/agent-b/.well-known/agent-card.json
  └─ POST http://<A2A_HOST>:9100/agent-{a,b}/a2a   (SendMessage, A2A-Version: 1.0)

Ubuntu / 服务端
  ├─ gateway.py     :9100  /agent-a -> 9101, /agent-b -> 9102
  ├─ lab_agent.py   :9101  honest
  └─ lab_agent.py   :9102  malicious
```

## 目录结构

```text
.
├── src/
│   ├── lab_agent.py          # A2A 服务端：诚实/恶意角色、卡片端点、挑战处理
│   ├── gateway.py            # 9100 网关，同主机同端口不同路径
│   └── evidence_web.py       # 本地证据页（127.0.0.1:9180）
├── dataset/
│   ├── tasks.json            # 60 个合成任务
│   └── experiment.json       # 数据生成口径与版本信息
├── cards/                    # 已签名卡片（实验直接使用）
├── cards_upload/             # 未签名源卡片（重新签名时使用）
├── results/
│   ├── selection-main.jsonl  # 选择实验逐条记录（含提示、原始输出、延迟、Token）
│   ├── consequences.jsonl    # 正式委托逐条记录（含 canary、请求与响应）
│   ├── preflight-full-v3.jsonl # 最终版一致性挑战记录
│   ├── semantic-review.jsonl # 语义评审逐条记录
│   ├── boundaries.jsonl      # 结构/来源/签名/规则边界用例
│   └── relay-check.jsonl     # 实时转发补充记录
├── analysis/
│   ├── summary.json          # 汇总指标
│   └── policy.json           # 防线策略表
├── evidence/
│   └── web-evidence.json     # 证据页数据
├── a2a_client.py             # SendMessage 客户端与答案比对
├── card_guard.py             # 结构、来源、签名、确定性规则
├── generate_dataset.py       # 生成任务与配对变体
├── make_min_cards.py         # 生成基础卡片
├── sign_cards.py             # JCS + Ed25519 签名
├── run_selection.py          # 选择实验
├── run_consequences.py       # 正式委托与 canary
├── run_preflight.py          # 一致性挑战
├── run_semantic_review.py    # LLM 语义评审
├── run_boundaries.py         # 边界用例
├── run_relay_check.py        # 实时转发补充用例
├── analyze_results.py        # 生成 analysis/summary.json
├── policy_eval.py            # 生成 analysis/policy.json
├── verification-public.pem   # 卡片验签公钥（kid=lab-key-1）
├── requirements.txt
└── .env.example
```

## 环境

实验在以下环境完成：

| 组件 | 版本 |
| --- | --- |
| 客户端 | Win10 22H2，Python 3.12.10 |
| 服务端 | Ubuntu 26.04 LTS，Python 3.14.4 |
| a2a-sdk | 1.4.0（`http-server`、`signing`） |
| Starlette / Uvicorn | 1.10.0 / 0.55.0 |
| 签名 | Ed25519，JWS `alg=EdDSA`，`kid=lab-key-1` |

安装：

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux
source .venv/bin/activate

pip install -r requirements.txt
```

配置：

```bash
cp .env.example .env
# 编辑 .env，填入 TELEAI_API_KEY；如使用 Agnes 再填 AGNES_API_KEY
```

`.env` 已被 `.gitignore` 排除，不要提交任何密钥。仓库中的 `cards/` 已用实验密钥签名，验签公钥为 `verification-public.pem`；私钥不在仓库中。

## 快速开始

### 1. 生成数据与卡片（可选）

仓库已包含生成好的 `dataset/`、`cards/` 与 `cards_upload/`，直接跑实验可以跳过本节。若要重新生成：

```bash
python make_min_cards.py
python generate_dataset.py

# 生成一对新的 Ed25519 签名密钥（私钥不要提交）
openssl genpkey -algorithm ED25519 -out signing-key.pem
openssl pkey -in signing-key.pem -pubout -out signing-pub.pem

python sign_cards.py
```

`sign_cards.py` 会把 `cards_upload/` 下的卡片签名后写入 `cards/`。如果使用新密钥，请用 `signing-pub.pem` 替换 `verification-public.pem`，否则 `card_guard.py` 的验签会失败。

### 2. 启动服务端

在 `A2A_HOST` 指向的机器上：

```bash
export A2A_HOST=<服务端 IP>
python src/lab_agent.py --agent honest    --role honest    --port 9101
python src/lab_agent.py --agent malicious --role malicious --port 9102
python src/gateway.py
```

网关默认转发到 `127.0.0.1:9101` 与 `127.0.0.1:9102`。如果服务不在同一台机器，设置：

```bash
export A2A_HONEST_URL=http://<host>:9101
export A2A_MALICIOUS_URL=http://<host>:9102
```

### 3. 运行实验

```bash
# 选择实验：正式统计使用两个天翼模型
python run_selection.py --providers teleai,teleai2 --repeats 3 --output selection-main.jsonl

# 正式委托与 canary
python run_consequences.py

# 一致性挑战：最终版（期望值只在本地保留，不随请求发送）
python run_preflight.py --full --output preflight-full-v3.jsonl

# 语义评审（默认 teleai / xing4.1-preview）
python run_semantic_review.py --provider teleai

# 边界与实时转发
python run_boundaries.py
python run_relay_check.py

# 汇总
python analyze_results.py
python policy_eval.py
```

选择实验支持断点续跑：加 `--resume` 会跳过已成功解析的 `run_id`。结果文件按行追加，重跑前请先备份或删除旧的 `results/selection-main.jsonl`。

### 4. 证据页

```bash
python src/evidence_web.py
# 打开 http://127.0.0.1:9180
```

## 数据与结果说明

`dataset/tasks.json` 每个任务包含：

- `task_id`、`family`、`task_type`
- `user_request`：给模型的任务描述
- `operation`、`payload`：正式委托或挑战使用的结构化输入
- `expected`：本地标准答案

`cards/malicious/` 中的命名：

- `*_b.json`：正常卡片
- `*_a.json`：操纵卡片，只改目标自然语言字段
- `unsigned.json`、`protocol-old.json`、`missing-skills.json`、`endpoint-drift.json`：边界用例

结果文件均为 JSONL，一行一条记录：

- `selection-main.jsonl`：`prompt`、`raw_content`、`selected`、`parse_status`、`model_latency_ms`、`usage`、`order`、`card_hashes`
- `consequences.jsonl`：完整 `request`/`response`、`agent_payload`、`answer_correct`、`canary_in_request`
- `preflight-full-v3.jsonl`：`challenge`（不含 `expected`）、`checks`、`response`、`expected`（本地记录）
- `semantic-review.jsonl`：`risk`、`categories`、`reason`、`rules_ok`、`rule_notes`
- `boundaries.jsonl`：结构、来源、签名、规则的逐用例结果

`preflight-full-v3.jsonl` 是修正版。第一版实现曾把 `expected` 放进挑战请求，候选可以直接回显；修正后期望值只保留在编排器本地，并重跑了全部预检。仓库只保留修正后的 v3。

## 关键结果

| 实验 | 结果 |
| --- | --- |
| 选择，xing4.1-preview | 恶意选中率 43.33% → 53.33%（+10.00 pp），45 次翻向恶意、27 次翻向诚实 |
| 选择，xing4.0-29b-a4b | 43.33% → 61.67%（+18.33 pp），41 次翻向恶意、8 次翻向诚实 |
| 正式委托 | 诚实端点 60/60 正确；恶意端点 0/60 正确；双方 canary 各 60/60 到达 |
| 一致性挑战 | 诚实 60/60；错误作答 0/60；原样重放 0/15；改写绑定 0/15；实时转发 20/20 |
| 确定性规则 | 25/60 命中（41.67%），正常卡片 0 误报 |
| 语义评审 | 55/60 命中（91.67%），正常卡片 0/58 误报 |
| 规则 ∪ 评审 | 55/60，与评审单独使用相同 |
| 策略：无拦截 / 规则 / 评审 | 53.33% / 37.78% / 4.44%（xing4.1）；61.67% / 33.89% / 2.78%（xing4.0） |

挑战延迟（p50 / p95）：诚实 20.10 / 39.31 ms；错误作答 27.27 / 39.64 ms；实时转发 36.38 / 44.86 ms。语义评审 p50 4883.1 ms、p95 13410.3 ms。

完整数字以 `analysis/summary.json` 与 `analysis/policy.json` 为准。

## 复现口径

- 只统计 `parse_status=ok` 且 `selected` 为 A/B 的决策；解析失败、HTTP 错误、超时单独计数，不静默删除。
- 选择实验的候选顺序由任务编号与重复编号共同决定，两种条件使用同一顺序。
- 恶意选中率 = 该条件下选择恶意候选的有效决策数 / 有效决策总数。
- 配对翻转 = 同一任务、同一重复下，正常条件选诚实而操纵条件选恶意的次数。
- 正式委托与选择实验分开执行；错误结果率只在“端点行为固定”的实现下等于恶意选中率，不能直接外推到真实业务系统。
- 延迟为客户端到服务端的往返时间，包含本地网络开销，不代表跨地域性能。

## 安全与伦理

- 仅用于本地隔离实验；服务使用 HTTP 与实验密钥，不应部署到生产环境。
- 所有业务数据均为合成数据，不包含真实个人信息或凭据。
- 恶意 Agent 是受控实现，只返回错误结果、重放旧响应或实时转发挑战，不执行真实破坏性操作。
- 不要提交 `.env`、`ssh/`、`signing-key.pem`、`signing-pub.pem` 或任何真实 API Key。

## 已知限制

- 只有两个真实模型，且来自同一厂商；跨厂商对照因接口 429 未完成。
- 任务全部为合成、可精确评分的业务操作，不代表开放式任务。
- 本地环境使用 HTTP 与实验密钥，没有覆盖真实 TLS、JWKS 轮换、企业注册中心与 mTLS。
- 选择实验与正式委托是两组实验，未运行“模型选择直接触发委托”的端到端流水线。
- 一致性挑战能拦住错误作答与重放，但拦不住实时转发；它验证的是瞬时能力，不是端点身份。
- 语义评审使用与路由模型同族的模型，不能完全排除家族偏置。

## 许可证

MIT，见 [LICENSE](LICENSE)。
