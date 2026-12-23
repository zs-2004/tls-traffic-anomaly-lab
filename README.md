# 加密流量无监督异常检测与可视化分析平台

> 网络安全技术课程期末项目 · 本地离线原型  
> 技术栈：Python 3 + Flask + NumPy / Pandas / scikit-learn + 纯 Python PCAP 解析 + 原生 HTML/CSS/JS + 本地 ECharts

## 项目演示与展示

- [在线展示页（视频、截图与运行说明）](https://zs-2004.github.io/tls-traffic-anomaly-lab/)
- [演示视频（MP4，4 分 30 秒，1080p，含中文旁白与字幕）](加密流量异常检测平台_演示视频.mp4)

课程设计报告、外挂字幕和视频封面仅本地保留，不随公开仓库发布。报告截图、架构图与生成脚本在 `report_assets/`；视频分镜、旁白脚本、时间轴与制作脚本在 `video_assets/`。

## 1. 项目定位

本项目面向 **“加密流量无法直接读取明文”** 这一场景：不依赖 TLS 解密，只使用连接级统计特征、TLS 握手元数据和少量透明规则，对网络流进行无监督异常排序与可视化分析。

项目目标不是做一个生产级 IDS，而是做一个 **结构完整、原理可解释、可在本地复现的课程设计原型**：

- 输入 **CSV 特征表** 或 **经典 .pcap 抓包文件**；
- 使用 **Isolation Forest + LOF + PCA 重建误差 + 可解释规则** 四路信号；
- 通过百分位归一化和 Top-K 截断形成统一异常分数；
- 在浏览器中查看风险分布、PCA 降维散点、时间趋势、规则命中、模型一致性、流详情；
- 可选上传标签，生成 Precision / Recall / F1 / AUC / 混淆矩阵、子类型召回和污染率敏感性；
- CSV / HTML 报告导出；
- 全部在本地运行，不依赖外网 CDN，不依赖 Npcap / Scapy / Wireshark。

项目适合归入课程选题的 **“流量与网络监测类”**，同时覆盖 **TLS/JA3 数据安全** 和 **异常检测算法原理验证**。

## 2. 核心功能

| 能力 | 说明 |
|---|---|
| CSV 分析 | 读取 12 个数值特征，自动处理空值、无穷值、重复 flow_id 和列缺失 |
| PCAP 分析 | 纯 Python 解析经典 libpcap，支持 Ethernet（含一层 VLAN）、BSD loopback null、Linux cooked v1、raw IP；只解码 **IPv4/TCP**；轻量 TCP 流重组后解析 TLS ClientHello 中的 SNI / JA3 |
| 无监督检测 | Isolation Forest、LOF、PCA 2D 重建误差、规则分，各自输出 0~1 百分位分 |
| 集成排序 | `0.35 * IF + 0.30 * LOF + 0.20 * PCA + 0.15 * 规则`，再做一次百分位归一化 |
| Top-K 决策 | 污染率参数 `0.01~0.50`，最终异常数为 `round(流数量 × contamination)`，避免把相对排名误读为绝对概率 |
| 可解释性 | 每条流保留 IF / LOF / PCA / 规则四路 flag、投票数、规则命中项、中文原因摘要 |
| 风险分级 | 按多模型投票 + 分数阈值分为高危 / 中危 / 可疑 / 低危 / 正常（仍然只是相对风险） |
| 标签评估 | 上传标签 `flow_id,label[,attack_type]` 后，计算总体指标、混淆矩阵、各策略对比、子类型召回、污染率敏感性 |
| Novelty 评估 | 用 70% 正常流训练，在剩余正常流 + 全部异常流上计算 AUC，观察模型对“未见过的异常”的排序能力 |
| 可视化 | 结果 KPI、风险环形图、PCA 散点、时间趋势、分数直方图、规则命中、模型一致性、流详情雷达图 |
| 导出 | 带 UTF-8 BOM 的结果 CSV；独立 HTML 报告；导出前重新校验输入 |
| 本地安全 | CSP、`X-Content-Type-Options`、`X-Frame-Options`、`Referrer-Policy`；上传文件只读入内存、不落盘；CSV 公式注入字符转义；前端文本统一 HTML 转义 |
| 资源约束 | 最大上传 64 MB；CSV 最多 20,000 行；PCAP 最多处理 300,000 个包；前端默认展示最多 1,500 条流、每流最多 60 个时序点 |

## 3. 技术栈与项目文件

### 3.1 技术栈

- Web：Flask 3.1、Jinja2、原生 JavaScript（无前端构建步骤）
- 数据分析：NumPy、Pandas、scikit-learn（IsolationForest / LocalOutlierFactor / PCA / 指标计算）
- 协议解析：纯 Python 标准库 `struct` 实现的 pcap 解析、TCP 流状态、TLS ClientHello 解析、JA3 计算
- 可视化：本地 `static/echarts.min.js`（ECharts 5.5.1），无 CDN
- 测试：`unittest`，覆盖分析器与 Flask API

### 3.2 文件清单

```text
tls-traffic-anomaly-lab/
├── app.py                     # Flask 入口、上传解析、JSON API、导出、错误处理、安全响应头
├── analyzer.py                # 特征矩阵、四路模型、集成、Top-K、风险分级、标签评估、CSV/HTML 导出
├── pcap_io.py                 # 纯 Python pcap 解析、IPv4/TCP 流、TLS ClientHello、SNI、JA3
├── generate_demo_data.py      # 确定性合成演示数据生成器（pcap + CSV + 标签）
├── requirements.txt           # Python 依赖及固定版本
├── README.md                  # 项目说明、运行方式、原理、测试与报告建议
├── templates/
│   └── index.html             # 单页可视化前端（样式 + 交互 + ECharts 渲染）
├── static/
│   └── echarts.min.js         # 离线 ECharts
├── tests/
│   ├── __init__.py
│   └── test_project.py        # 19 个单元/API 测试
├── test_data/
│   ├── mixed_demo.csv         # 演示流量特征（不含标签列）
│   ├── mixed_demo.pcap        # 演示抓包
│   └── mixed_demo_labels.csv  # 演示标签（只用于评估）
├── screenshots/
│   └── dashboard.png          # 本地端到端验证截图
├── index.html                 # GitHub Pages 在线展示页
├── report_assets/             # 课程设计报告截图、架构图与生成脚本
├── video_assets/              # 视频分镜、旁白脚本、时间轴与制作脚本
└── 加密流量异常检测平台_演示视频.mp4
```

### 3.3 实现顺序

1. **`pcap_io.py`**：先完成 pcap 容器解析、IPv4/TCP 流关联和 TLS ClientHello 解析，作为 PCAP 输入的基础。
2. **`generate_demo_data.py`**：用同一套 pcap 写入/解析逻辑构造可重复的演示数据，确保 CSV、PCAP 和标签来自同一批流。
3. **`analyzer.py`**：实现特征处理、四路无监督模型、集成分数、Top-K、风险分级、标签评估与两种导出。
4. **`app.py`**：把分析器封装成 Flask JSON API，加上上传校验、资源上限、安全头和错误处理。
5. **`templates/index.html`**：实现输入区、结果区、图表联动、详情侧栏、评估区与导出按钮。
6. **`requirements.txt` / `tests/` / `README.md`**：固定依赖、补齐自动化测试和交付说明。

## 4. 快速启动

### 4.1 环境要求

- Python 3.10 及以上（本项目在 Python 3.12.5 上验证）
- 建议使用虚拟环境
- 无需安装 Npcap、Wireshark、Scapy，也不需要联网加载前端资源

```powershell
cd "C:\Users\HP\Desktop\网络安全技术"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

启动后访问：

```text
http://127.0.0.1:5000
```

终端应出现：

```text
离线分析平台已启动：http://127.0.0.1:5000
```

> 只监听 `127.0.0.1`，默认面向本地单用户演示。不要把 Flask 开发服务器直接暴露到公网或局域网。

### 4.2 一键运行（可选）

若不想手动激活虚拟环境，可在 PowerShell 中直接执行：

```powershell
cd "C:\Users\HP\Desktop\网络安全技术"
python -m pip install -r requirements.txt
python app.py
```

## 5. 使用方式

### 5.1 使用内置演示数据

1. 打开首页；
2. 点击 **“演示 CSV”** 或 **“演示 PCAP”**；
3. 页面会自动带上演示标签，因此同时显示无监督检测结果和有标签评估区；
4. 在下方可以查看流级表格、点选 PCA 散点或表格行查看详情；
5. 点击 **“导出 CSV”** 或 **“导出 HTML”** 下载结果。

默认污染率为 `0.10`，演示数据共 600 条流、90 条异常（15%）。因此默认只取 Top-60，**召回率不会等于 100%**；可在页面把污染率调到 `0.15` 观察完整检出，也可以查看评估区的污染率敏感性曲线。

### 5.2 上传自己的 CSV

CSV 至少需要以下 12 个数值特征列：

```text
duration_s, total_pkts, total_bytes, pkt_len_mean, pkt_len_std,
small_pkt_ratio, up_down_byte_ratio, up_down_pkt_ratio,
iat_mean_s, iat_std_s, iat_cv, cipher_count
```

可选列：`flow_id, timestamp, src_ip, src_port, dst_ip, dst_port, sni, tls_version, ja3`。

处理规则：

- 缺少任意一个特征列：返回 `CSV_MISSING_FEATURES`；
- 空值/无穷值：用该列中位数填充；整列为空时填 0；
- 没有 `flow_id`：自动生成 `FLW-0001` 等；
- `flow_id` 重复：返回 `DUPLICATE_FLOW_ID`；
- 少于 10 条流：返回 `INSUFFICIENT_SAMPLES`；
- 文件为空：返回 `EMPTY_FILE`；
- CSV 最多 20,000 行。

### 5.3 上传自己的 PCAP

支持：

- 经典 `.pcap`（不区分大小端、微秒/纳秒时间戳）；
- 链路类型：Ethernet（含一层 802.1Q VLAN）、BSD loopback null、Linux cooked v1、raw IP；
- 网络/传输层：**IPv4 + TCP**；
- 自动把双向 TCP 包聚成一条流；
- 从 TLS ClientHello 中提取 SNI，并计算 JA3。

不支持：

- `.pcapng`（页面会提示用 Wireshark 另存为 pcap）；
- IPv6、UDP、ICMP 等非 IPv4/TCP 流量；
- TLS 解密，也不读取 TLS 应用层内容；
- 超过 300,000 个包的抓包文件会被拒绝并返回 `PCAP_FORMAT_ERROR`。

PCAP 中的可用流少于 10 条时返回 `INSUFFICIENT_SAMPLES`；没有可用 IPv4/TCP 流时返回 `PCAP_NO_FLOW`；魔数/头部损坏时返回 `PCAP_FORMAT_ERROR`。

### 5.4 上传标签（可选）

标签文件为 CSV，必须包含：

```text
flow_id,label
```

可选 `attack_type`。其中：

- `label=0` 表示正常；
- `label=1` 表示异常；
- `attack_type` 用于子类型召回统计，例如 `c2_beacon`、`covert_exfil`、`handshake_probe`；
- 标签只用于**评估**，不参与无监督训练或 Top-K 决策；
- 缺少标签列、空值、重复 `flow_id` 会返回 `LABEL_MISSING` / `LABEL_MISMATCH`；
- 标签中的 `flow_id` 与流量流必须完全对应，否则返回 `LABEL_MISSING` 或 `LABEL_MISMATCH`。

## 6. 检测原理

### 6.1 特征

每个流由 12 个统计特征描述：

- 时长、包数、字节数；
- 包长均值/标准差、小包比例；
- 上行/下行字节比、上行/下行包数比；
- 到达间隔均值/标准差/变异系数；
- 密码套件数量。

这些特征不依赖 TLS 明文，因此可以用于加密流量。

### 6.2 四路无监督信号

1. **Isolation Forest**：随机切分隔离异常点，适合全局稀疏异常；
2. **LOF**：比较局部密度，适合“周围邻居都很正常、自身却偏离”的局部异常；
3. **PCA**：用 2 个主成分同时做散点展示和重建误差检测；重建误差越大，说明流偏离正常子空间越多；
4. **透明规则**：固定阈值/分段规则，例如小包密集、上下行方向失衡、周期性 beacon、握手密集等。规则不学习标签，只作为先验证据。

每个原始分数都经过百分位排名变成 0~1 的相对分。集成分为：

```text
ensemble_raw = 0.35 * IF + 0.30 * LOF + 0.20 * PCA + 0.15 * rules
ensemble_score = percentile_rank(ensemble_raw)
```

最终取 `k = round(n * contamination)` 条最高分作为异常，因此结果受“污染率假设”影响。得分是相对排序分，**不是校准后的概率**。

### 6.3 风险等级

风险分级读取四路 flag 的投票数以及综合分：

- 最终判异常且 `votes >= 3` 或 `score >= 0.98`：高危；
- 最终判异常且 `votes >= 2` 或 `score >= 0.94`：中危；
- 最终判异常的其他情况：可疑；
- 未判异常但 `votes >= 2` 或 `score >= 0.85`：低危；
- 其余：正常。

它用于帮助演示“多模型一致性”和“边缘样本”，不代表真实攻击严重度或概率。

### 6.4 标签评估

上传标签后，系统对每条流计算：

- Accuracy、Precision、Recall、F1、ROC-AUC、Average Precision；
- TP / FP / FN / TN；
- 各策略（IF / LOF / PCA / 规则 / 集成）在相同 Top-K 下的对比；
- 按 `attack_type` 的召回率；
- 污染率从 0.05 到 0.30 的敏感性曲线；
- Novelty AUC：只用 70% 正常流训练，在剩余正常流 + 全部异常流上评估排序能力。这个指标比“全体一起训练再评估”更接近实际部署中的新异常发现场景。

> 模型选择和阈值不依赖标签；标签只用于事后评估。页面上的“最佳策略”只是评估区展示，不会自动替换当前检测策略。

## 7. 演示数据与实测结果

演示数据由 `generate_demo_data.py` 用固定随机种子 `2026` 生成：600 条流，90 条异常（15%），异常类型为 `c2_beacon`、`covert_exfil`、`handshake_probe`，各 30 条。演示 CSV 不含标签列；标签单独保存，模拟“无监督检测 + 事后评估”的流程。

在当前代码、默认污染率 `0.10`、策略 `ensemble` 下：

| 策略 | Precision | Recall | F1 | AUC | TP / FP / FN / TN |
|---|---:|---:|---:|---:|---|
| Isolation Forest | 0.483 | 0.322 | 0.387 | 0.894 | 29 / 31 / 61 / 479 |
| Local Outlier Factor | 0.733 | 0.489 | 0.587 | 0.934 | 44 / 16 / 46 / 494 |
| PCA 重建误差 | 0.867 | 0.578 | 0.693 | 0.903 | 52 / 8 / 38 / 502 |
| 规则 | 0.483 | 0.322 | 0.387 | 0.911 | 29 / 31 / 61 / 479 |
| **集成** | **0.933** | **0.622** | **0.747** | **0.972** | **56 / 4 / 34 / 506** |

其他结果：

- 集成 Average Precision：`0.830`；
- 污染率 0.10 时最终异常 60 条，风险分布为：高危 37、中危 16、可疑 7、低危 48、正常 492；
- 子类型召回：`c2_beacon` 7/30（23.3%）、`covert_exfil` 19/30（63.3%）、`handshake_probe` 30/30（100%）；
- Novelty AUC：IF 0.977、LOF 0.965、PCA 0.947、集成 0.982；
- PCA 前两个主成分解释方差约 60.4%。

这组结果说明：集成排序比单一模型更稳；但默认 Top-K=10% 只能覆盖部分真实异常，漏报主要来自“异常总数 15% > 假设污染率 10%”以及 c2 beacon 与正常长连接在统计特征上的重叠。这也是项目保留污染率敏感性分析的原因。

## 8. 自测

执行：

```powershell
cd "C:\Users\HP\Desktop\网络安全技术"
python -m unittest discover -s tests -v
```

当前共 19 个测试，全部通过。覆盖用户要求的 8 类基础场景及额外安全/一致性场景：

| 类别 | 测试方法 | 验证内容 |
|---|---|---|
| 空文件 | `test_empty_files_are_rejected` | 空 CSV / 空标签 / 空 PCAP 返回 `EMPTY_FILE` |
| 样本不足 | `test_insufficient_samples` | 9 条流返回 `INSUFFICIENT_SAMPLES` |
| 标签缺失 | `test_label_missing` | 缺 `label` 列、标签未覆盖全部流返回 `LABEL_MISSING` |
| 标签不匹配 | `test_label_mismatch` | 未知 `flow_id`、重复 `flow_id` 返回 `LABEL_MISMATCH` |
| 非法策略 | `test_invalid_strategy_and_contamination` | 非法策略返回 `INVALID_STRATEGY` |
| 污染率越界 | `test_invalid_strategy_and_contamination` | 0.0、-0.1、0.9 返回 `CONTAMINATION_RANGE` |
| PCAP 格式错误 | `test_pcap_format_error` | 非 PCAP 字节流返回 `PCAP_FORMAT_ERROR` |
| 导出 | `test_export_csv_has_bom_and_all_rows`、`test_export_html_report` | CSV BOM/行数/字段；HTML 完整性 |
| 导出安全 | `test_csv_export_neutralizes_formula_injection` | `=HYPERLINK(...)` 等公式前缀被转义 |
| CSV 缺列 | `test_csv_missing_feature_columns` | 缺少 12 个特征列返回 `CSV_MISSING_FEATURES` |
| 演示一致性 | `test_demo_csv_and_pcap_analysis` | CSV/PCAP 均得到 600 条流；Top-K 和风险计数一致 |
| 评估一致性 | `test_demo_evaluation_is_consistent` | 90 条标签异常；混淆矩阵合计 600 |
| API 首页/健康检查 | `test_index_page`、`test_health_and_sample_download` | 页面、`/api/health`、示例下载 |
| API 错误路径 | `test_api_empty_upload`、`test_api_invalid_strategy`、`test_api_label_mismatch_upload` | 上传校验和标签不匹配的 HTTP 400 响应 |
| API 主流程与导出 | `test_api_demo_analysis`、`test_api_export_csv_and_html` | 演示分析、CSV 导出、HTML 导出 |

此外已用 Playwright + 本机 Chrome 做真实浏览器验证：首页加载、点击“演示 CSV”、结果区显示、4 个 KPI、50 行表格首页、流详情侧栏、10 个 ECharts canvas、无 JavaScript 页面错误。截图见 `screenshots/dashboard.png`。

## 9. 安全边界与已知限制

1. **仅本地演示**：Flask 开发服务器绑定 `127.0.0.1`，默认无登录、无权限体系、无多用户隔离，不应直接部署到公网。
2. **合成数据**：演示数据不是真实恶意流量，不能据此声称真实检出率；真实场景需要真实标注数据和现场校准。
3. **Top-K 假设**：异常数量由 `contamination` 决定；如果业务实际异常率显著偏离，需要重新标定阈值。污染率敏感性图仅用于观察趋势。
4. **PCAP 范围有限**：仅 IPv4/TCP、经典 pcap；不支持 pcapng、IPv6、UDP、TLS 解密；TCP 重组是轻量实现，不保证覆盖所有分片/重传/乱序场景。
5. **JA3/SNI 可伪造**：TLS 元数据可能被攻击者伪造；JA3 不是身份凭证。
6. **模型不是分类器**：得分为百分位排名，不是概率；风险等级不是攻击严重度。
7. **导出安全**：CSV 对 `= + - @` 开头的文本加单引号防公式注入；HTML 对文本做 `html.escape`。若把导出文件再接入其他系统，仍应在下游做校验。
8. **未实现**：持久化数据库、告警推送、可信时间戳、多租户、CSRF token、生产级 WSGI 部署、模型版本管理。课程原型可以明确把这些作为“后续工作”。

## 10. 可继续扩展的方向（写报告/答辩用）

- 用真实公开数据集或自建靶场流量替换合成数据，报告数据采集与隐私处理流程；
- 增加更多流级特征（TLS 扩展、证书链、包长序列一阶/二阶矩、方向序列）；
- 用半监督/主动学习减少标签依赖；
- 增加模型持久化、阈值版本管理和漂移监控；
- 引入基于目标端口/资产白名单的误报抑制；
- 为 API 增加认证、CSRF、限流和审计日志；
- 对接 Suricata / Zeek 输出，做真实的混合检测。

## 11. 课程报告建议结构

1. **选题背景与目标**：加密流量分析难点、为什么选择无监督而不是直接分类；
2. **威胁模型与范围**：只看元数据/统计特征，不看 TLS 明文，不假设能解密；
3. **数据与特征**：12 个特征的物理含义、方向定义、PCAP→流的归一化；
4. **算法设计**：IF / LOF / PCA / 规则各自的假设、百分位归一化、集成权重、Top-K 与风险分级；
5. **系统实现**：模块图、API、前端可视化、导入导出、安全措施；
6. **实验设计**：演示数据、标签隔离、污染率敏感性、策略对比、Novelty 评估；
7. **结果与误差分析**：为什么 c2 beacon 召回低、为什么 Top-K=10% 必然漏报、合成数据局限；
8. **安全与伦理**：标签泄漏风险、JA3 可伪造、误报处置、数据脱敏；
9. **总结与不足**。

答辩演示建议：先点“演示 CSV”展示全流程，再把污染率从 0.10 拖到 0.15 展示召回变化，然后上传/查看标签评估，最后展示“导出 HTML”报告和“清空”后的错误处理（如空文件或标签不匹配）。
