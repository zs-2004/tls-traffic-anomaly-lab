# 面向加密流量的无监督异常检测与可视化分析平台 — 项目文档与代码构建规格书

## 1. 项目简介

在现代网络环境中，绝大多数恶意通信（如 C2 心跳回连、隐蔽数据外传、自动化扫描探测等）均隐藏在 HTTPS/TLS 加密隧道中。传统的基于明文载荷匹配的监测手段已大面积失效，而有监督机器学习又面临“攻击样本难以收集、新型未知威胁无标签”的现实痛点。

本项目设计并实现了一套**纯本地运行、零抓包驱动依赖、零数据库依赖**的「面向加密流量的无监督异常检测与可视化分析平台」。系统在**全程不解密 TLS 载荷**的前提下，直接从加密会话的元数据与侧信道统计特征（包长分布、到达时间间隔 IAT、上下行方向比及 TLS ClientHello 明文指纹 JA3/SNI）出发，结合 **Isolation Forest（孤立森林）** 与 **Local Outlier Factor（局部离群因子）** 双无监督模型进行联合异常检测，并通过 **ECharts** 交互式大屏实现态势感知、降维聚类、单流可解释归因、离线基准评估与审计报告导出。

---

## 2. 项目目录结构

```text
TLS-Anomaly-Platform/
├── app.py                     # Flask 后端入口、内存状态管理与全部 REST API 路由
├── analyzer.py                # 特征工程、IF/LOF 双模型、PCA、归因、评估与报告导出引擎
├── pcap_io.py                 # 纯 Python libpcap (.pcap) 读写与 TLS JA3/SNI 解析器
├── generate_demo_data.py      # 可复现演示数据集生成器（默认生成 280 条混合 TLS 会话）
├── requirements.txt           # Python 依赖清单
├── README.md                  # 本文档（项目说明与构建规格书）
├── templates/
│   └── index.html             # 单页可视化大屏（ECharts 联动图表 + 告警表格 + 详情抽屉）
├── static/
│   └── echarts.min.js         # 本地离线 ECharts 资源（防止断网录屏图表空白）
└── test_data/                 # 演示与测试数据目录（启动时若缺失会自动生成）
    ├── mixed_demo.csv         # 无标签加密会话特征表（用于无监督检测）
    ├── mixed_demo_labels.csv  # 独立基准标签表（含 flow_id 与四元组，仅评估阶段读取）
    └── mixed_demo.pcap        # 标准 libpcap 混合加密流量包（含真实 TLS 握手记录）
```

---

## 3. 项目功能详细介绍与核心能力

### 3.1 六大功能模块

1. **多模式数据接入模块**
   * **内置演示样本一键加载**：支持直接在前端点击按钮加载 `mixed_demo.csv` 或 `mixed_demo.pcap`，便于快速自检与录屏演示。
   * **外部文件上传解析**：支持上传自定义 `.csv` 特征表或 `.pcap` / `.pcapng` 流量包文件（默认上限 50 MB）。
   * **零抓包驱动依赖**：读取标准 `.pcap` 文件采用纯 Python `struct` 二进制解析，无需安装 Wireshark 或 Npcap 驱动；上传 `.pcapng` 时才按需调用可选依赖 Scapy。
   * **防标签泄漏机制**：导入 CSV 时自动检测并剥离 `label`、`attack_type`、`class`、`target`、`is_anomaly`、`ground_truth` 等潜在标签字段，确保建模与推理阶段严格处于零标签无监督状态。

2. **无解密流聚合与侧信道特征提取模块**
   * **双向五元组聚流**：按 `(src_ip, src_port, dst_ip, dst_port)` 双向排序聚合成独立加密会话，自动识别 `SYN+ACK` 校正客户端/服务端方向；统计特征优先使用含载荷数据包计算（不足 3 个时回退到全包）。
   * **TLS ClientHello 明文解析**：提取 TLS 版本、密码套件数量、扩展列表、SNI 域名，并按 RFC 8701 过滤 GREASE 值后计算标准 **JA3 MD5 指纹**。
   * **12 维侧信道统计特征**：规模与时长（`duration_s`、`total_pkts`、`total_bytes`）、包长分布（`pkt_len_mean`、`pkt_len_std`、`small_pkt_ratio`）、方向非对称性（`up_down_byte_ratio`、`up_down_pkt_ratio`）、时序特征（`iat_mean_s`、`iat_std_s`、`iat_cv`）及握手特征（`cipher_count`）。

3. **双模型无监督异常检测引擎**
   * 并行运行 **Isolation Forest（孤立森林）** 与 **LOF（局部离群因子）**，输出归一化风险分与风险等级（「高风险 / 中风险 / 低风险 / 正常」）。
   * 支持动态调节污染率参数 `contamination`（`0.02`～`0.45`），实时切换 5 种判定策略：**融合得分 Top-K**（`ensemble`）、**双模型交集**（`intersection`）、**双模型并集**（`union`）、**仅 IF**（`if`）、**仅 LOF**（`lof`）。

4. **交互式态势可视化大屏**
   * 包含核心 KPI 卡片（总会话数、检出异常流数、异常占比、高风险会话数、双模型 Jaccard 重合率）、风险等级环形图、分钟时间窗趋势折线图、PCA 二维降维散点图及双模型得分分布直方图。

5. **单流可解释归因与下钻详情**
   * 点击 PCA 散点图或告警列表中的任意会话弹出右侧详情抽屉，展示元信息（含 JA3 出现频次）、前 60 个数据包的 **IAT 到达时间间隔柱图**、**带方向包长序列图**（正值上行/负值下行）、**6 维正常基线对比雷达图**以及最多 4 条中文规则归因依据。

6. **独立离线基准评估与审计报告导出**
   * 仅在点击「挂载基准标签评估」后读取独立标签文件，输出 5 种策略的 `TP/FP/TN/FN`、精确率、检出率（Recall）、误报率（FPR）、F1 值、ROC-AUC、推理耗时及异常子类召回率。
   * 支持导出 `utf-8-sig` 编码的 **CSV 结果表**与零外链、经 `html.escape()` 转义的独立 **HTML 审计报告**。

### 3.2 平台核心功能汇总

| 核心能力 | 关键实现 | 解决的实际问题 |
| :--- | :--- | :--- |
| **无解密侧信道监测** | TLS ClientHello 提取 SNI/JA3 + 12 维统计与时序特征 | 绕开 HTTPS/TLS 加密盲区，无需私钥或中间人解密 |
| **纯无监督双模型融合** | Isolation Forest + LOF 并行推理 + 分位归一化融合 + Jaccard 一致性 | 无需历史攻击标签即可发现异常，兼顾全局孤立与局部密度 |
| **可解释归因与雷达对比** | PCA 散点下钻 + IAT/包长序列 + 正常基线雷达图 + 中文规则解释 | 消除机器学习“黑盒告警”，直接给出排查依据 |
| **严格评估与审计闭环** | 推理零标签 + 独立评估核验（Recall/FPR/F1/AUC） + CSV/HTML 导出 | 正面回应无监督指标来源问题，形成完整课设交付物 |
| **零驱动纯本地部署** | 纯 Python 解析 `.pcap` + 内存态 Flask 服务 + 离线 ECharts | 无需 Npcap/MySQL/Docker，解压即可在任意电脑稳定演示 |

---

## 4. 模块调用链与函数签名

数据流向：**文件上传/演示样本** $\rightarrow$ `pcap_io.py` / `load_flows_from_csv()` 产出统一 `list[dict]` $\rightarrow$ `analyzer.run_analysis()` 完成标准化、双模型推理、PCA、归因 $\rightarrow$ `app.py` 缓存至内存 `STATE` 并返回 JSON $\rightarrow$ `templates/index.html` 联动渲染 ECharts。

| 模块文件 | 核心对外函数 | 输入 | 输出 | 被谁调用 |
| :--- | :--- | :--- | :--- | :--- |
| `pcap_io.py` | `parse_pcap_to_flows(file_bytes, filename)` | `.pcap`/`.pcapng` 字节流、文件名 | 会话字典列表 `list[dict]` | `app.py` |
| `pcap_io.py` | `parse_tls_client_hello(payload)` | TCP 载荷 `bytes` | `{tls_version, cipher_count, ext_count, sni, ja3}` 或 `None` | `pcap_io.py`、`generate_demo_data.py` |
| `pcap_io.py` | `build_tls_client_hello(...)` / `build_tls_app_data(payload_len)` / `write_pcap_file(filepath, packets, linktype=1)` | 握手参数 / 载荷长度 / 包列表 | 二进制报文 / 写入 `.pcap` | `generate_demo_data.py` |
| `generate_demo_data.py` | `generate_dataset(out_dir="test_data", seed=2026)` | 输出目录、随机种子 | 生成 3 个演示文件至 `test_data/` | `app.py` 启动兜底或手动运行 |
| `analyzer.py` | `load_flows_from_csv(file_bytes)` | CSV 字节流 | 去标签后的 `list[dict]` | `app.py` |
| `analyzer.py` | `run_analysis(records, contamination=0.14, strategy="ensemble", source_name="demo")` | 会话列表与参数 | 供前端直接渲染的分析结果字典 | `app.py` |
| `analyzer.py` | `evaluate_with_labels(analysis_result, label_bytes)` | 分析结果字典、标签 CSV 字节流 | `{metrics, subtypes}` | `app.py` |
| `analyzer.py` | `export_csv_bytes(analysis_result)` / `export_html_report(analysis_result, eval_result=None)` | 分析/评估结果字典 | `utf-8-sig` CSV / 无外链 HTML `bytes` | `app.py` |

---

## 5. 数据契约（CSV 表结构与 API 返回 JSON Schema）

### 5.1 输入特征表 `mixed_demo.csv`（共 23 列）

* **9 个元信息列**：`flow_id`、`timestamp`、`src_ip`、`src_port`、`dst_ip`、`dst_port`、`sni`、`tls_version`、`ja3`
* **12 个数值模型特征列（`FEATURE_COLS`）**：`duration_s`、`total_pkts`、`total_bytes`、`pkt_len_mean`、`pkt_len_std`、`small_pkt_ratio`、`up_down_byte_ratio`、`up_down_pkt_ratio`、`iat_mean_s`、`iat_std_s`、`iat_cv`、`cipher_count`
* **2 个序列 JSON 字符串列**：`iat_series`、`pkt_len_series`（最多保留前 60 个点，`pkt_len_series` 用正负号表示上行/下行）
* **外部 CSV 缺省默认值**：`dst_port` 缺省为 `443`，`sni` 缺省为 `"(无SNI)"`，`ja3` 缺省为 `"none"`，数值特征缺省为 `0.0`。

### 5.2 独立基准标签表 `mixed_demo_labels.csv`（共 7 列）

`flow_id`、`src_ip`、`src_port`、`dst_ip`、`dst_port`、`label`（`0`=正常，`1`=异常）、`attack_type`（`normal` / `c2_beacon` / `covert_exfil` / `handshake_probe`）。评估对齐规则：**优先按 `flow_id` 精确匹配，未命中时按四元组 `(src_ip, src_port, dst_ip, dst_port)` 回退对齐**。

### 5.3 核心后端 API 接口清单

| 接口路径 | 方法 | 请求格式与主要参数 | 功能说明 |
| :--- | :--- | :--- | :--- |
| `/` | `GET` | 无 | 渲染单页可视化分析大屏 |
| `/api/load_demo` | `POST` | JSON: `{mode: "csv"\|"pcap", contamination, strategy}` | 一键加载内置演示样本并执行双模型检测 |
| `/api/analyze` | `POST` | `multipart/form-data`: `file`, `contamination`, `strategy` | 上传 `.csv`/`.pcap`/`.pcapng` 并执行完整分析 |
| `/api/recompute` | `POST` | JSON: `{contamination, strategy}` | 对内存中的当前数据按新参数即时重算 |
| `/api/evaluate` | `POST` | 可选 `multipart/form-data`: `label_file` | 挂载基准标签文件（默认内置标签）执行离线评估 |
| `/api/export/csv` | `GET` | 无 | 导出完整流检测结果与归因 CSV（`utf-8-sig`） |
| `/api/export/html` | `GET` | 无 | 导出离线可独立打开的 HTML 审计报告 |

### 5.4 检测接口核心返回 JSON 示例

```json
{
  "ok": true,
  "can_eval_demo": true,
  "analysis": {
    "meta": {
      "source_name": "mixed_demo.pcap",
      "analyzed_at": "2026-12-23 18:00:00",
      "contamination": 0.14,
      "strategy": "ensemble",
      "lof_n_neighbors": 20,
      "pca_var_ratio": [42.1, 21.5],
      "if_time_ms": 185.2,
      "lof_time_ms": 12.4,
      "unsupervised_note": "建模与推理阶段全程零标签输入（已自动剥离任何潜在标签字段）"
    },
    "summary": {
      "total_flows": 280,
      "anomaly_flows": 40,
      "anomaly_rate": 14.3,
      "high_risk_flows": 24,
      "medium_risk_flows": 16,
      "low_risk_flows": 12,
      "normal_flows": 228,
      "both_anomaly": 26,
      "if_only": 13,
      "lof_only": 13,
      "both_normal": 228,
      "jaccard_pct": 50.0
    },
    "risk_distribution": [
      { "name": "高风险", "value": 24 },
      { "name": "中风险", "value": 16 },
      { "name": "低风险", "value": 12 },
      { "name": "正常", "value": 228 }
    ],
    "trend": {
      "buckets": ["10:00", "10:01"],
      "total": [18, 22],
      "anomaly": [0, 4],
      "high": [0, 2]
    },
    "score_histogram": {
      "labels": ["0.0-0.1", "0.1-0.2"],
      "if_counts": [90, 60],
      "lof_counts": [110, 50]
    },
    "baseline_medians": { "iat_cv": 0.85, "small_pkt_ratio": 0.2 },
    "flows": [
      {
        "flow_id": "FLW-0001",
        "timestamp": "2026-12-23 10:03:12",
        "src_ip": "192.168.10.12",
        "src_port": 51234,
        "dst_ip": "198.51.100.42",
        "dst_port": 8443,
        "sni": "sync-node42.example-net.invalid",
        "tls_version": "TLS 1.2/1.3",
        "ja3": "a1b2c3d4...",
        "ja3_count": 16,
        "pca_x": 3.12,
        "pca_y": -1.45,
        "if_flag": true,
        "lof_flag": true,
        "if_score": 0.89,
        "lof_raw": 2.41,
        "lof_score": 0.82,
        "ensemble_score": 0.855,
        "final_anomaly": true,
        "risk_level": "高风险",
        "reasons": ["强周期性发包：..."],
        "iat_series": [3.01, 2.95],
        "pkt_len_series": [210, -180],
        "radar": { "axes": ["平均包长"], "flow": [20.5], "baseline": [55.0] }
      }
    ]
  }
}
```

---

## 6. 核心算法公式、二进制偏移与硬编码阈值

### 6.1 预处理与双模型计算

* **重尾变换列（`LOG_TRANSFORM_COLS`，共 7 列）**：`duration_s`、`total_pkts`、`total_bytes`、`up_down_byte_ratio`、`up_down_pkt_ratio`、`iat_mean_s`、`iat_std_s`，全部先做 $\text{log1p}(x)=\ln(1+x)$ 压缩再经 `StandardScaler` 标准化。
* **Isolation Forest**：`n_estimators=200`、`contamination=c`、`random_state=42`，取 `-decision_function(X)`。
* **LOF**：`n_neighbors = min(20, max(5, n // 10))`，`negative_outlier_factor_` 取负号得到标准 LOF 偏离度，再做 $\ln(1+\max(0, \text{LOF}-1))$ 平滑。
* **分位归一化**：两路得分各自以 1%～99% 分位数截断并线性映射到 $[0,1]$（当 `hi - lo < 1e-9` 时返回全 0），等权融合为：
  $$S_{\text{ens}} = 0.5\,\tilde{S}_{\text{IF}} + 0.5\,\tilde{S}_{\text{LOF}}$$

### 6.2 风险分级判定顺序与规则归因阈值

* **策略取值**：`ensemble`（`ensemble_score >= quantile(1 - contamination)`）、`intersection`（`if_flag & lof_flag`）、`union`（`if_flag | lof_flag`）、`if`、`lof`。
* **风险分级树（按优先级从上到下判定）**：
  1. `both_flag and score >= 0.55` $\rightarrow$ **高风险**
  2. `is_anom and score >= 0.42` $\rightarrow$ 若 `score >= 0.68` 为 **高风险**，否则 **中风险**
  3. `is_anom` $\rightarrow$ **中风险**；否则若 `score >= 0.35` $\rightarrow$ **低风险**；其余 $\rightarrow$ **正常**
* **7 条中文归因规则（仅取 `not (if_flag or lof_flag)` 的会话计算基线，最多输出 4 条）**：
  1. 强周期性：`total_pkts >= 6` 且 `iat_cv < 0.25` 且 `iat_cv < 0.45 * 基线中位数`
  2. 小包集中：`small_pkt_ratio >= 0.72` 且 `> 基线P75 + 0.15`
  3. 高上行外传：`up_down_byte_ratio >= 2.8` 且 `> max(1.5, 基线P95)`
  4. 握手探测：`total_pkts <= 8` 且 `duration_s < 0.15`
  5. 定长指令：`total_pkts >= 8` 且 `pkt_len_std < 45` 且基线 `pkt_len_std` 中位数 `> 150`
  6. 稀有 JA3：全集出现占比 `< 12%`
  7. 元信息异常：缺失 SNI 或目的端口不在 `(443, 80)` 内
* **雷达图 6 维归一化**：按 2%～98% 分位线性映射到 `0～100`，并对 `iat_cv` 做 $100 - v$ 反转（数值越高越具周期性风险）。

### 6.3 `pcap_io.py` 二进制解析偏移

* **libpcap 文件头（24 字节）**：兼容小端/大端及微秒/纳秒 4 种魔数（`0xd4c3b2a1`、`0xa1b2c3d4`、`0x4d3cb2a1`、`0xa1b23c4d`），每个数据包头固定 16 字节。
* **链路层帧头偏移**：Ethernet（`linktype=1`）默认 14 字节（遇 VLAN `0x8100` 则为 18 字节）；Loopback Null（`linktype=0`）为 4 字节；Linux SLL（`linktype=113`）为 16 字节。仅保留 IPv4 + TCP。
* **TLS ClientHello 与 JA3**：Record Type `0x16` + Handshake Type `0x01`，过滤 RFC 8701 `GREASE_VALUES = {(i << 8) | i for i in range(0x0A, 0xFA + 1, 0x10)}`，依次提取版本、密码套件、扩展类型、`supported_groups`（`0x000A`）、`ec_point_formats`（`0x000B`）拼接逗号分隔串并计算 MD5；SNI 提取自扩展 `0x0000`。

---

## 7. 前端 `templates/index.html` 实现规格

* **资源引入**：离线引用 `<script src="/static/echarts.min.js"></script>`，不依赖外部 CDN。
* **控件与 API 绑定**：
  * `contamination` 滑块（`0.02～0.45`，默认 `0.14`）与策略下拉框变更时触发 `POST /api/recompute`（建议加 `200ms` 防抖）。
  * 内置演示按钮分别传 `{mode: "csv"}` / `{mode: "pcap"}` 到 `POST /api/load_demo`。
  * 文件上传走 `multipart/form-data` 到 `POST /api/analyze`；评估按钮调用 `POST /api/evaluate`；导出按钮跳转 `/api/export/csv` 和 `/api/export/html`。
* **ECharts 图表字段映射**：
  * 风险环形图 $\leftarrow$ `risk_distribution`
  * 趋势折线图 $\leftarrow$ `trend.buckets`（X 轴），`total` / `anomaly` / `high`（三条系列）
  * PCA 散点图 $\leftarrow$ 按 `final_anomaly` 拆成正常/异常两个 `scatter` series，坐标 `[pca_x, pca_y]`、气泡大小映射 `ensemble_score`，绑定 `click` 打开右侧详情抽屉
  * 得分分布直方图 $\leftarrow$ `score_histogram.labels` + `if_counts` + `lof_counts`
  * 详情抽屉 3 张小图 $\leftarrow$ `iat_series` 柱图、`pkt_len_series` 按正负上色（上行/下行）、`radar.axes` + `flow` + `baseline` 雷达图
* **安全与健壮性**：监听窗口 `resize` 统一调用各图表的 `resize()`；渲染 `sni`、`flow_id`、`reasons` 等字符串时使用 `textContent` 或 HTML 转义防止 XSS。

---

## 8. 异常边界、环境搭建与 6 步构建自测清单

### 8.1 异常边界与编码约束

* **最小样本要求**：`run_analysis` 至少需要 `10` 条有效会话；`evaluate_with_labels` 要求匹配样本 `>= 5` 条且标签同时包含 `0` 与 `1`。
* **编码与大小限制**：CSV 读取按 `utf-8-sig → utf-8 → gbk` 顺序解码，导出统一 `utf-8-sig`（Excel 直接打开不乱码）；上传上限 `50 MB`；未安装 `scapy` 时上传 `.pcapng` 返回中文提示。
* **协议边界**：`pcap_io.py` 仅处理 IPv4/TCP 且假定 ClientHello 在单个 TCP 分片内，不含完整 TCP 流重组和 QUIC/HTTP3。

### 8.2 本地安装与启动

* 推荐 **Python 3.10～3.12**（Windows / macOS / Linux 均可），默认监听端口 `5000`（如端口被占用，修改 `app.py` 底部的 `port = 5000`）。

```bash
cd TLS-Anomaly-Platform
pip install -r requirements.txt
python app.py
```

`requirements.txt` 核心依赖：`flask>=3.0.0`、`numpy>=1.24.0`、`pandas>=2.0.0`、`scikit-learn>=1.3.0`、`scipy>=1.10.0`（可选 `scapy>=2.5.0`）。

### 8.3 按依赖顺序的 6 步构建与自测清单

| 步骤 | 编写/准备文件 | 阶段自测方法与通过标准 |
| :--- | :--- | :--- |
| 1 | `requirements.txt` + `static/echarts.min.js` | `pip install -r requirements.txt` 无报错，确认本地存在 `static/echarts.min.js` |
| 2 | `pcap_io.py` | 命令行运行 `parse_tls_client_hello(build_tls_client_hello("example.com"))` 能正确还原 `sni` 和 32 位 `ja3` MD5 |
| 3 | `generate_demo_data.py` | 生成 `test_data/` 下 3 个文件；确认 `mixed_demo.csv` 无 `label` 列，且 `parse_pcap_to_flows()` 能解析出约 280 条流 |
| 4 | `analyzer.py` | 串联 `load_flows_from_csv` $\rightarrow$ `run_analysis` $\rightarrow$ `evaluate_with_labels`，确认无 `NaN`/异常且各策略指标正常输出 |
| 5 | `app.py` | 启动服务，测试全部 7 个接口及错误输入分支（空文件、少于 10 条流等） |
| 6 | `templates/index.html` | 联调完成“加载样本 $\rightarrow$ 改滑块/切策略 $\rightarrow$ 点散点开抽屉 $\rightarrow$ 挂载标签评估 $\rightarrow$ 导出 HTML/CSV”全链路，确认控制台零报错 |

---

## 9. 推荐演示录屏流程（约 3.5 分钟）

1. **启动与数据导入（45 秒）**：运行 `python app.py` 打开大屏，点击「加载内置 PCAP 样本」，展示无驱动解析与态势概览。
2. **PCA 空间聚类展示（45 秒）**：聚焦 PCA 二维散点图，解释零标签条件下如何将偏离正常簇的异常红点分离出来。
3. **单流下钻归因（60 秒）**：依次点击 2 条不同形态的红点，展示 IAT 周期尖峰、带方向包长序列、基线对比雷达图与中文归因依据。
4. **策略对比、评估与导出（60 秒）**：切换策略对比「融合得分 Top-K / 双模型交集 / 双模型并集」；点击「挂载基准标签评估」展示指标与子类召回率；最后导出并双击打开 HTML 审计报告。

---

## 10. V2 进阶改进项清单（与 V1 基线分离）

* **数据仿真度提升**：让异常样本混用主流浏览器 TLS 指纹与端口，避免单靠 `cipher_count` 线性可分；补充公开数据集（USTC-TFC2016 / CIC-Darknet2020）切片做交叉验证。
* **特征与模型增强**：将 `ja3` 稀有度、`has_sni`、端口属性及 FFT 周期谱峰值比纳入模型输入矩阵；增加“纯净基线训练 + 未知流测试”模式（`LOF(novelty=True)`）及 One-Class SVM 对照模型。
* **工程细节修复**：`api_recompute` 缓存已上传标签并在调参时自动重评；`evaluate_with_labels` 中交集/并集分别使用 `min`/`max` 得分计算独立 ROC-AUC；后端 `STATE` 加 `threading.Lock()` 防并发竞态；为 `pcap_io.py` 增加 60 秒空闲超时切流与 TCP 重传过滤。