from __future__ import annotations

import argparse
import json
import math
import shutil
import subprocess
import sys
import wave
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont, ImageOps

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "report_assets"
VID = ROOT / "video_assets"
TTS = VID / "tts"
sys.path.insert(0, str(ROOT / ".video_tools"))

import imageio_ffmpeg  # noqa: E402

FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
W, H, FPS = 1920, 1080, 24
SR = 22050

COL = {
    "bg": (5, 9, 18),
    "panel": (9, 16, 29),
    "panel2": (13, 22, 38),
    "line": (32, 49, 74),
    "text": (244, 248, 255),
    "muted": (151, 168, 191),
    "accent": (42, 215, 255),
    "accent2": (139, 92, 246),
    "amber": (245, 177, 88),
    "green": (88, 226, 178),
}

SCENES = [
    {
        "id": "s00", "kind": "intro", "chapter": "开场",
        "image": "fig04_charts.png", "lead": 0.9,
        "captions": [
            {"id": "s00c1", "text": "课程设计演示：加密流量里的异常行为", "say": "课程设计演示，加密流量里的异常行为。"},
            {"id": "s00c2", "text": "面向加密流量的无监督异常检测与可视化分析平台", "say": "面向加密流量的无监督异常检测与可视化分析平台。"},
            {"id": "s00c3", "text": "不解密、不读取载荷，用流量统计特征发现异常", "say": "不解密，不读取载荷，用流量统计特征发现异常。"},
            {"id": "s00c4", "text": "Flask · Isolation Forest · LOF · PCA · ECharts", "say": "技术栈是 Flask、Isolation Forest、LOF、PCA 和 ECharts。"},
        ],
    },
    {
        "id": "s01", "kind": "image", "chapter": "01 首页与流程",
        "image": "fig01_home.png",
        "zoom": (1.02, 1.10), "pan": ((0.5, 0.45), (0.5, 0.52)),
        "captions": [
            {"id": "s01c1", "text": "这是项目首页，所有功能都围绕本地离线分析展开", "say": "这是项目首页，所有功能都围绕本地离线分析展开。"},
            {"id": "s01c2", "text": "左侧完成数据输入，右侧说明检测逻辑与模型组合", "say": "左侧完成数据输入，右侧说明检测逻辑与模型组合。"},
            {"id": "s01c3", "text": "集成评分由四个无监督基础模型加权组成", "say": "集成评分由四个无监督基础模型加权组成。"},
        ],
    },
    {
        "id": "s02", "kind": "image", "chapter": "02 数据输入",
        "image": "fig02_input.png",
        "zoom": (1.02, 1.08), "pan": ((0.48, 0.5), (0.52, 0.5)),
        "spot": (0.015, 0.35, 0.645, 0.77),
        "captions": [
            {"id": "s02c1", "text": "支持 CSV 特征表与经典 pcap 报文两种输入", "say": "支持 CSV 特征表与经典 pcap 报文两种输入。"},
            {"id": "s02c2", "text": "既可以上传文件，也可以直接使用内置演示数据", "say": "既可以上传文件，也可以直接使用内置演示数据。"},
            {"id": "s02c3", "text": "策略、污染率、可选标签都在这里设置", "say": "策略、污染率、可选标签都在这里设置。"},
        ],
    },
    {
        "id": "s03", "kind": "image", "chapter": "03 检测结果",
        "image": "fig03_csv_result_top.png",
        "zoom": (1.02, 1.09), "pan": ((0.5, 0.4), (0.5, 0.52)),
        "spot": (0.015, 0.15, 0.985, 0.29),
        "captions": [
            {"id": "s03c1", "text": "点击演示 CSV，600 条流量进入无监督检测流程", "say": "点击演示 CSV，六百条流量进入无监督检测流程。"},
            {"id": "s03c2", "text": "默认污染率 0.10，Top-K 是 60 条", "say": "默认污染率零点一零，Top K 是六十条。"},
            {"id": "s03c3", "text": "37 条高风险，另有中危 16 条、可疑 7 条", "say": "三十七条高风险，另有中危十六条，可疑七条。"},
        ],
    },
    {
        "id": "s04", "kind": "image", "chapter": "03 结果总览",
        "image": "fig04_charts.png",
        "zoom": (1.03, 1.10), "pan": ((0.5, 0.35), (0.5, 0.5)),
        "spot": (0.34, 0.02, 0.98, 0.37),
        "captions": [
            {"id": "s04c1", "text": "六类统计图从不同角度解释异常行为", "say": "六类统计图从不同角度解释异常行为。"},
            {"id": "s04c2", "text": "PCA 只看两个主成分，解释 60.4% 的方差", "say": "P C A 只看两个主成分，解释百分之六十点四的方差。"},
            {"id": "s04c3", "text": "时间趋势、得分分布和规则命中互相对照", "say": "时间趋势、得分分布和规则命中互相对照。"},
        ],
    },
    {
        "id": "s05", "kind": "image", "chapter": "03 流级分析",
        "image": "fig05_explorer.png",
        "zoom": (1.02, 1.08), "pan": ((0.5, 0.5), (0.5, 0.5)),
        "spot": (0.44, 0.09, 0.97, 0.96),
        "captions": [
            {"id": "s05c1", "text": "流表按综合得分排序，支持搜索、风险筛选和分页", "say": "流表按综合得分排序，支持搜索、风险筛选和分页。"},
            {"id": "s05c2", "text": "点击任意一行，左侧立即显示该流的行为画像", "say": "点击任意一行，左侧立即显示该流的行为画像。"},
        ],
    },
    {
        "id": "s06", "kind": "image", "chapter": "03 单流画像",
        "image": "fig06_detail.png",
        "layout": "detail",
        "zoom": (1.02, 1.08), "pan": ((0.5, 0.45), (0.5, 0.5)),
        "captions": [
            {"id": "s06c1", "text": "单流视图给出五元组、JA3、字节数和告警归因", "say": "单流视图给出五元组、J A 三、字节数和告警归因。"},
            {"id": "s06c2", "text": "雷达图和 IAT 序列把“为什么异常”展开", "say": "雷达图和 I A T 序列把为什么异常展开。"},
        ],
    },
    {
        "id": "s07", "kind": "image", "chapter": "03 流表检索",
        "image": "fig07_table_filter.png",
        "zoom": (1.03, 1.09), "pan": ((0.5, 0.5), (0.5, 0.5)),
        "spot": (0.02, 0.22, 0.98, 0.95),
        "captions": [
            {"id": "s07c1", "text": "搜索 api.example 并筛选高风险，只剩 3 条结果", "say": "搜索 api 点 example，并筛选高风险，只剩三条结果。"},
            {"id": "s07c2", "text": "搜索和筛选只缩小视图，不改变后台检测结果", "say": "搜索和筛选只缩小视图，不改变后台检测结果。"},
        ],
    },
    {
        "id": "s08", "kind": "image", "chapter": "04 标签评估",
        "image": "fig08_eval_overview.png",
        "zoom": (1.02, 1.08), "pan": ((0.5, 0.45), (0.5, 0.5)),
        "spot": (0.01, 0.10, 0.99, 0.23),
        "captions": [
            {"id": "s08c1", "text": "标签只用于事后评估，不参与训练和 Top-K 排序", "say": "标签只用于事后评估，不参与训练和 Top K 排序。"},
            {"id": "s08c2", "text": "精确率 0.933、召回率 0.622、F1 0.747", "say": "精确率零点九三三，召回率零点六二二，F 一得分零点七四七。"},
            {"id": "s08c3", "text": "AUC 0.972，对排序质量给出更稳健的评价", "say": "A U C 零点九七二，对排序质量给出更稳健的评价。"},
            {"id": "s08c4", "text": "污染率从 0.05 扫到 0.30，查全率随之抬升", "say": "污染率从零点零五扫到零点三零，查全率随之抬升。"},
        ],
    },
    {
        "id": "s09", "kind": "image", "chapter": "04 策略对比",
        "image": "fig09_comparison_card.png",
        "zoom": (1.02, 1.07), "pan": ((0.5, 0.5), (0.5, 0.55)),
        "align": "top",
        "callouts": [("0.747", "集成 F1"), ("0.972", "集成 AUC"), ("0.982", "Novelty AUC")],
        "spot": (0.01, 0.14, 0.99, 0.78),
        "captions": [
            {"id": "s09c1", "text": "IF、LOF、PCA 和规则在同一口径下对比", "say": "I F、L O F、P C A 和规则在同一口径下对比。"},
            {"id": "s09c2", "text": "集成把 F1 从单模型的 0.387 至 0.693 提到 0.747", "say": "集成把 F 一得分从单模型的零点三八七到零点六九三，提升到零点七四七。"},
            {"id": "s09c3", "text": "只用正常流做 Novelty AUC，集成达到 0.982", "say": "只用正常流做 Novelty A U C，集成达到零点九八二。"},
        ],
    },
    {
        "id": "s10", "kind": "image", "chapter": "05 PCAP 演示",
        "image": "fig10_pcap_result.png",
        "zoom": (1.02, 1.09), "pan": ((0.5, 0.4), (0.5, 0.52)),
        "spot": (0.015, 0.15, 0.985, 0.29),
        "captions": [
            {"id": "s10c1", "text": "换到演示 PCAP，结果仍然是 600 条流、60 条异常", "say": "换到演示 P C A P，结果仍然是六百条流、六十条异常。"},
            {"id": "s10c2", "text": "纯 Python 解析 Ethernet、VLAN、IPv4、TCP 和 TLS", "say": "纯 Python 解析 Ethernet、VLAN、I P v 四、T C P 和 T L S。"},
            {"id": "s10c3", "text": "提取 SNI 与 JA3，再与 CSV 走同一套检测流程", "say": "提取 S N I 与 J A 三，再与 CSV 走同一套检测流程。"},
        ],
    },
    {
        "id": "s11", "kind": "image", "chapter": "06 自定义上传",
        "image": "fig11_upload.png",
        "zoom": (1.02, 1.08), "pan": ((0.5, 0.5), (0.5, 0.5)),
        "spot": (0.01, 0.44, 0.65, 0.88),
        "captions": [
            {"id": "s11c1", "text": "自定义 CSV 和标签文件可以一起上传", "say": "自定义 CSV 和标签文件可以一起上传。"},
            {"id": "s11c2", "text": "标签是可选增强，不上传也能完成检测", "say": "标签是可选增强，不上传也能完成检测。"},
        ],
    },
    {
        "id": "s12", "kind": "image", "chapter": "06 异常处理",
        "image": "fig13_label_error.png",
        "zoom": (1.02, 1.07), "pan": ((0.5, 0.5), (0.5, 0.55)),
        "spot": (0.01, 0.82, 0.99, 0.92),
        "captions": [
            {"id": "s12c1", "text": "如果标签里出现未知 flow_id，接口返回明确错误", "say": "如果标签里出现未知的 flow id，接口返回明确错误。"},
            {"id": "s12c2", "text": "非法策略、污染率越界、样本不足同样被拦截", "say": "非法策略、污染率越界、样本不足，同样被拦截。"},
        ],
    },
    {
        "id": "s13", "kind": "image", "chapter": "06 异常处理",
        "image": "fig14_pcap_error.png",
        "zoom": (1.02, 1.07), "pan": ((0.5, 0.5), (0.5, 0.55)),
        "spot": (0.01, 0.84, 0.99, 0.94),
        "captions": [
            {"id": "s13c1", "text": "PCAP 格式错误也会在页面下方给出可读提示", "say": "P C A P 格式错误，也会在页面下方给出可读提示。"},
            {"id": "s13c2", "text": "空文件、缺列、非 IPv4、样本不足都有对应错误码", "say": "空文件、缺列、非 I P v 四、样本不足，都有对应错误码。"},
        ],
    },
    {
        "id": "s14", "kind": "image", "chapter": "06 导出",
        "image": "fig15_export_report.png",
        "zoom": (1.02, 1.09), "pan": ((0.5, 0.3), (0.5, 0.55)),
        "spot": (0.08, 0.03, 0.94, 0.25),
        "captions": [
            {"id": "s14c1", "text": "支持导出完整 CSV 与独立 HTML 报告", "say": "支持导出完整 CSV 与独立 H T M L 报告。"},
            {"id": "s14c2", "text": "CSV 带 UTF-8 BOM，并对公式前缀做转义", "say": "CSV 带 U T F 八 B O M，并对公式前缀做转义。"},
            {"id": "s14c3", "text": "HTML 离线可打开，包含 KPI、风险分布和 Top 30", "say": "H T M L 离线可打开，包含 K P I、风险分布和前三十条高风险流。"},
        ],
    },
    {
        "id": "s15", "kind": "image", "chapter": "07 架构与测试",
        "image": "fig17_architecture.png",
        "zoom": (1.02, 1.08), "pan": ((0.5, 0.45), (0.5, 0.5)),
        "captions": [
            {"id": "s15c1", "text": "项目分成浏览器、Flask API、分析引擎和数据四层", "say": "项目分成浏览器、Flask A P I、分析引擎和数据四层。"},
            {"id": "s15c2", "text": "单文件前端离线运行，模型和解析全部在本地完成", "say": "单文件前端离线运行，模型和解析全部在本地完成。"},
            {"id": "s15c3", "text": "19 项自动化测试、浏览器端到端测试和 15 张界面截图", "say": "十九项自动化测试、浏览器端到端测试，以及十五张界面截图。"},
        ],
    },
    {
        "id": "s16", "kind": "outro", "chapter": "结束",
        "image": "fig18_pipeline.png",
        "captions": [
            {"id": "s16c1", "text": "本地运行，方案可解释，结果可复现", "say": "本地运行，方案可解释，结果可复现。"},
            {"id": "s16c2", "text": "谢谢观看", "say": "谢谢观看。"},
        ],
    },
]


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    candidates = ["msyhbd.ttc", "msyh.ttc", "simhei.ttf"] if bold else ["msyh.ttc", "simhei.ttf", "msyhbd.ttc"]
    for name in candidates:
        p = Path(r"C:\Windows\Fonts") / name
        if p.exists():
            return ImageFont.truetype(str(p), size=size)
    return ImageFont.load_default()


F_BRAND = font(24, True)
F_META = font(19)
F_CHAPTER = font(25, True)
F_TAG = font(18, True)
F_CAPTION = font(37)
F_CAPTION_SMALL = font(33)
F_TITLE_S = font(58, True)
F_TITLE_L = font(84, True)
F_SUB = font(31)
F_HERO = font(112, True)
F_OUT_SUB = font(41)
F_CHIP = font(26, True)
F_METRIC = font(34, True)
F_METRIC_LABEL = font(19)
F_SIDE_TITLE = font(76, True)
F_SIDE_VALUE = font(34, True)
F_SIDE_LABEL = font(19)
F_SIDE_EVIDENCE = font(27)
F_SIDE_HEAD = font(22, True)
F_CALLOUT = font(58, True)
F_CALLOUT_LABEL = font(24)


def clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, v))


def ease(v: float) -> float:
    v = clamp(v)
    return v * v * (3 - 2 * v)


def make_bg() -> Image.Image:
    y = np.linspace(0, 1, H, dtype=np.float32)[:, None, None]
    top = np.array([8, 14, 27], dtype=np.float32).reshape(1, 1, 3)
    bottom = np.array([4, 8, 16], dtype=np.float32).reshape(1, 1, 3)
    arr = top * (1 - y) + bottom * y
    arr = np.broadcast_to(arr, (H, W, 3)).copy()
    yy, xx = np.mgrid[0:H, 0:W]
    glows = [
        (-120, 480, 520, (12, 180, 245), 0.24),
        (1680, 120, 500, (94, 78, 210), 0.22),
        (1300, 980, 460, (245, 150, 80), 0.10),
    ]
    for cx, cy, sig, color, amp in glows:
        g = np.exp(-(((xx - cx) / sig) ** 2 + ((yy - cy) / sig) ** 2) / 2) * amp
        arr += g[..., None] * np.array(color, dtype=np.float32).reshape(1, 1, 3)
    d = np.sqrt(((xx - W / 2) / (W / 2)) ** 2 + ((yy - H / 2) / (H / 2)) ** 2)
    arr *= np.clip(1.0 - 0.23 * d**2, 0.62, 1.0)[..., None]
    arr = np.clip(arr, 0, 255).astype(np.uint8)
    img = Image.fromarray(arr, "RGB")
    d = ImageDraw.Draw(img, "RGBA")
    for x in range(0, W, 80):
        d.line([(x, 0), (x, H)], fill=(255, 255, 255, 4), width=1)
    for y in range(0, H, 80):
        d.line([(0, y), (W, y)], fill=(255, 255, 255, 4), width=1)
    return img


BACKGROUND = make_bg()
DARKBG = ImageEnhance.Brightness(BACKGROUND).enhance(0.55)


def rounded_box(draw: ImageDraw.ImageDraw, box, radius: int, fill=None, outline=None, width: int = 1):
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def render_title_card() -> Image.Image:
    src = Image.open(ASSETS / "fig04_charts.png").convert("RGB")
    bg = ImageOps.fit(src, (W, H), Image.Resampling.LANCZOS, centering=(0.5, 0.45))
    bg = bg.filter(ImageFilter.GaussianBlur(20))
    bg = ImageEnhance.Brightness(bg).enhance(0.33)
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    for yy in range(H):
        a = int(100 + 150 * (yy / H))
        od.line([(0, yy), (W, yy)], fill=(3, 7, 15, a))
    card = Image.alpha_composite(bg.convert("RGBA"), overlay).convert("RGB")
    d = ImageDraw.Draw(card, "RGBA")
    d.text((112, 64), "TLS TRAFFIC ANOMALY LAB", font=F_BRAND, fill=COL["accent"], anchor="lt")
    d.text((500, 68), "COURSE PROJECT / 2026", font=F_META, fill=COL["muted"], anchor="lt")
    d.text((112, 258), "面向加密流量的", font=F_TITLE_S, fill=COL["text"], anchor="lt")
    d.text((112, 342), "无监督异常检测与可视化平台", font=F_TITLE_L, fill=COL["text"], anchor="lt")
    d.rounded_rectangle((112, 480, 312, 487), radius=3, fill=COL["accent"])
    d.text((112, 526), "Isolation Forest · LOF · PCA · ECharts · Flask", font=F_SUB, fill=COL["muted"], anchor="lt")
    chips = ["本地离线", "不解密", "可解释", "可复现"]
    x = 112
    for c in chips:
        tw = d.textlength(c, font=F_CHIP)
        rounded_box(d, (x, 625, x + tw + 54, 681), 18, (11, 23, 40, 220), (47, 76, 108, 220), 2)
        d.text((x + 27, 652), c, font=F_CHIP, fill=COL["text"], anchor="lm")
        x += tw + 54 + 18
    d.text((W - 112, H - 124), "课程设计演示 · 2026", font=F_META, fill=COL["muted"], anchor="rt")
    return card


def render_outro_card() -> Image.Image:
    card = BACKGROUND.copy()
    d = ImageDraw.Draw(card, "RGBA")
    d.text((W / 2, 300), "谢谢观看", font=F_HERO, fill=COL["text"], anchor="mm")
    d.rounded_rectangle((W / 2 - 110, 386, W / 2 + 110, 393), radius=3, fill=COL["accent"])
    d.text((W / 2, 462), "加密流量无监督异常检测与可视化分析平台", font=F_OUT_SUB, fill=COL["muted"], anchor="mm")
    metrics = [("600", "演示流量"), ("90", "合成异常"), ("F1 0.747", "默认策略"), ("AUC 0.972", "排序质量"), ("19", "自动化测试")]
    total_w = 5 * 250 + 4 * 18
    x = (W - total_w) / 2
    for value, label in metrics:
        rounded_box(d, (x, 585, x + 250, 700), 20, (10, 21, 37, 230), (35, 58, 88, 230), 2)
        d.text((x + 125, 625), value, font=F_METRIC, fill=COL["accent"], anchor="mm")
        d.text((x + 125, 670), label, font=F_METRIC_LABEL, fill=COL["muted"], anchor="mm")
        x += 268
    return card


TITLE_CARD = render_title_card()
OUTRO_CARD = render_outro_card()


def load_audio_duration(path: Path) -> float:
    with wave.open(str(path), "rb") as w:
        return w.getnframes() / w.getframerate()


def read_wav_float(path: Path) -> tuple[np.ndarray, int]:
    with wave.open(str(path), "rb") as w:
        sr = w.getframerate()
        channels = w.getnchannels()
        width = w.getsampwidth()
        raw = w.readframes(w.getnframes())
    if width != 2:
        raise ValueError(f"Unsupported WAV sample width {width} in {path}")
    data = np.frombuffer(raw, dtype="<i2").astype(np.float32) / 32768.0
    if channels > 1:
        data = data.reshape(-1, channels).mean(axis=1)
    return data, sr


def resample_linear(data: np.ndarray, src_sr: int, dst_sr: int) -> np.ndarray:
    if src_sr == dst_sr:
        return data
    n = int(round(len(data) * dst_sr / src_sr))
    if n <= 0:
        return np.zeros(0, dtype=np.float32)
    xp = np.linspace(0, len(data) - 1, len(data), dtype=np.float64)
    xq = np.linspace(0, len(data) - 1, n, dtype=np.float64)
    return np.interp(xq, xp, data).astype(np.float32)


def build_voice_script() -> list[dict]:
    items = []
    for sc in SCENES:
        for cap in sc["captions"]:
            items.append({"id": cap["id"], "say": cap["say"]})
    return items


def run_tts():
    TTS.mkdir(parents=True, exist_ok=True)
    script = VID / "voice_script.json"
    script.write_text(json.dumps(build_voice_script(), ensure_ascii=False, indent=2), encoding="utf-8")
    cmd = [
        "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
        "-File", str(VID / "synthesize.ps1"),
        "-InputJson", str(script), "-OutDir", str(TTS),
    ]
    print("Synthesizing narration with Windows SAPI...")
    subprocess.run(cmd, check=True)
    missing = [c["id"] for sc in SCENES for c in sc["captions"] if not (TTS / f"{c['id']}.wav").exists()]
    if missing:
        raise RuntimeError(f"TTS output missing: {missing}")


def make_timeline() -> tuple[list[dict], dict]:
    t = 0.0
    out = []
    durations = {}
    for sc in SCENES:
        start = t
        t += float(sc.get("lead", 0.42))
        caps = []
        for cap in sc["captions"]:
            d = load_audio_duration(TTS / f"{cap['id']}.wav")
            audio_end = t + d
            caps.append({
                **cap,
                "start": round(t, 3),
                "audio_end": round(audio_end, 3),
                "end": round(audio_end + 0.10, 3),
            })
            t = audio_end + 0.14
        end = t + 0.58
        for i, cap in enumerate(caps):
            if i + 1 < len(caps):
                cap["show_end"] = caps[i + 1]["start"]
            else:
                cap["show_end"] = round(end - 0.18, 3)
        out.append({**{k: v for k, v in sc.items() if k != "captions"}, "start": round(start, 3), "end": round(end, 3), "captions": caps})
        durations[sc["id"]] = round(end - start, 3)
        t = end
    return out, {"total": round(t, 3), "scenes": durations}


def make_music(total: float) -> np.ndarray:
    n = int(total * SR) + 1
    out = np.zeros(n, dtype=np.float32)
    chords = [
        (110.00, 164.81, 220.00, 261.63),  # A minor
        (87.31, 130.81, 174.61, 220.00),   # F
        (130.81, 196.00, 261.63, 329.63),  # C
        (98.00, 146.83, 196.00, 246.94),   # G
    ]
    chord_len = 8.0
    for ci, start in enumerate(np.arange(0, total, chord_len)):
        chord = chords[ci % 4]
        length = min(chord_len, total - start)
        if length <= 0:
            break
        nn = int(length * SR)
        tt = np.arange(nn, dtype=np.float32) / SR
        attack = np.minimum(1.0, tt / 1.6)
        release = np.minimum(1.0, (length - tt) / 1.6)
        env = attack * release
        pad = np.zeros(nn, dtype=np.float32)
        for k, f in enumerate(chord):
            pad += np.sin(2 * np.pi * f * tt + k * 0.7) * (0.10 if k < 2 else 0.055)
        pad += 0.03 * np.sin(2 * np.pi * (chord[0] / 2) * tt)
        out[int(start * SR): int(start * SR) + nn] += pad * env * 0.63
        for k in range(max(1, int(length / 0.95))):
            note = chord[(k * 3 + ci) % len(chord)] * (2.0 if k % 7 == 6 else 1.0)
            nt = np.arange(int(2.4 * SR), dtype=np.float32) / SR
            pluck = (np.sin(2 * np.pi * note * nt) + 0.28 * np.sin(4 * np.pi * note * nt)) * np.exp(-nt * 3.2)
            pluck *= np.minimum(1.0, nt / 0.008) * 0.06
            pos = int((start + k * 0.95) * SR)
            if pos + len(pluck) > n:
                pluck = pluck[: max(0, n - pos)]
            if len(pluck):
                out[pos:pos + len(pluck)] += pluck
    peak = float(np.max(np.abs(out))) if len(out) else 1.0
    if peak > 0:
        out = out / peak * 0.085
    fade = np.ones(n, dtype=np.float32)
    fi = int(1.8 * SR)
    fo = int(2.2 * SR)
    fade[:fi] = np.linspace(0, 1, fi)
    fade[-fo:] = np.linspace(1, 0, fo)
    return out * fade


def write_wav(path: Path, samples: np.ndarray, sr: int):
    samples = np.clip(samples, -1.0, 1.0)
    pcm = (samples * 32767.0).astype("<i2")
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(sr)
        w.writeframes(pcm.tobytes())


def mix_audio(timeline: list[dict], total: float):
    n = int(total * SR) + 1
    voice = np.zeros(n, dtype=np.float32)
    cursor = 0
    for sc in timeline:
        for cap in sc["captions"]:
            data, sr = read_wav_float(TTS / f"{cap['id']}.wav")
            if sr != SR:
                data = resample_linear(data, sr, SR)
            # tiny de-click fade
            ramps = min(len(data), int(0.006 * SR))
            if ramps:
                data[:ramps] *= np.linspace(0, 1, ramps, dtype=np.float32)
                data[-ramps:] *= np.linspace(1, 0, ramps, dtype=np.float32)
            pos = int(cap["start"] * SR)
            end = min(n, pos + len(data))
            if end > pos:
                voice[pos:end] += data[: end - pos]
            cursor = max(cursor, end)
    peak = float(np.max(np.abs(voice))) if n else 1.0
    if peak > 0:
        voice *= 0.92 / peak
    music = make_music(total)
    if len(music) < n:
        music = np.pad(music, (0, n - len(music)))
    else:
        music = music[:n]
    mix = voice + music * 0.42
    peak = float(np.max(np.abs(mix))) if n else 1.0
    if peak > 0.98:
        mix *= 0.98 / peak
    write_wav(VID / "audio.wav", mix, SR)
    print(f"Audio: {total:.1f}s, peak={float(np.max(np.abs(mix))):.3f}, voice_peak={float(np.max(np.abs(voice))):.3f}")


def srt_time(sec: float) -> str:
    sec = max(0.0, sec)
    h = int(sec // 3600)
    m = int((sec % 3600) // 60)
    s = int(sec % 60)
    ms = int(round((sec - int(sec)) * 1000))
    if ms == 1000:
        s += 1
        ms = 0
    return f"{h:02d}:{m:02d}:{s:02d},{ms:03d}"


def write_srt(timeline: list[dict]):
    lines = []
    i = 1
    for sc in timeline:
        for cap in sc["captions"]:
            lines += [str(i), f"{srt_time(cap['start'])} --> {srt_time(cap['end'])}", cap["text"], ""]
            i += 1
    (VID / "demo_subtitles.srt").write_text("\n".join(lines), encoding="utf-8")
    print(f"Subtitles: {i - 1} entries")


def image_for(scene: dict) -> Image.Image:
    p = ASSETS / scene["image"]
    return Image.open(p).convert("RGB")


def draw_callouts(frame: Image.Image, callouts):
    d = ImageDraw.Draw(frame, "RGBA")
    x = 80
    for value, label in callouts:
        d.rounded_rectangle((x, 630, x + 560, 840), radius=24, fill=(8, 15, 28, 225),
                            outline=(38, 61, 90, 225), width=2)
        d.text((x + 280, 706), value, font=F_CALLOUT, fill=COL["accent"], anchor="mm")
        d.text((x + 280, 782), label, font=F_CALLOUT_LABEL, fill=COL["muted"], anchor="mm")
        x += 600


def draw_detail_panel(frame: Image.Image):
    d = ImageDraw.Draw(frame, "RGBA")
    d.rounded_rectangle((720, 118, 1832, 902), radius=24, fill=(8, 15, 28, 226),
                        outline=(38, 61, 90, 225), width=2)
    d.text((760, 152), "SINGLE FLOW PROFILE", font=F_SIDE_HEAD, fill=COL["accent"], anchor="lt")
    d.text((760, 184), "FLW-0285", font=F_SIDE_TITLE, fill=COL["text"], anchor="lt")
    chip_x = 1628
    d.rounded_rectangle((chip_x, 196, chip_x + 132, 248), radius=26, fill=(60, 18, 32, 235),
                        outline=(255, 91, 124, 230), width=2)
    d.text((chip_x + 66, 222), "高风险", font=F_CHIP, fill=(255, 123, 148), anchor="mm")
    d.text((760, 276), "192.168.10.23:49540  →  203.0.113.21:443", font=F_SUB, fill=COL["muted"], anchor="lt")
    d.line([(760, 328), (1790, 328)], fill=(35, 56, 84, 230), width=2)
    cells = [
        ("最终得分", "1.000", 760, 356),
        ("上行 / 下行字节比", "7334.00", 1290, 356),
        ("持续时间", "6.413 s", 760, 450),
        ("包 / 字节", "19 / 7,342", 1290, 450),
    ]
    for label, value, x, y in cells:
        d.text((x, y), label, font=F_SIDE_LABEL, fill=COL["muted"], anchor="lt")
        d.text((x, y + 30), value, font=F_SIDE_VALUE, fill=COL["text"], anchor="lt")
    d.line([(760, 543), (1790, 543)], fill=(35, 56, 84, 230), width=2)
    d.text((760, 565), "异常证据（规则侧旁路，不参与排序）", font=F_SIDE_HEAD, fill=COL["accent"], anchor="lt")
    evidence = [
        "上行/下行字节比显著偏高，存在数据外传风险",
        "上下行字节比偏高（稳健 Z=10695.1）",
        "上下行包数比偏高（稳健 Z=11.3）",
        "包间隔波动偏高（稳健 Z=3.4）",
    ]
    for i, text in enumerate(evidence):
        y = 612 + i * 52
        d.ellipse((762, y + 11, 774, y + 23), fill=COL["accent"])
        d.text((792, y), text, font=F_SIDE_EVIDENCE, fill=(226, 234, 246), anchor="lt")
    d.text((760, 838), "左侧：五元组、评分、证据、行为雷达图与 IAT 序列；点击右侧流表可切换样本。",
           font=F_META, fill=(116, 136, 160), anchor="lt")


def render_frame(scene: dict, cap: dict | None, t: float, total: float) -> Image.Image:
    s = scene["start"]
    e = scene["end"]
    if scene["kind"] in ("intro", "outro"):
        card = TITLE_CARD if scene["kind"] == "intro" else OUTRO_CARD
        alpha = min(clamp((t - s) / 0.8), clamp((e - t) / 0.38))
        frame = Image.blend(BACKGROUND, card, alpha)
        draw_top = False
    else:
        frame = BACKGROUND.copy()
        img = image_for(scene)
        iw, ih = img.size
        p = clamp((t - s) / max(0.001, e - s))
        p = ease(p)
        z0, z1 = scene.get("zoom", (1.0, 1.05))
        z = z0 + (z1 - z0) * p
        c0, c1 = scene.get("pan", ((0.5, 0.5), (0.5, 0.5)))
        cx = c0[0] + (c1[0] - c0[0]) * p
        cy = c0[1] + (c1[1] - c0[1]) * p
        cw = iw / z
        ch = ih / z
        x0 = clamp(cx * iw - cw / 2, 0, iw - cw)
        y0 = clamp(cy * ih - ch / 2, 0, ih - ch)
        crop = img.crop((int(x0), int(y0), int(x0 + cw), int(y0 + ch)))
        stage = (96, 100, 660, 930) if scene.get("layout") == "detail" else (80, 100, 1840, 930)
        sw, sh = stage[2] - stage[0], stage[3] - stage[1]
        scale = min(sw / crop.width, sh / crop.height)
        dw, dh = int(crop.width * scale), int(crop.height * scale)
        dx = stage[0] + (sw - dw) // 2
        dy = 118 if scene.get("align") == "top" else stage[1] + (sh - dh) // 2
        frame.paste(crop.resize((dw, dh), Image.Resampling.LANCZOS), (dx, dy))
        d = ImageDraw.Draw(frame, "RGBA")
        d.rectangle((dx - 1, dy - 1, dx + dw, dy + dh), outline=(39, 61, 90, 220), width=1)
        if scene.get("spot"):
            u0, v0, u1, v1 = scene["spot"]
            def px(u: float) -> float:
                return dx + (u * iw - x0) / cw * dw
            def py(v: float) -> float:
                return dy + (v * ih - y0) / ch * dh
            bx0, by0, bx1, by1 = px(u0), py(v0), px(u1), py(v1)
            pulse = 0.62 + 0.38 * (0.5 + 0.5 * math.sin((t - s) * 2.6))
            d.rounded_rectangle((bx0, by0, bx1, by1), radius=14, fill=(42, 215, 255, int(14 * pulse)),
                                outline=(42, 215, 255, int(200 * pulse)), width=3)
            # corner ticks
            tick = 26
            for xx, yy, sx, sy in [(bx0, by0, 1, 1), (bx1, by0, -1, 1), (bx0, by1, 1, -1), (bx1, by1, -1, -1)]:
                d.line([(xx, yy), (xx + sx * tick, yy)], fill=(42, 215, 255, 245), width=4)
                d.line([(xx, yy), (xx, yy + sy * tick)], fill=(42, 215, 255, 245), width=4)
        # fade image in/out
        a = 1.0 - min(clamp((t - s) / 0.35), clamp((e - t) / 0.22))
        if a > 0:
            d.rectangle(stage, fill=(5, 9, 18, int(240 * a)))
        if scene.get("layout") == "detail":
            draw_detail_panel(frame)
        if scene.get("callouts"):
            draw_callouts(frame, scene["callouts"])
        draw_top = True
    if draw_top:
        d = ImageDraw.Draw(frame, "RGBA")
        d.text((80, 26), "TLS TRAFFIC ANOMALY LAB", font=F_BRAND, fill=COL["accent"], anchor="lt")
        bw = d.textlength("TLS TRAFFIC ANOMALY LAB", font=F_BRAND)
        d.line([(80 + bw + 30, 29), (80 + bw + 30, 52)], fill=(45, 66, 95, 230), width=2)
        d.text((80 + bw + 50, 28), scene["chapter"], font=F_CHAPTER, fill=COL["text"], anchor="lt")
        d.text((W - 80, 30), "课程设计演示 · 2026", font=F_META, fill=COL["muted"], anchor="rt")
        d.line([(80, 76), (W - 80, 76)], fill=(28, 45, 70, 230), width=2)
        prog = clamp(t / total)
        d.line([(80, 76), (80 + int((W - 160) * prog), 76)], fill=COL["accent"], width=3)
    # caption bar
    if cap is not None:
        text = cap["text"]
        d = ImageDraw.Draw(frame, "RGBA")
        cf = F_CAPTION
        tw = d.textlength(text, font=cf)
        if tw > 1550:
            cf = F_CAPTION_SMALL
            tw = d.textlength(text, font=cf)
        box_w = max(760, int(tw + 130))
        x0 = (W - box_w) // 2
        y0 = 944
        d.rounded_rectangle((x0, y0, x0 + box_w, y0 + 96), radius=22, fill=(3, 8, 17, 224),
                            outline=(35, 55, 83, 235), width=2)
        d.rounded_rectangle((x0 + 26, y0 + 26, x0 + 32, y0 + 70), radius=3, fill=COL["accent"])
        d.text((x0 + 52, y0 + 48), text, font=cf, fill=(247, 251, 255), anchor="lm")
    return frame


def caption_at(scene: dict, t: float) -> dict | None:
    for cap in scene["captions"]:
        if cap["start"] <= t < cap["show_end"]:
            return cap
    return None


def render_video(timeline: list[dict], total: float):
    out = VID / "demo_video.mp4"
    tmp = VID / "demo_video.silent.mp4"
    cmd = [
        FFMPEG, "-y", "-loglevel", "error",
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
        "-an", "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-pix_fmt", "yuv420p",
        "-movflags", "+faststart", str(tmp),
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdin
    frame_i = 0
    for sc in timeline:
        n = int(round((sc["end"] - sc["start"]) * FPS))
        for k in range(n):
            t = sc["start"] + k / FPS
            cap = caption_at(sc, t)
            frame = render_frame(sc, cap, t, total)
            proc.stdin.write(frame.tobytes())
            frame_i += 1
        print(f"  rendered {sc['id']} {sc['chapter']} ({n} frames)")
    proc.stdin.close()
    err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"ffmpeg video encode failed: {err}")
    audio = VID / "audio.wav"
    cmd = [
        FFMPEG, "-y", "-loglevel", "error",
        "-i", str(tmp), "-i", str(audio),
        "-c:v", "copy", "-c:a", "aac", "-b:a", "192k", "-ar", "44100", "-ac", "2",
        "-movflags", "+faststart", "-metadata", "title=加密流量无监督异常检测与可视化分析平台 演示",
        "-shortest", str(out),
    ]
    subprocess.run(cmd, check=True)
    tmp.unlink(missing_ok=True)
    print(f"Video complete: {out} ({frame_i} frames, {total:.1f}s)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--audio-only", action="store_true")
    parser.add_argument("--skip-tts", action="store_true")
    parser.add_argument("--render", action="store_true")
    args = parser.parse_args()

    if not args.skip_tts:
        run_tts()
    timeline, info = make_timeline()
    (VID / "timeline.json").write_text(json.dumps({"info": info, "scenes": timeline}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Timeline: {info['total']:.1f}s, {sum(len(s['captions']) for s in timeline)} captions")
    for sc in timeline:
        print(f"  {sc['id']} {sc['start']:6.1f}-{sc['end']:6.1f}  {sc['chapter']}")
    mix_audio(timeline, info["total"])
    write_srt(timeline)
    if args.audio_only:
        return
    render_video(timeline, info["total"])
    shutil.copy2(VID / "demo_video.mp4", ROOT / "加密流量异常检测平台_演示视频.mp4")
    shutil.copy2(VID / "demo_subtitles.srt", ROOT / "加密流量异常检测平台_演示视频_字幕.srt")
    print("Copied final video and subtitles to project root.")


if __name__ == "__main__":
    main()
