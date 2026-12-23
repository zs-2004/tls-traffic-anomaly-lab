# -*- coding: utf-8 -*-
"""生成《面向加密流量的无监督异常检测与可视化分析平台》课程设计报告。"""
from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

BASE = Path(__file__).resolve().parent.parent
ASSETS = BASE / "report_assets"
OUT = BASE / "网络安全技术课程设计报告_加密流量无监督异常检测平台.docx"

# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------
def run_font(run, east="宋体", latin="Times New Roman", size=10.5, bold=False, color=None, italic=False):
    run.font.name = latin
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    rpr = run._element.get_or_add_rPr()
    rpr.rFonts.set(qn("w:eastAsia"), east)


def style_font(style, east="宋体", latin="Times New Roman", size=10.5, bold=False, color=None):
    style.font.name = latin
    style.font.size = Pt(size)
    style.font.bold = bold
    if color:
        style.font.color.rgb = RGBColor.from_string(color)
    rpr = style.element.get_or_add_rPr()
    if rpr.rFonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    rpr.rFonts.set(qn("w:eastAsia"), east)


def shade_cell(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    shd.set(qn("w:val"), "clear")
    tc_pr.append(shd)


def add_field(paragraph, code, placeholder="", size=10.5):
    run = paragraph.add_run()
    run.font.size = Pt(size)
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = code
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    text = OxmlElement("w:t")
    text.text = placeholder
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.append(begin)
    run._r.append(instr)
    run._r.append(separate)
    run._r.append(text)
    run._r.append(end)


def shade_paragraph(paragraph, fill):
    p_pr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    shd.set(qn("w:val"), "clear")
    p_pr.insert_element_before(
        shd,
        "w:tabs",
        "w:suppressAutoHyphens",
        "w:kinsoku",
        "w:wordWrap",
        "w:overflowPunct",
        "w:topLinePunct",
        "w:autoSpaceDE",
        "w:autoSpaceDN",
        "w:bidi",
        "w:adjustRightInd",
        "w:snapToGrid",
        "w:spacing",
        "w:ind",
        "w:contextualSpacing",
        "w:mirrorIndents",
        "w:suppressOverlap",
        "w:jc",
        "w:textDirection",
        "w:textAlignment",
        "w:textboxTightWrap",
        "w:outlineLvl",
        "w:divId",
        "w:cnfStyle",
        "w:rPr",
        "w:sectPr",
        "w:pPrChange",
    )


def paragraph_border_bottom(paragraph, color="2B9EB3", size=8, space=4):
    p_pr = paragraph._p.get_or_add_pPr()
    p_bdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), str(size))
    bottom.set(qn("w:space"), str(space))
    bottom.set(qn("w:color"), color)
    p_bdr.append(bottom)
    p_pr.insert_element_before(
        p_bdr,
        "w:shd",
        "w:tabs",
        "w:suppressAutoHyphens",
        "w:kinsoku",
        "w:wordWrap",
        "w:overflowPunct",
        "w:topLinePunct",
        "w:autoSpaceDE",
        "w:autoSpaceDN",
        "w:bidi",
        "w:adjustRightInd",
        "w:snapToGrid",
        "w:spacing",
        "w:ind",
        "w:contextualSpacing",
        "w:mirrorIndents",
        "w:suppressOverlap",
        "w:jc",
        "w:textDirection",
        "w:textAlignment",
        "w:textboxTightWrap",
        "w:outlineLvl",
        "w:divId",
        "w:cnfStyle",
        "w:rPr",
        "w:sectPr",
        "w:pPrChange",
    )


# ---------------------------------------------------------------------------
# Document setup
# ---------------------------------------------------------------------------
def configure_styles(doc):
    styles = doc.styles
    normal = styles["Normal"]
    style_font(normal, size=10.5)
    normal.paragraph_format.line_spacing = 1.5
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(0)

    for name, size, color, before, after in (
        ("Heading 1", 16, "0F3D5E", 0, 16),
        ("Heading 2", 13, "0E5A7A", 14, 8),
        ("Heading 3", 11.5, "1F4E79", 10, 6),
    ):
        st = styles[name]
        style_font(st, east="微软雅黑", latin="微软雅黑", size=size, bold=True, color=color)
        st.paragraph_format.space_before = Pt(before)
        st.paragraph_format.space_after = Pt(after)
        st.paragraph_format.keep_with_next = True
        st.paragraph_format.line_spacing = 1.2

    body = styles.add_style("BodyCN", 1)
    body.base_style = styles["Normal"]
    style_font(body, size=10.5)
    body.paragraph_format.first_line_indent = Pt(21)
    body.paragraph_format.line_spacing = 1.5
    body.paragraph_format.space_before = Pt(0)
    body.paragraph_format.space_after = Pt(6)
    body.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    no_indent = styles.add_style("BodyNoIndent", 1)
    no_indent.base_style = styles["Normal"]
    style_font(no_indent, size=10.5)
    no_indent.paragraph_format.first_line_indent = None
    no_indent.paragraph_format.line_spacing = 1.5
    no_indent.paragraph_format.space_before = Pt(0)
    no_indent.paragraph_format.space_after = Pt(6)
    no_indent.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    front = styles.add_style("FrontTitle", 1)
    front.base_style = styles["Normal"]
    style_font(front, east="微软雅黑", latin="微软雅黑", size=22, bold=True, color="0F3D5E")
    front.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    front.paragraph_format.space_before = Pt(6)
    front.paragraph_format.space_after = Pt(22)

    fig_cap = styles.add_style("FigCaption", 1)
    fig_cap.base_style = styles["Normal"]
    style_font(fig_cap, size=9, color="526477")
    fig_cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fig_cap.paragraph_format.space_before = Pt(4)
    fig_cap.paragraph_format.space_after = Pt(2)
    fig_cap.paragraph_format.keep_with_next = True

    note = styles.add_style("FigureNote", 1)
    note.base_style = styles["Normal"]
    style_font(note, size=9.2, color="2F4052")
    note.paragraph_format.first_line_indent = None
    note.paragraph_format.left_indent = Cm(0.2)
    note.paragraph_format.right_indent = Cm(0.2)
    note.paragraph_format.line_spacing = 1.3
    note.paragraph_format.space_before = Pt(1)
    note.paragraph_format.space_after = Pt(11)
    note.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    table_cap = styles.add_style("TableCaption", 1)
    table_cap.base_style = styles["Normal"]
    style_font(table_cap, size=9, color="526477")
    table_cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    table_cap.paragraph_format.space_before = Pt(8)
    table_cap.paragraph_format.space_after = Pt(4)
    table_cap.paragraph_format.keep_with_next = True

    ref = styles.add_style("ReferenceCN", 1)
    ref.base_style = styles["Normal"]
    style_font(ref, size=9.5)
    ref.paragraph_format.first_line_indent = Cm(-0.74)
    ref.paragraph_format.left_indent = Cm(0.74)
    ref.paragraph_format.line_spacing = 1.3
    ref.paragraph_format.space_before = Pt(0)
    ref.paragraph_format.space_after = Pt(4)
    ref.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    code = styles.add_style("InlineCode", 1)
    code.base_style = styles["Normal"]
    style_font(code, east="Consolas", latin="Consolas", size=8.7)
    code.paragraph_format.first_line_indent = None
    code.paragraph_format.left_indent = Cm(0.4)
    code.paragraph_format.right_indent = Cm(0.2)
    code.paragraph_format.line_spacing = 1.1
    code.paragraph_format.space_before = Pt(2)
    code.paragraph_format.space_after = Pt(8)
    code.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT

    formula = styles.add_style("FormulaCN", 1)
    formula.base_style = styles["Normal"]
    style_font(formula, east="Cambria Math", latin="Cambria Math", size=10.5)
    formula.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    formula.paragraph_format.first_line_indent = None
    formula.paragraph_format.space_before = Pt(2)
    formula.paragraph_format.space_after = Pt(4)

    for toc_name, size, bold in (("TOC 1", 10.5, True), ("TOC 2", 9.8, False)):
        try:
            st = styles[toc_name]
        except KeyError:
            continue
        style_font(st, size=size, bold=bold)


def setup_page(doc):
    section = doc.sections[0]
    section.page_width = Cm(21.0)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(2.3)
    section.bottom_margin = Cm(2.2)
    section.left_margin = Cm(2.3)
    section.right_margin = Cm(2.3)
    section.header_distance = Cm(1.2)
    section.footer_distance = Cm(1.2)
    section.different_first_page_header_footer = True

    header = section.header
    hp = header.paragraphs[0]
    hp.paragraph_format.tab_stops.add_tab_stop(Cm(16.4), WD_TAB_ALIGNMENT.RIGHT)
    hp.paragraph_format.space_after = Pt(2)
    r1 = hp.add_run("网络安全技术课程设计")
    run_font(r1, east="微软雅黑", latin="微软雅黑", size=8, color="526477")
    hp.add_run("\t")
    r2 = hp.add_run("加密流量无监督异常检测平台")
    run_font(r2, east="微软雅黑", latin="微软雅黑", size=8, color="526477")
    paragraph_border_bottom(hp, color="C9E3EC", size=4, space=2)

    footer = section.footer
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = fp.add_run("第 ")
    run_font(r, size=8, color="6B7C8F")
    add_field(fp, "PAGE", "1", size=8)
    r = fp.add_run(" 页 / 共 ")
    run_font(r, size=8, color="6B7C8F")
    add_field(fp, "NUMPAGES", "1", size=8)
    r = fp.add_run(" 页")
    run_font(r, size=8, color="6B7C8F")

    settings = doc.settings.element
    update = OxmlElement("w:updateFields")
    update.set(qn("w:val"), "true")
    settings.append(update)


# ---------------------------------------------------------------------------
# Building blocks
# ---------------------------------------------------------------------------
def body(text="", lead=None, style="BodyCN"):
    p = doc.add_paragraph(style=style)
    if lead:
        r = p.add_run(lead)
        run_font(r, size=10.5, bold=True, color="153A57")
    r = p.add_run(text)
    run_font(r, size=10.5)
    return p


def bullet(text, lead=None):
    p = doc.add_paragraph(style="BodyNoIndent")
    p.paragraph_format.left_indent = Cm(0.74)
    p.paragraph_format.first_line_indent = Cm(-0.37)
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run("• ")
    run_font(r, size=10.5, bold=True, color="1F7A8C")
    if lead:
        r = p.add_run(lead)
        run_font(r, size=10.5, bold=True, color="153A57")
    r = p.add_run(text)
    run_font(r, size=10.5)
    return p


def heading(text, level=1, page_break=False):
    p = doc.add_paragraph(style=f"Heading {level}")
    if page_break:
        p.paragraph_format.page_break_before = True
    r = p.add_run(text)
    if level == 1:
        run_font(r, east="微软雅黑", latin="微软雅黑", size=16, bold=True, color="0F3D5E")
    elif level == 2:
        run_font(r, east="微软雅黑", latin="微软雅黑", size=13, bold=True, color="0E5A7A")
    else:
        run_font(r, east="微软雅黑", latin="微软雅黑", size=11.5, bold=True, color="1F4E79")
    return p


def formula(text):
    p = doc.add_paragraph(style="FormulaCN")
    r = p.add_run(text)
    run_font(r, east="Cambria Math", latin="Cambria Math", size=10.5)
    return p


def code(text):
    p = doc.add_paragraph(style="InlineCode")
    shade_paragraph(p, "F2F6FA")
    r = p.add_run(text)
    run_font(r, east="Consolas", latin="Consolas", size=8.7)
    return p


def figure(filename, caption, explanation, width_cm=15.5):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.keep_with_next = True
    r = p.add_run()
    r.add_picture(str(ASSETS / filename), width=Cm(width_cm))
    cap = doc.add_paragraph(caption, style="FigCaption")
    note = doc.add_paragraph(style="FigureNote")
    r = note.add_run("图释：")
    run_font(r, size=9.2, bold=True, color="1F7A8C")
    r = note.add_run(explanation)
    run_font(r, size=9.2)
    return cap


def table(headers, rows, widths, caption=None, font_size=8.5, header_fill="123B5D", first_col_bold=False):
    if caption:
        doc.add_paragraph(caption, style="TableCaption")
    table_obj = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table_obj.style = "Table Grid"
    table_obj.alignment = WD_TABLE_ALIGNMENT.CENTER
    table_obj.autofit = False
    # Repeat header and prevent row splitting
    tr_pr = table_obj.rows[0]._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tbl_header.set(qn("w:val"), "true")
    tr_pr.append(tbl_header)

    for col_index, width in enumerate(widths):
        for cell in table_obj.columns[col_index].cells:
            cell.width = Cm(width)

    for col_index, text in enumerate(headers):
        cell = table_obj.cell(0, col_index)
        shade_cell(cell, header_fill)
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.line_spacing = 1.05
        r = p.add_run(str(text))
        run_font(r, east="微软雅黑", latin="微软雅黑", size=font_size, bold=True, color="FFFFFF")

    for row_index, row in enumerate(rows, start=1):
        tr_pr = table_obj.rows[row_index]._tr.get_or_add_trPr()
        cant_split = OxmlElement("w:cantSplit")
        cant_split.set(qn("w:val"), "true")
        tr_pr.append(cant_split)
        fill = "F2F7FB" if row_index % 2 == 0 else "FFFFFF"
        for col_index, text in enumerate(row):
            cell = table_obj.cell(row_index, col_index)
            shade_cell(cell, fill)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.08
            r = p.add_run(str(text))
            run_font(r, size=font_size, bold=(first_col_bold and col_index == 0))
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(0)
    spacer.paragraph_format.line_spacing = 1.0
    spacer.add_run("").font.size = Pt(2)
    return table_obj


def figure_placeholder_break():
    """Add a compact spacer after a dense figure block."""
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.line_spacing = 1.0
    p.add_run("").font.size = Pt(2)


# ---------------------------------------------------------------------------
# Cover, abstracts, table of contents
# ---------------------------------------------------------------------------
def cover():
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(24)
    r = p.add_run("NETWORK SECURITY · COURSE PROJECT · 2026")
    run_font(r, east="微软雅黑", latin="微软雅黑", size=9, bold=True, color="1F7A8C")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(26)
    r = p.add_run("网络安全技术课程设计")
    run_font(r, east="微软雅黑", latin="微软雅黑", size=15, bold=False, color="526477")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.line_spacing = 1.15
    r = p.add_run("面向加密流量的")
    run_font(r, east="微软雅黑", latin="微软雅黑", size=28, bold=True, color="0F3D5E")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(18)
    p.paragraph_format.line_spacing = 1.15
    r = p.add_run("无监督异常检测与可视化分析平台")
    run_font(r, east="微软雅黑", latin="微软雅黑", size=28, bold=True, color="0F3D5E")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(8)
    r = p.add_run("课 程 设 计 报 告")
    run_font(r, east="微软雅黑", latin="微软雅黑", size=17, bold=False, color="1F7A8C")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(18)
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run("在不解密 payload 的前提下，用统计特征与无监督学习识别可疑行为")
    run_font(r, size=10, italic=True, color="526477")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(28)
    r = p.add_run("—" * 58)
    run_font(r, east="宋体", latin="宋体", size=8, color="B7D7E3")

    info = [
        ("项目名称", "面向加密流量的无监督异常检测与可视化分析平台"),
        ("课程名称", "网络安全技术"),
        ("学生姓名", "________________"),
        ("学    号", "________________"),
        ("班    级", "________________"),
        ("指导教师", "________________"),
        ("完成日期", "2026 年 12 月"),
    ]
    t = doc.add_table(rows=len(info), cols=2)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    t.columns[0].width = Cm(3.6)
    t.columns[1].width = Cm(9.8)
    for i, (label, value) in enumerate(info):
        row = t.rows[i]
        row.height = Cm(0.92)
        c0, c1 = row.cells
        c0.width = Cm(3.6)
        c1.width = Cm(9.8)
        c0.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        c1.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        p0 = c0.paragraphs[0]
        p0.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        p0.paragraph_format.space_before = Pt(0)
        p0.paragraph_format.space_after = Pt(0)
        r = p0.add_run(label + "：")
        run_font(r, east="微软雅黑", latin="微软雅黑", size=10.5, bold=True, color="153A57")
        p1 = c1.paragraphs[0]
        p1.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p1.paragraph_format.space_before = Pt(0)
        p1.paragraph_format.space_after = Pt(0)
        r = p1.add_run(value)
        run_font(r, size=10.5, color="1F2D3A")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(46)
    p.paragraph_format.space_after = Pt(0)
    r = p.add_run("TLS TRAFFIC ANOMALY LAB")
    run_font(r, east="微软雅黑", latin="微软雅黑", size=9, bold=True, color="8AA8B8")


def abstract_cn():
    heading("摘  要", 1, page_break=False)
    paragraphs = [
        "随着 TLS 1.2/1.3 的广泛部署，网络流量的机密性和完整性得到显著提升，但流量分析、异常检测与内部威胁发现也面临“看不到载荷”的现实约束。传统深度包检测依赖明文内容，在全面加密的环境中难以直接适用；完全依赖解密则受到证书、密钥、隐私与合规条件的限制。利用流级统计特征和 TLS 握手元数据进行不解密分析，成为兼顾隐私与可观测性的重要途径。",
        "本项目设计并实现了一个面向加密流量的无监督异常检测与可视化分析平台。系统以纯 Python 实现经典 PCAP 解析与 TCP 轻量重组，从 ClientHello 中提取 SNI、TLS 版本与 JA3 指纹；同时支持上传 12 维流统计特征 CSV。检测层将 Isolation Forest、局部异常因子 LOF、PCA 重构误差和四条透明统计规则进行百分位归一与加权集成，通过污染率参数确定 Top-K，并给出高、中、可疑、低、正常五级风险与可解释理由。标签文件只在检测完成后参与 Precision、Recall、F1、AUC、AP、混淆矩阵、策略对比、子类型召回、污染率敏感性和 Novelty AUC 评估，不参与训练与排序。",
        "系统前端使用本地 ECharts，提供风险环图、PCA 散点、时间趋势、得分直方图、规则命中、模型一致性、流级表格、雷达画像与 IAT 序列等联动视图；后端使用 Flask 提供内存解析、统一错误码、CSV 与独立 HTML 报告导出，并通过 CSP、HTML 转义、CSV 公式前缀转义、文件大小与行数限制等措施降低常见风险。",
        "在 600 条演示流、90 条合成异常的基准上，默认污染率为 0.10 时集成策略取得查准率 0.933、查全率 0.622、F1 0.747、AUC 0.972；将污染率调整到 0.15 时 F1 提升到 0.822。实验表明，多模型旁路证据可以互补，Top-K 设定与真实异常比例之间的错配对召回率具有决定性影响。系统通过 19 项单元/接口测试以及真实浏览器端到端验证，可在本地离线运行，适合作为网络安全课程中理解“加密流量—统计特征—无监督检测—可复现评估”这一完整链路的原型平台。",
    ]
    for text in paragraphs:
        body(text)
    p = doc.add_paragraph(style="BodyNoIndent")
    p.paragraph_format.space_before = Pt(8)
    r = p.add_run("关键词：")
    run_font(r, size=10.5, bold=True, color="153A57")
    r = p.add_run("加密流量；无监督异常检测；Isolation Forest；局部异常因子；PCA；可视分析")
    run_font(r, size=10.5)


def abstract_en():
    heading("Abstract", 1, page_break=False)
    paragraphs = [
        "The widespread adoption of TLS 1.2/1.3 protects confidentiality and integrity, but it also limits payload-based inspection. In environments where full decryption is not permitted or not feasible, flow-level statistics and TLS handshake metadata provide a practical visibility layer. This project designs and implements a local, offline platform for unsupervised anomaly detection and visual analysis of encrypted traffic.",
        "The platform parses classic PCAP files with pure Python, performs lightweight TCP reassembly, and extracts SNI, TLS version and JA3 from ClientHello records. It also accepts CSV files containing 12 flow features. Isolation Forest, Local Outlier Factor, PCA reconstruction error and four transparent statistical rules are converted to percentile scores and fused into an ensemble. The contamination parameter determines Top-K, and flows are graded into five risk levels with traceable explanations. A separate label file is used only after detection for precision, recall, F1, AUC, average precision, confusion matrix, strategy comparison, subtype recall, contamination sensitivity and novelty AUC. It never participates in training or ranking.",
        "The Flask backend processes uploads in memory, exposes a small JSON API, and produces UTF-8 BOM CSV and standalone HTML reports. Security controls include a content security policy, strict HTML escaping, formula-prefix neutralisation, upload-size limits, row limits and bounded PCAP parsing. The front end uses locally hosted ECharts to render a risk donut, a PCA projection, a time trend, a score histogram, rule hits, model consistency, a flow table, a radar profile and an IAT series, with cross-view selection and search/filter support.",
        "On the 600-flow demo dataset with 90 synthetic anomalies, the ensemble achieves precision 0.933, recall 0.622, F1 0.747 and AUC 0.972 at contamination 0.10; F1 increases to 0.822 at contamination 0.15. The results show that complementary models improve ranking, while the mismatch between Top-K and the true anomaly rate is a key factor limiting recall. Nineteen unit/API tests and a real-browser end-to-end check pass locally. The project is intended as a course prototype for understanding the complete pipeline from encrypted traffic to reproducible evaluation.",
    ]
    for text in paragraphs:
        body(text)
    p = doc.add_paragraph(style="BodyNoIndent")
    p.paragraph_format.space_before = Pt(8)
    r = p.add_run("Keywords: ")
    run_font(r, size=10.5, bold=True, color="153A57")
    r = p.add_run("encrypted traffic; unsupervised anomaly detection; Isolation Forest; Local Outlier Factor; PCA; visual analytics")
    run_font(r, size=10.5)


def toc_line(text, page, size=10.5, bold=False, indent=0.0, before=0.0, after=0.0):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.left_indent = Cm(indent)
    pf.first_line_indent = None
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    pf.line_spacing = 1.0
    pf.tab_stops.add_tab_stop(Cm(16.4), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
    r = p.add_run(text)
    run_font(r, size=size, bold=bold, color="153A57" if bold else "333333")
    r = p.add_run("\t" + str(page))
    run_font(r, size=size, bold=bold, color="153A57" if bold else "333333")
    return p


def toc():
    p = doc.add_paragraph(style="FrontTitle")
    r = p.add_run("目  录")
    run_font(r, east="微软雅黑", latin="微软雅黑", size=22, bold=True, color="0F3D5E")

    entries = [
        ("摘  要", 2),
        ("Abstract", 3),
        ("1  绪论", 5),
        ("2  需求分析与总体设计", 7),
        ("3  数据获取、解析与流级表征", 10),
        ("4  特征工程与无监督检测模型", 13),
        ("5  系统实现", 17),
        ("6  系统运行与功能展示", 20),
        ("7  实验结果与分析", 35),
        ("8  系统测试", 39),
        ("9  安全设计、局限与改进方向", 42),
        ("10  总结与展望", 44),
        ("参考文献", 46),
        ("附录 A  项目文件、环境与运行说明", 47),
        ("附录 B  核心流程伪代码", 48),
    ]
    for text, page in entries:
        toc_line(text, page, size=11, bold=True, before=3, after=0)

    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(16)
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run("图表索引（图）")
    run_font(r, east="微软雅黑", latin="微软雅黑", size=12, bold=True, color="0F3D5E")

    figures = [
        ("图 2-1  系统总体架构", 8),
        ("图 4-1  检测与评估流水线", 13),
        ("图 6-1  首页与五步分析流程", 20),
        ("图 6-2  数据输入、策略与污染率配置", 21),
        ("图 6-3  CSV 演示数据的检测结果顶部", 22),
        ("图 6-4  风险分布、PCA 投影与四类统计图", 23),
        ("图 6-5  流级表格与选中流详情", 24),
        ("图 6-6  单条流的行为画像", 25),
        ("图 6-7  搜索与风险筛选后的流表", 26),
        ("图 6-8  标签评估总览", 27),
        ("图 6-9  策略对比与 Novelty AUC", 27),
        ("图 6-10  PCAP 演示数据的检测结果", 28),
        ("图 6-11  上传混合 CSV 与标签文件", 29),
        ("图 6-12  上传文件后的检测结果", 30),
        ("图 6-13  标签不匹配时的错误提示", 31),
        ("图 6-14  PCAP 格式错误提示", 32),
        ("图 6-15  导出的独立 HTML 报告", 33),
    ]
    for text, page in figures:
        toc_line(text, page, size=9.6, bold=False, indent=0.35, before=1.5, after=0)


# ---------------------------------------------------------------------------
# Chapters
# ---------------------------------------------------------------------------
def chapter_1():
    heading("1  绪论", 1, page_break=True)
    heading("1.1  研究背景与问题", 2)
    body("近年来，TLS 1.2/1.3 已成为 Web、移动应用与 API 通信的基础协议。TLS 1.3 将握手压缩到一轮往返，并默认采用前向安全密钥交换，进一步提高了流量保护水平[6]。加密在保护用户隐私的同时，也使基于明文载荷的特征匹配、关键字检测和文件还原方法失效。对于网络管理者而言，如何在“不解密、不接触 payload”的前提下发现可疑的连接模式，是一个兼具工程价值和隐私约束的问题。")
    body("传统入侵检测系统通常依赖载荷特征或深度包检测。Sommer 与 Paxson 指出，机器学习方法在封闭世界假设下的评估容易高估泛化能力，网络数据本身的类别不平衡、概念漂移和对抗性也会影响检测效果[4]。Paxson 的 Bro 系统则较早展示了基于连接事件和协议解析的实时监控思路[5]。在加密场景下，可行的替代信息主要包括流持续时间、包数、字节数、包长分布、上下行比例、包间隔统计，以及 TLS 握手中的 SNI、版本、密码套件和扩展组合等元数据[7][12]。")
    body("这些元数据能够刻画“连接长什么样”，却无法直接说明“内容是什么”。因此，本项目不试图构造一个可以替代商业 NDR 的产品，而是聚焦于一个可复现的课程原型：用无监督模型找出与整体分布不一致的流，用透明规则给出旁路证据，用标签评估检验排序质量，并通过可视化让分析过程可追踪。")

    heading("1.2  项目目标", 2)
    body("项目的建设目标可以概括为以下五个方面。")
    bullet("同时支持 CSV 流统计特征和经典 PCAP 文件；PCAP 解析不依赖第三方抓包库，便于在课程环境中离线运行。", lead="（1）多源输入。")
    bullet("提供 Isolation Forest、LOF、PCA 重构误差、统计规则和加权集成五种策略；不使用标签参与训练或 Top-K 排序。", lead="（2）无监督检测。")
    bullet("输出五级风险、四类攻击子类型证据和基于稳健 Z 分数的特征偏离说明；界面提供 PCA、时间趋势、得分分布和规则命中等图表。", lead="（3）可解释分析。")
    bullet("在检测完成后，用独立标签文件计算 Precision、Recall、F1、AUC、AP、混淆矩阵和策略对比，并支持污染率敏感性与 Novelty AUC 分析。", lead="（4）可复现评估。")
    bullet("所有文件只在内存中处理，前端资源本地化，提供 19 项自动化测试和真实浏览器端到端验证。", lead="（5）工程化交付。")

    heading("1.3  技术路线", 2)
    body("本项目采用“数据层—算法层—应用层—安全与测试层”的分层路线。数据层使用纯 Python 解析 pcap 全局头、记录头、链路层、IPv4 与 TCP，按双向五元组聚合流，并从 TCP 载荷中定位 TLS ClientHello；同时提供 CSV 读取与字段校验。算法层使用 scikit-learn 的 IsolationForest、LocalOutlierFactor 与 PCA 作为无监督旁路，使用规则集合补充可解释证据，再通过百分位归一和加权融合输出排名。应用层使用 Flask 提供 JSON API，使用原生 JavaScript 与本地 ECharts 渲染交互页面。安全与测试层负责输入校验、资源上限、CSP 响应头、输出转义、CSV 公式注入防护，以及单元测试和浏览器端到端测试。")
    body("项目没有引入数据库、消息队列或外部模型服务。这样的取舍降低了部署复杂度，使课程演示可以在单机完成；代价是结果不持久化、无法直接支持多用户并发和生产级吞吐。报告在 9.2 节对这一边界作出说明。")

    heading("1.4  报告结构", 2)
    body("第 2 章给出需求分析、总体架构与模块划分；第 3 章讨论浏览器上传的数据、PCAP 解析与 TLS 握手元数据提取；第 4 章说明特征、模型、规则、集成、风险分级和评估设计；第 5 章介绍后端 API、前端交互、导出和安全实现；第 6 章用 15 幅运行截图逐项展示系统功能和错误处理，并给出图释；第 7 章分析演示数据上的实验指标、策略对比和敏感性；第 8 章列出 19 项自动化测试及端到端测试；第 9 章讨论安全边界与不足；第 10 章总结项目工作并给出改进方向。")


def chapter_2():
    heading("2  需求分析与总体设计", 1, page_break=True)
    heading("2.1  功能需求", 2)
    body("课程项目定位为“本地可运行、技术链路完整、结论可复现”的原型系统。需求既要覆盖从数据输入到结果解释的主流程，也要覆盖异常场景下的错误提示和导出能力。表 2-1 给出了功能需求与验收要点。")
    table(
        ["编号", "功能需求", "验收要点"],
        [
            ["F1", "CSV、PCAP 与标签文件输入", "支持拖拽/选择、清空、示例下载；空文件、缺列、格式错误有明确提示"],
            ["F2", "流级特征与 TLS 元数据", "12 维统计特征；PCAP 可提取 SNI、TLS 版本与 JA3"],
            ["F3", "多模型无监督检测", "IF、LOF、PCA、规则、集成五种策略均可独立选择"],
            ["F4", "集成、Top-K 与风险分级", "百分位归一；Top-K 与污染率一致；五级风险及理由"],
            ["F5", "可视化与联动", "KPI、环图、PCA 散点、时间趋势、直方图、规则命中、模型一致性"],
            ["F6", "流级检索与画像", "按 flow_id/IP/SNI/JA3 搜索；风险筛选；分页；雷达图和 IAT 序列"],
            ["F7", "标签评估", "P/R/F1/AUC/AP、混淆矩阵、策略对比、子类型、敏感性、Novelty"],
            ["F8", "导出", "CSV 含全部流与归因，UTF-8 BOM；HTML 报告含前 30 条高风险流"],
            ["F9", "安全与鲁棒", "内存解析、文件与行数上限、CSP、转义、CSV 公式注入防护"],
            ["F10", "接口与测试", "健康检查、示例下载、统一错误码、19 项自动化测试"],
        ],
        [1.2, 5.0, 10.2],
        caption="表 2-1  功能需求与验收要点",
        font_size=8.4,
        first_col_bold=True,
    )
    body("其中，F1、F2 和 F3 是课程要求“理解网络安全原理”的核心；F7 和 F9 体现评估严谨性与工程意识；F8 和 F10 则保证项目不是一次性演示，而是可交付、可验证的完整作品。")

    heading("2.2  总体架构", 2)
    figure(
        "fig17_architecture.png",
        "图 2-1  系统总体架构",
        "系统自上而下分为浏览器层、Flask API 层、分析引擎层和数据与工件层。浏览器只上传文件和配置，接收 JSON；所有计算在本机完成。Flask 负责参数校验、资源保护与统一错误码；分析引擎由 pcap_io.py、analyzer.py 和 generate_demo_data.py 组成，分别承担解析、检测/评估/导出和演示数据生成。",
        width_cm=15.6,
    )
    body("从图 2-1 可以看出，系统把“上传与校验”“解析”“检测”“评估”“导出”拆成相互独立的环节。这样的结构带来两个直接好处：一是标签评估不进入检测路径，从架构上避免了标签泄漏；二是 PCAP 解析与 CSV 读取统一转换为同一种流记录结构，后续算法不需要区分数据来源。")

    heading("2.3  模块划分", 2)
    body("项目目录保持扁平，核心文件与职责见表 2-2。除 ECharts 的本地静态文件外，不依赖 CDN 或外部服务。")
    table(
        ["文件/目录", "职责", "关键内容"],
        [
            ["app.py", "Flask 应用与接口", "/、/api/analyze、/api/export/*、/api/health、/api/sample/*、安全头与错误码"],
            ["analyzer.py", "特征、模型、集成、风险、评估与导出", "12 维特征、IF/LOF/PCA、规则、Top-K、风险分级、标签评估、CSV/HTML 导出"],
            ["pcap_io.py", "PCAP 解析与重组", "pcap 头/记录、Ethernet/VLAN/RAW/Linux SLL、IPv4/TCP、流重组、TLS ClientHello 与 JA3"],
            ["generate_demo_data.py", "演示数据生成", "固定种子 2026；600 流、15% 异常；混合 CSV、PCAP 与标签"],
            ["templates/index.html", "单页界面前端", "上传、配置、ECharts、表格、详情、评估、导出"],
            ["static/echarts.min.js", "本地可视化库", "ECharts 5.5.1，离线可用"],
            ["tests/test_project.py", "自动化测试", "19 项单元/接口测试"],
            ["test_data/", "演示与测试夹具", "mixed_demo.csv、mixed_demo.pcap、mixed_demo_labels.csv"],
        ],
        [3.4, 4.0, 9.0],
        caption="表 2-2  项目模块与职责",
        font_size=8.5,
        first_col_bold=True,
    )

    heading("2.4  数据流", 2)
    body("一次完整分析的数据流如下：浏览器把主文件、可选标签文件、策略和污染率以 multipart/form-data 提交到 /api/analyze；Flask 先检查 Content-Length 与文件大小，再按文件扩展名和策略选择 CSV 或 PCAP 解析器；解析得到的流记录在内存中转换为统一结构；analyzer 构建 12 维矩阵、拟合模型并输出检测结果；如果提供了标签，再在分析结果之后做对齐和评估；最后 Flask 返回 JSON，前端用 ECharts 和 DOM 渲染。")
    body("导出路径复用同一份内存结果，不重新训练：/api/export/csv 返回全部流及风险、理由、攻击类型和最终标记；/api/export/html 返回一个自包含的 HTML 报告。这样做保证了“页面上看到的风险”和“导出的风险”来自同一次计算。")

    heading("2.5  非功能需求", 2)
    body("离线与隐私：前端依赖、模型和解析器全部在本地，上传文件不会写入磁盘，也不会调用外部接口。可复现：演示数据使用固定随机种子，模型使用固定 random_state，Top-K 对并列分数使用确定的次级键。可解释：每个被标记的流至少给出规则证据或稳健 Z 分数偏离说明。可诊断：所有输入错误返回统一 JSON 格式（error、code），前端在输入区下方显示。可测试：核心算法与 API 都能在无浏览器环境下运行单元测试，页面主流程可用 Playwright 验证。")

    heading("2.6  本章小结", 2)
    body("本章明确了项目的边界：它不是生产级 NDR，而是一个覆盖“输入—解析—检测—解释—评估—导出”全链路的本地原型。围绕这一定位，系统采用 Flask + 纯 Python 解析 + 多模型集成 + 本地 ECharts 的架构，为后续章节的算法细节和界面展示奠定基础。")


def chapter_3():
    heading("3  数据获取、PCAP 解析与流级表征", 1, page_break=True)
    heading("3.1  输入数据说明", 2)
    body("系统接受两类主输入。第一类是 CSV 流统计特征，要求至少包含 12 个数值特征列；flow_id 可省略，省略时按 FLW-0001 形式生成。时间戳、源/目的 IP、端口、SNI、TLS 版本和 JA3 是可选元数据，缺失时使用占位值。第二类是经典 pcap 文件，系统只处理 IPv4/TCP，并在 TCP 载荷中识别 TLS ClientHello。标签文件为可选的第三个输入，字段包括 flow_id、label、attack_type；它只用于检测后的评估。")
    table(
        ["特征列", "含义"],
        [
            ["duration_s", "流持续时间（秒）"],
            ["total_pkts", "双向数据包总数"],
            ["total_bytes", "双向字节总数"],
            ["pkt_len_mean", "数据包长度的均值"],
            ["pkt_len_std", "数据包长度的标准差"],
            ["small_pkt_ratio", "小包（≤128 字节）占比"],
            ["up_down_byte_ratio", "上行/下行字节比，用于观察外传倾向"],
            ["up_down_pkt_ratio", "上行/下行包数比"],
            ["iat_mean_s", "相邻包到达间隔的均值（秒）"],
            ["iat_std_s", "相邻包到达间隔的标准差"],
            ["iat_cv", "包间隔变异系数 = 标准差/均值，用于刻画周期性"],
            ["cipher_count", "TLS ClientHello 中密码套件数量"],
        ],
        [4.6, 11.4],
        caption="表 3-1  12 维流统计特征",
        font_size=8.7,
        first_col_bold=True,
    )
    body("这些特征的设计目标是覆盖“体量、方向、包长、时序、握手复杂度”五个侧面。例如，数据外传往往表现为上行字节明显多于下行，短握手探测表现为包数少、持续时间短，周期心跳则表现为包间隔的标准差很小；PCA 和 Isolation Forest 可以在这些手工规则之外发现组合异常。需要强调的是，特征选择仍然受观测粒度和抓包位置影响，不能假设它们对任何网络都同样有效。")

    heading("3.2  数据校验与预处理", 2)
    body("读取 CSV 时，系统先检查是否为空、行数是否超过 20000、12 个特征列是否齐全；随后对特征列执行数值转换，把空值、非数值和无穷值替换为该列中位数。缺失的流标识按顺序补齐。流数少于 10 时拒绝分析，避免小样本下模型和评估结果失去意义。PCAP 路径在解析后同样要求至少 10 条可用流。")
    body("标签读取时要求 flow_id、label 两列存在；label 必须是 0/1 或可转换的二值；flow_id 重复时报标签不匹配。对齐阶段要求标签集合与流集合完全一致：缺少标签或出现未知 flow_id 都会以明确的错误码返回，而不是静默跳过。这样的严格性在课程项目中可能会让部分“随手造”的标签文件报错，但它避免了标签错位造成的虚假指标。")

    heading("3.3  PCAP 解析与 TCP 流重组", 2)
    body("pcap_io.py 不依赖 scapy 或 dpkt。它按经典 pcap 格式读取 24 字节全局头，识别 0xa1b2c3d4、0xd4c3b2a1 等四种 Magic，并据此判断字节序与时间戳精度；随后逐条读取记录头与数据。链路层支持 Ethernet（含 802.1Q VLAN）、RAW IP 和 Linux SLL；网络层只处理 IPv4，传输层只处理 TCP。对每个包，解析源/目的 IP、端口、时间戳、TCP 标志与载荷，按双向五元组（较小端在前）聚合为流。新 SYN 或超过 60 秒没有新包时切分新流，避免把长时间复用的四元组混在一起。")
    body("重组只做“轻量”工作：收集流内数据段，按 TCP 序列号对连续段排序，寻找 TLS 记录；不实现完整的重传、窗口与分片重组。这一设计足以从演示数据与多数客户端握手中提取元数据，但对乱序严重、分片多或需要应用层状态机的流量会漏检。系统也不支持 pcapng、IPv6、UDP 与 TLS 解密，相关输入会以错误或空结果处理，并在第 9 章说明边界。")

    heading("3.4  TLS 握手元数据与 JA3", 2)
    body("TLS 记录以 0x16 开头，握手消息类型 0x01 表示 ClientHello。解析器依次读取版本、随机数、会话 ID、密码套件、压缩方法和扩展，在扩展中提取 SNI（类型 0x0000）、supported_groups（0x000A）、ec_point_formats（0x000B）和 supported_versions（0x002B）。如果 supported_versions 中出现 0x0304，则显示为 TLS 1.3；否则按 ClientHello 版本映射到 TLS 1.0/1.1/1.2 或其他十六进制值[6]。")
    body("JA3 将 ClientHello 中的版本、密码套件、扩展类型、椭圆曲线和点格式拼接后取 MD5，用于客户端指纹聚类[7]。实现中会先剔除 GREASE 值（0x?a?a 形式），避免随机 GREASE 扩展破坏指纹稳定性[8]。JA3 只反映客户端配置的一个侧面，不能单独证明恶意；本系统把它作为检索和分组辅助，而不是单独的检测标签。")

    heading("3.5  演示数据生成", 2)
    body("为了在没有真实抓包和标注的情况下复现实验，generate_demo_data.py 使用固定种子 2026 生成 600 条流，其中 510 条正常、90 条异常（15%）。异常由三类各 30 条构成：handshake_probe（短时、少包、握手探测）、covert_exfil（上下行字节显著失衡）和 c2_beacon（包间隔高度稳定）。生成器同时写出混合 CSV、包含真实 TLS ClientHello 的 PCAP，以及标签 CSV。")
    body("演示数据的作用是提供可重复的“教学基准”，不是证明模型在真实网络上有效。生成时刻意保留了正常的 TLS 握手、SNI 和 JA3，使解析与特征链路可以被实际数据驱动；标签文件覆盖全部 600 条流，但没有参与模型拟合，只在评估时使用。")

    heading("3.6  本章小结", 2)
    body("本章说明了系统从 CSV 和 PCAP 获得统一流记录的过程。CSV 路径强调特征完整性与严格校验；PCAP 路径强调纯 Python 实现、协议边界与可解释的元数据；演示数据则保证结果可复现。下一章将在此基础上讨论特征、模型、集成与评估。")


def chapter_4():
    heading("4  特征工程与无监督检测模型", 1, page_break=True)
    heading("4.1  检测与评估流水线", 2)
    figure(
        "fig18_pipeline.png",
        "图 4-1  检测与评估流水线",
        "输入先转为 12 维特征矩阵，经中位数填充与标准化后并行进入四路无监督证据；每一路分数先转为百分位，再按 0.35/0.30/0.20/0.15 加权得到集成分数。污染率决定 Top-K，Top-K 结合票数与分数形成风险分级。标签评估只在主流程完成后独立进行。",
        width_cm=15.6,
    )
    body("图 4-1 最重要的设计约束是“标签旁路”。主检测路径只读取流特征与元数据，不读取标签；标签只在 evaluate_dataset 中参与指标计算。这样既能保证无监督部分的可解释性，也能避免因评估代码写错而出现“用标签选阈值”的隐蔽泄漏。")

    heading("4.2  特征矩阵与预处理", 2)
    body("analyzer._feature_matrix 按 FEATURE_COLS 的顺序构造 n×12 的浮点矩阵，逐列把非有限值替换为中位数；若整列都无有限值则为 0。随后使用 StandardScaler 做 z-score 标准化，使不同量纲的特征在距离、方差和重构误差中处于同一尺度。IF 和 LOF 的不同实现细节也依赖标准化后的空间。")
    body("特征中既有计数，也有比例和统计量。对于比例类特征，标准化会把“占比的大小”和“占比的离群程度”区分开；对于 total_pkts、total_bytes 等长尾特征，z-score 后的极端值会被 IF 和 PCA 捕捉，但 LOF 也会受到密度差异的影响。项目没有做对数变换，这是可以继续改进的地方。")

    heading("4.3  三种无监督模型", 2)
    body("（1）Isolation Forest。IF 通过随机选择特征和切分点，把样本与整体分布隔离；异常样本通常需要更少的切分即可被单独隔离[1]。设路径长度为 h(x)，样本子采样规模为 ψ，则异常分数可写为 s(x,ψ)=2^{-E[h(x)]/c(ψ)}，其中 c(ψ) 为二叉搜索树的平均路径长度[1]。本项目使用 scikit-learn 的 IsolationForest[9]，参数为 n_estimators=200、contamination=\"auto\"、random_state=42；取 -decision_function 作为原始分数，分数越高越异常。")
    body("（2）局部异常因子。LOF 比较一个点与其 k 邻域的局部可达密度，若某点的密度显著低于邻居，则被视为局部离群[2]。其基本量包括 k-距离、k-邻域、局部可达密度 lrd_k(p) 和 LOF_k(p)=(1/k)Σ_{o∈N_k(p)} lrd_k(o)/lrd_k(p)。本项目使用 LocalOutlierFactor，邻居数由 n_reference 自适应选择：k=min(50,max(2,round(2√(n-1))))；对 600 条流，k=49。原始分数取 -negative_outlier_factor_。")
    body("（3）PCA 重构误差。PCA 将标准化特征投影到低维主成分，再重建回原始空间；保留信息不足的特征组合会产生较大的重构误差[3]。本项目只保留 2 个主成分，重构误差定义为 e_i=(1/12)Σ_{j=1}^{12}(x_ij-x̂_ij)²。2 个主成分在演示数据上解释了约 60.4% 的方差，界面分别显示 40.6% 和 19.9%。PCA 的优势是直观、无需迭代，但它假设主要结构是线性的，对非线性模式可能不敏感。")
    table(
        ["模型", "关键参数", "输出与作用"],
        [
            ["Isolation Forest", "n_estimators=200；contamination=auto；random_state=42", "全局稀疏性；-decision_function 作为原始异常分"],
            ["Local Outlier Factor", "k=min(50,max(2,round(2√(n-1))))；contamination=auto", "局部密度；-negative_outlier_factor_ 作为原始异常分"],
            ["PCA 重构误差", "2 个主成分；StandardScaler 空间", "线性低维结构的重建误差；同时提供二维散点坐标"],
        ],
        [4.3, 7.0, 5.1],
        caption="表 4-1  三种无监督模型的主要参数",
        font_size=8.5,
        first_col_bold=True,
    )

    heading("4.4  透明统计规则", 2)
    body("规则不是另一个黑盒模型，而是为界面提供可读的旁路证据。analyzer 使用 8 个规则族阈值，最终归入 exfil、beacon、probe 和 small_control 四类；命中按权重叠加后裁剪到 0 至 1，再转成百分位分数。规则在集成中的权重只有 0.15，避免手工阈值主导排序；但它的存在让高风险流总能给出“为什么”的线索。")
    table(
        ["规则", "典型条件（简化）", "权重", "解释"],
        [
            ["exfil", "上下行字节比 ≥ 2.8、总包数 ≥ 8、上下行包数比 > 1", "0.45", "上行字节明显多于下行，存在外传倾向"],
            ["beacon", "IAT 变异系数低于自适应阈值、总包数 ≥ 6、IAT 均值 > 0", "0.35", "到达间隔高度稳定，疑似周期心跳"],
            ["probe", "总包数 ≤ 8 且持续时间 < 0.20 s", "0.25", "短时少包，疑似 TLS 握手探测"],
            ["small_control", "小包占比 ≥ 0.72 且总包数 ≥ 8", "0.10", "小包占比高，控制类流量特征明显"],
        ],
        [2.2, 7.5, 1.3, 5.4],
        caption="表 4-2  统计规则与权重",
        font_size=8.4,
        first_col_bold=True,
    )
    body("这些阈值来自演示数据的分布观察，而不是经过大规模真实流量标定。它们适合解释，不适合作为绝对判定标准。系统通过“规则证据 + 模型票数 + 稳健 Z 解释”的组合，避免让某一条规则单独决定最终风险。")

    heading("4.5  百分位集成、Top-K 与风险分级", 2)
    body("四路原始分数量纲不同，直接相加会被大方差模型主导。因此系统先对每路分数用平均秩计算百分位（rank(method=\"average\", pct=True)），再按 0.35、0.30、0.20、0.15 加权得到集成分数，最后对集成分数再做一次百分位归一。若以 s_i^{if} 等表示归一化后的分数，集成分数为：")
    formula("s_ensemble = 0.35·s_if + 0.30·s_lof + 0.20·s_pca + 0.15·s_rules")
    body("Top-K 的数量由污染率 c 决定：k=max(1,min(n,round(c·n)))。默认 c=0.10、n=600 时 k=60。前端滑块范围为 0.01 至 0.30，后端校验 0<c<1。排序使用集成分数降序；遇到并列时按 IF、LOF、PCA 分数与原始索引依次打破，确保 Top-K 恰好为 k 条且结果确定。")
    body("风险分级在 Top-K 基础上结合“票数”与集成分数：四路中至少 3 路或分数 ≥ 0.98 记为高危；至少 2 路或分数 ≥ 0.94 且未进入更高等级记为中危；进入 Top-K 的其他流记为可疑；未进入 Top-K 但至少 2 路或分数 ≥ 0.85 记为低危；其余为正常。这样，高危信号关注“多模型同意”，可疑覆盖“边界未被完全排除”，低危则保留非 Top-K 中的潜在信号。")
    body("解释理由由两部分组成：一是命中的规则证据，二是基于中位数与 MAD 的稳健 Z 分数，取 |Z| 最大的三个特征（阈值 2.0）翻译为中文。MAD=0 时退化为标准差，再退化为 1；这种处理避免除零，也让不同特征的可读性保持稳定。")

    heading("4.6  标签评估与 Novelty 设计", 2)
    body("evaluate_dataset 只在检测完成后运行。它将标签按 flow_id 对齐到流集合，计算查准率、查全率、F1、AUC、平均精度 AP、准确率和混淆矩阵。AUC 使用当前策略的原始分数或百分位分数；AP 通过 precision_recall_curve 计算。策略对比表把 IF、LOF、PCA、规则和集成放在同一口径下比较，便于观察“全局、局部、线性、规则”四类证据的差异。")
    body("除了默认污染率下的指标，评估还包含三类扩展分析：其一是污染率敏感性，扫描 0.05、0.10、0.15、0.20、0.30，观察 P/R/F1 的变化；其二是攻击子类型召回，按 attack_type 分别统计 c2_beacon、covert_exfil、handshake_probe 的检出率；其三是 Novelty AUC，仅用 70% 的正常流训练 IF/LOF/PCA，在剩余正常流与所有异常流上计算 AUC，用来观察模型对“未见异常”的排序能力。")
    body("需要说明的是，Novelty 结果只作为参考：它改变了训练集分布，不能与默认全量拟合的策略对比表直接混读。系统在页面上把两项分开呈现，避免把 Novelty AUC 误当成默认检测指标。")

    heading("4.7  本章小结", 2)
    body("本章给出了从 12 维特征到五级风险的完整算法链路。IF 负责全局稀疏性，LOF 负责局部密度，PCA 负责线性重构误差，规则负责可解释旁路；百分位集成避免量纲问题，Top-K 与污染率对应，风险分级综合分数与票数。标签评估被严格隔离在检测之后，并额外提供敏感性、子类型与 Novelty 观察。第 5 章将说明这些算法如何落到接口和界面上。")


def chapter_5():
    heading("5  系统实现", 1, page_break=True)
    heading("5.1  项目结构", 2)
    body("项目采用扁平目录，便于课程提交和本地复现。核心文件与职责如下：")
    code(
        "tls-traffic-anomaly-demo/\n"
        "├── app.py                     Flask 入口、路由、校验、安全头\n"
        "├── analyzer.py                特征、检测、风险、评估、导出\n"
        "├── pcap_io.py                 pcap 解析、TCP 流重组、TLS/ClientHello、JA3\n"
        "├── generate_demo_data.py      固定种子演示数据生成\n"
        "├── requirements.txt           Python 依赖\n"
        "├── templates/index.html       单页前端\n"
        "├── static/echarts.min.js      本地 ECharts 5.5.1\n"
        "├── test_data/                 演示 CSV/PCAP/标签\n"
        "├── tests/test_project.py      19 项自动化测试\n"
        "└── README.md                  运行、接口、测试与限制说明"
    )
    body("应用实例在模块导入时创建，随附的 run 配置监听 127.0.0.1:5000。模板和静态资源通过 Flask 默认查找路径加载，因此不需要额外配置。")

    heading("5.2  后端接口", 2)
    body("后端只暴露少量 JSON 接口，所有错误统一为 {\"error\": \"...\", \"code\": \"...\"} 结构。主分析接口接受 multipart 表单字段 file、labels、strategy、contamination、source；导出接口则返回二进制文件流。表 5-1 汇总了主要路由。")
    table(
        ["方法/路径", "作用", "关键返回/约束"],
        [
            ["GET /", "首页", "返回单页 HTML；带 CSP 与安全头"],
            ["GET /api/health", "健康检查", "服务名、offline=true、最大文件、可用策略"],
            ["POST /api/analyze", "主分析", "meta、summary、flows、evaluation；错误返回 code"],
            ["POST /api/export/csv", "导出 CSV", "UTF-8 BOM；全部流；归因与风险字段"],
            ["POST /api/export/html", "导出 HTML 报告", "自包含 HTML；前 30 条高风险流；所有文本转义"],
            ["GET /api/sample/<kind>", "下载示例", "csv、pcap、labels；读取 test_data"],
            ["GET /favicon.ico", "空图标响应", "204，避免浏览器 404 噪声"],
        ],
        [4.6, 3.8, 8.2],
        caption="表 5-1  主要接口",
        font_size=8.5,
        first_col_bold=True,
    )
    body("app.py 在接收文件时先检查请求大小与单文件大小，再判断扩展名。CSV 解析异常、PCAP 解析异常、标签不匹配、样本不足、非法策略和污染率越界分别映射到不同错误码；前端将这些错误显示在操作区下方，而不是弹出难以定位的浏览器对话框。")

    heading("5.3  前端交互", 2)
    body("前端是一个无构建步骤的单页应用。templates/index.html 内联 CSS 与 JavaScript，通过 fetch 调用 API；图表全部用本地 ECharts 初始化。页面状态集中在几个对象中：当前分析结果、当前策略、当前风险筛选、当前搜索词、当前页码与每页条数、当前选中的流。切换筛选或点击散点不会重新请求后端，而是从已返回的流列表中重新计算可见行和图表高亮。")
    body("主要交互包括：模式切换（CSV 统计/PCAP 报文）、拖拽与文件选择、标签选择、策略下拉、污染率滑块、开始检测、演示 CSV、演示 PCAP、清空、示例文件下载；检测完成后显示 KPI、六类图表、流表格、选中流详情和评估区；表格支持搜索、风险筛选、分页；散点和表格行都可以切换选中流；导出按钮分别在结果区顶部。")
    body("为了控制页面规模，系统只把前 1500 条流渲染到前端，时间序列最多显示前 60 个点；但后端返回全部流，CSV 导出也包含全部流。这种“前端限量、后端完整”的取舍，在本地 600 条演示数据上不会触发上限，同时避免误上传超大文件导致浏览器卡顿。")
    body("页面采用深色数据面板风格：KPI 卡片使用高亮数字，风险环图、散点、时间趋势和直方图统一配色；模型一致性用 0/4 至 4/4 的票数分布展示，帮助判断异常是否由多模型共同支持。评估区用单独的颜色语义，避免与风险等级混淆。")

    heading("5.4  导出实现", 2)
    body("CSV 导出使用 utf-8-sig，确保 Excel 打开中文不乱码。字段包括基础元数据、12 维特征、五条分数、风险等级、最终异常标记、攻击类型和解释理由。为避免表格软件执行恶意公式，analyzer 对以 =、+、-、@、制表符或回车开头的文本前缀单引号；这个处理只影响导出副本，不修改内存中的原始值。")
    body("HTML 报告是独立文件，不依赖服务端再次运行。它包含数据源、时间（UTC）、总流数、判定异常数、风险分布、Top-30 高风险流表格、策略说明和生成时间。所有来自流的字段在写入 HTML 前都经过 html.escape；报告内联样式，便于离线查看。")
    body("导出接口复用最近一次分析结果。页面上的导出按钮把当前策略、污染率和文件重新提交到导出接口；如果用户更改了滑块但没有重新检测，导出会使用新的参数重新计算，而不是导出过期结果。")

    heading("5.5  运行方式", 2)
    body("准备 Python 3.10 及以上环境，安装 requirements.txt 中的依赖后运行 app.py，浏览器访问 http://127.0.0.1:5000。项目默认不启用调试模式，避免在课程演示中暴露调试器。首次启动时如果 test_data 中的演示文件不存在，生成器会自动补齐。")
    code(
        "python -m pip install -r requirements.txt\n"
        "python app.py\n"
        "# 浏览器打开 http://127.0.0.1:5000\n"
        "python -m unittest tests.test_project -v"
    )

    heading("5.6  安全实现", 2)
    body("项目是本地课程原型，但仍然按“最小信任输入”的原则处理数据。所有上传只在内存中读取；超过 64 MB 的请求、超过 20000 行的 CSV、超过 300000 包的 PCAP 会被拒绝；TCP 重组限制单条记录和总流数，避免内存被异常输入拖垮。HTML 中的流字段全部转义，CSV 导出做公式前缀处理。")
    body("响应头方面，首页与 API 都附加 X-Content-Type-Options、X-Frame-Options、Referrer-Policy 和 Content-Security-Policy。CSP 默认只允许 self 的脚本、样式、连接和图片，并允许 data: 图片；由于前端是单文件内联脚本，script-src 中包含 'unsafe-inline'，这是课程原型的妥协，生产环境应改为外部脚本与 nonce。表 5-2 汇总了主要措施。")
    table(
        ["风险面", "措施", "位置"],
        [
            ["大文件/大输入", "请求 64MB、CSV 20000 行、PCAP 300000 包上限；解析异常转为错误码", "app.py / analyzer.py / pcap_io.py"],
            ["跨站脚本", "所有流字段经 html.escape；JSON 响应不拼接 HTML", "analyzer.py / 模板"],
            ["CSV 公式注入", "对 = + - @ TAB CR 开头的文本加单引号前缀", "analyzer.py"],
            ["点击劫持与 MIME 嗅探", "X-Frame-Options、X-Content-Type-Options", "app.py"],
            ["内容注入面", "CSP、Referrer-Policy；不引入外部 CDN", "app.py / 模板"],
            ["数据残留", "只在内存中处理，不写数据库、不落盘", "app.py"],
        ],
        [3.4, 8.4, 4.8],
        caption="表 5-2  主要安全措施",
        font_size=8.4,
        first_col_bold=True,
    )

    heading("5.7  本章小结", 2)
    body("本章说明了系统如何由接口、前端和导出组成完整闭环。Flask 提供少量稳定的 JSON 端点；前端用本地 ECharts 实现联动，不依赖构建工具；导出复用同一份结果；安全措施覆盖输入规模、输出转义和浏览器侧约束。第 6 章将用实际运行截图逐项展示这些功能。")


def chapter_6():
    heading("6  系统运行与功能展示", 1, page_break=True)
    body("本章截图均来自 2026 年 12 月 23 日在本机 Chrome 中运行项目的实际界面。展示顺序按照用户操作路径组织：从首页和数据输入，到检测结果、图表联动、流级画像、标签评估、PCAP 演示、自定义上传、错误处理与导出。每幅截图下方都给出一段图释，用来说明画面中的功能、数据含义和交互方式；6.10 节再用一张表把全部功能、章节和截图对应起来。")

    heading("6.1  首页与数据输入", 2)
    figure(
        "fig01_home.png",
        "图 6-1  系统首页与五步分析流程",
        "首页顶部为“看见加密流量里的异常行为”主标题与三枚能力标签；右侧五步流水线概括“采集与解析—流级表征—多模型打分—集成与 Top-K—解释与导出”。首屏同时放置数据输入区和检测逻辑说明，用户无需滚动即可开始一次分析。",
        width_cm=15.5,
    )
    body("首页承担“说明系统做什么”和“引导第一次操作”两个任务。标题强调“不解密、不读取 payload”，五步流水线则把算法链路压缩成可快速理解的流程；页面下方的检测逻辑卡片明确写出集成公式与 Top-K 关系，避免用户把得分误解为概率。")
    figure(
        "fig02_input.png",
        "图 6-2  数据输入、策略与污染率配置",
        "左侧输入区显示“CSV 统计/PCAP 报文”切换、拖拽上传、标签文件选择、异常判定策略、污染率滑块以及“开始检测/演示 CSV/演示 PCAP/清空”按钮；左下角还提供示例 CSV、PCAP 与标签下载。右侧为检测逻辑、版本与输入边界说明。",
        width_cm=15.5,
    )
    body("输入区是系统唯一需要用户配置的界面。主文件既可通过拖拽也可通过文件选择器上传；标签文件完全可选，不选时仍可完成检测与排序，只是不显示评估。策略下拉包含 Isolation Forest、Local Outlier Factor、PCA 重构误差、统计规则和集成评分；污染率滑块范围为 0.01 至 0.30，默认 0.10。示例下载让用户无需准备数据即可复现报告中的结果。")

    heading("6.2  检测结果总览", 2)
    figure(
        "fig03_csv_result_top.png",
        "图 6-3  CSV 演示数据的检测结果顶部",
        "结果区顶部显示数据来源、当前策略、污染率、Top-K、PCA 方差解释率和四个 KPI：流总数 600、判定异常 60、高危信号 37、低危/正常 540；下方紧接风险环图与 PCA 散点。右上角是“导出结果 CSV”和“导出 HTML 报告”按钮。",
        width_cm=15.5,
    )
    body("结果区首先回答“有多少流、其中多少被标记、风险结构如何”。在默认参数下，Top-K=60，四路模型各标记 60 条，集成的异常数也是 60；风险分级进一步给出 37 条高危、16 条中危和 7 条可疑。高危数大于集成的 60 吗？不会——37+16+7=60，说明风险分级是 Top-K 内部的再划分；540 条是未进入 Top-K 的流，其中 48 条被记为低危、492 条为正常。")

    heading("6.3  图表联动分析", 2)
    figure(
        "fig04_charts.png",
        "图 6-4  风险分布、PCA 投影与四类统计图",
        "该区域由六张图组成：风险环图显示五级风险构成；PCA 投影用颜色表示风险、用点大小表示是否进入 Top-K，点击散点可联动左侧画像；时间趋势按时间窗口统计总流量与被判异常；得分直方图给出当前策略的分位归一得分与 Top-K 分位；规则命中图只统计最终 Top-K 流；模型一致性图统计每条异常流被四个基础模型中的几个同时标记。",
        width_cm=15.2,
    )
    body("PCA 散点把 12 维标准化特征压缩到两个主成分，解释方差分别为 40.6% 和 19.9%。图上可以直观看到，被标记的流（较大圆点）越靠近红色/橙色区域，往往越偏离主体分布；但散点只解释“在二维投影上看起来如何”，不能替代多模型结论。时间趋势图按当前流的时间跨度自动选择 1 分钟、5 分钟或 10 分钟桶，观察异常是否在某个时间段聚集；得分直方图用 10 个 0–1 桶展示当前策略的得分分布，虚线标出 Top-K 位置；规则命中图只统计最终 Top-K 中的规则证据，避免把“未入选但命中了规则”的流混进主图；模型一致性图则显示 0/4 至 4/4 票的分布，票数越高越可能是多模型共同支持的异常。")

    heading("6.4  流级检索与单流画像", 2)
    figure(
        "fig05_explorer.png",
        "图 6-5  流级表格与选中流详情",
        "左侧是当前选中流 FLW-0285 的画像，右侧是 600 条流的表格（当前显示前 50 条，共 12 页）。表格列包括 flow_id、SNI/JA3、目标、包/字节、得分、风险与命中规则；左侧画像同步给出时间、五元组、SNI、JA3、包数、字节数、得分、规则标签、解释理由、雷达图和 IAT 序列。",
        width_cm=15.5,
    )
    body("表格与详情是“从总体发现到单条核实”的关键环节。点击任意表格行或 PCA 散点，左侧画像会切换到对应流；右侧表格支持按 flow_id、IP、SNI、JA3 搜索，风险筛选和上一页/下一页。页面最多渲染 1500 条流，因此在 600 条演示数据上全部可见；后端仍保留全部结果，导出不受前端分页影响。")
    figure(
        "fig06_detail.png",
        "图 6-6  单条流的行为画像",
        "画像卡片上半部分给出 FLW-0285 的时间、五元组、SNI、JA3、包/字节、持续时间和得分；中部以标签显示“数据外传”，并列出“上行/下行字节比显著偏高”“上下行字节比偏高（稳健 Z=10695.1）”等理由；下半部分是六维雷达图与 IAT 序列折线图。",
        width_cm=7.2,
    )
    body("理由文本由规则证据和稳健 Z 分数共同生成。以图中流为例，它在字节方向比例上极端偏离，因此既有规则证据“数据外传”，也有 Z 值说明；IAT 序列和雷达图则帮助判断“这种偏离是否只出现在单个特征上”。雷达图的六个维度经过 0–100 归一化，适合看相对形状，不适合当作绝对物理量。")
    figure(
        "fig07_table_filter.png",
        "图 6-7  搜索与风险筛选后的流表",
        "在搜索框输入 api.example、并将风险筛选为“高危”后，表格显示“匹配 3 条 / 当前展示 3 条 / 共 600 条”；三条流分别带有外传或探针规则，得分与风险一目了然。搜索框与筛选器可同时使用，分页自动回到第一页。",
        width_cm=11.6,
    )
    body("该图同时验证了搜索和筛选的叠加行为：搜索按 flow_id、SNI、IP、JA3 等字段做不区分大小写的包含匹配，风险筛选在高危/中危/可疑/低危/正常之间切换，二者同时生效。结果计数显示“匹配/当前/总”，可以让用户知道当前看到的是全部结果的一个子集，而不是误以为只有这几条流。")

    heading("6.5  标签评估与策略对比", 2)
    figure(
        "fig08_eval_overview.png",
        "图 6-8  标签评估总览",
        "评估区顶部给出 Precision 0.933、Recall 0.622、F1 0.747、AUC 0.972、Accuracy 0.937、AP 0.830 六个指标；下方分别是污染率敏感性曲线、异常子类型召回、五策略对比表和 Novelty AUC 说明。评估只在检测完成后进行，标签不参与训练和 Top-K。",
        width_cm=15.3,
    )
    body("评估区把“检测质量”与“业务解释”放在一起：六个指标回答整体排序质量，敏感性曲线回答污染率变化带来的取舍，子类型召回回答三类异常分别被检出多少，策略对比表回答集成是否真的优于单模型。需要特别注意，图中策略对比表的“规则”行为是规则分数的百分位评估，不是按规则命中条数直接计算，因此它的 AUC 0.911 与 IF 的 0.894 并不矛盾。")
    figure(
        "fig09_comparison_card.png",
        "图 6-9  策略对比与 Novelty AUC",
        "策略对比表在同一污染率下比较 IF、LOF、PCA、规则和集成：集成在 Precision、Recall、F1、AUC 上均为最高；Novelty 说明只使用正常流训练，测试集包含留出的正常流和全部异常，AUC 分别为 IF 0.977、LOF 0.965、PCA 0.947、集成 0.982。",
        width_cm=15.5,
    )
    body("Novelty AUC 与默认检测指标不能直接比较：前者改变了训练集（只用 70% 正常流），后者使用全量数据拟合。它回答的是“模型在只见过正常样本时，是否仍能把异常排在前面”，因此更适合作为方法补充，而不是替代默认评估。图中集成 Novelty AUC 最高，说明多模型的互补性在未见异常上也有体现。")

    heading("6.6  PCAP 演示", 2)
    figure(
        "fig10_pcap_result.png",
        "图 6-10  PCAP 演示数据的检测结果",
        "切换到“PCAP 报文”后点击“演示 PCAP”，系统从 mixed_demo.pcap 解析出 600 条 IPv4/TCP 流，页面来源标签显示 PCAP，风险分布、PCA 投影与 KPI 与 CSV 演示保持一致；解析耗时和内存分析均在本机完成。",
        width_cm=15.5,
    )
    body("PCAP 路径与 CSV 路径最终汇合到同一套流记录和检测代码，因此结果页的交互、图表和导出完全一致。差别主要在输入阶段：PCAP 需要经过链路层、IPv4、TCP 和 TLS 握手解析，缺包、乱序或非 IPv4/TCP 报文会被跳过；如果解析后不足 10 条流，系统返回“PCAP 中没有可用的 IPv4/TCP 流”或样本不足错误。")

    heading("6.7  自定义文件上传", 2)
    figure(
        "fig11_upload.png",
        "图 6-11  上传混合 CSV 与标签文件",
        "输入区显示已选择的 mixed_demo.csv（238.1 KB）、mixed_demo_labels.csv（33.8 KB），并保留 CSV/PCAP 切换、策略与污染率控件。标签文件右下角明确标注“仅用于事后评估”，与主文件的“准备分析”区分。",
        width_cm=15.5,
    )
    body("上传区对主文件和标签文件分别展示文件卡片，用户可以单独移除任意一个。标签的可选性体现在页面提示和接口设计上：不选标签时 analyze 仍然成功，evaluation 为空；选择标签时，只有在检测完成后才对齐并计算指标。文件不会写入服务器磁盘，刷新或清空后即不可恢复。")
    figure(
        "fig12_upload_result.png",
        "图 6-12  上传文件后的检测结果",
        "检测完成后，结果区标题显示“已对 mixed_demo.csv 完成无监督检测；标签不会改变异常排序”，KPI 与演示 CSV 一致；上传文件与演示数据走同一条检测链路，标签只影响评估区。",
        width_cm=15.5,
    )
    body("这张图说明了“上传”和“检测”之间的解耦：只要 CSV 满足 12 个特征列、标签满足对齐规则，用户就可以用任意命名、任意大小的合规文件替换演示数据。结果区顶部的说明文字也再次强调标签不会改变异常排序，避免用户把评估结果误读为“调参后的结果”。")

    heading("6.8  异常输入与错误处理", 2)
    figure(
        "fig13_label_error.png",
        "图 6-13  标签不匹配时的错误提示",
        "选择 mixed_demo.csv 与 bad_labels.csv 后点击开始检测，输入区底部显示“标签不匹配：包含 1 个未知 flow_id，例如 UNKNOWN-FLOW”；页面保持可用，不出现堆栈或空白页。",
        width_cm=13.8,
    )
    body("标签错误被 Flask 转为统一 JSON 错误码，前端把 error 文本显示在输入区下方。该夹具在标签文件中加入了一个不属于主文件的 UNKNOWN-FLOW，用于验证“严格对齐”策略；系统不会静默跳过未知标签，也不会把未知流错误地算进指标。")
    figure(
        "fig14_pcap_error.png",
        "图 6-14  PCAP 格式错误提示",
        "在 PCAP 模式下选择只有 23 字节的 bad.pcap，点击开始检测后，页面显示“PCAP 解析失败：PCAP 文件过短或为空，至少需要 24 字节的全局头”；模式切换、文件卡片和清空按钮保持正常。",
        width_cm=13.8,
    )
    body("PCAP 解析错误在 pcap_io.py 中抛出 ValueError，analyzer 再包装为带 code 的 AnalysisError，app.py 统一转为 JSON。这样做的好处是：前端只需处理一种错误结构，测试也能直接断言错误码。对于空文件、缺少特征列、样本不足、非法策略和污染率越界，系统同样采用该机制。")

    heading("6.9  导出功能", 2)
    figure(
        "fig15_export_report.png",
        "图 6-15  导出的独立 HTML 报告",
        "导出的 HTML 报告顶部显示数据源（csv / mixed_demo.csv）、生成时间（UTC）、总流数 600、判定异常 60、异常占比 10.0%、当前策略与风险分布；下方为按综合得分排序的前 30 条高风险流，包括 flow_id、时间、四元组、SNI、JA3、风险、得分与归因。",
        width_cm=15.5,
    )
    body("HTML 报告是自包含文件，不依赖服务端，适合课程提交时随报告一起附上。CSV 导出则包含全部 600 条流和所有字段，使用 UTF-8 BOM 以兼容 Excel。两类导出都复用检测结果，但 HTML 只保留前 30 条高风险流用于阅读，CSV 保留全量用于二次分析。")

    heading("6.10  功能覆盖对照", 2)
    body("为了便于检查“所有功能是否都提到”，表 6-1 把主要功能、对应章节与截图放在一起。没有单独截图的 API 健康检查、CSV 导出和安全措施，在表 5-1、表 5-2 和第 8 章测试中给出。")
    table(
        ["功能", "章节", "截图/表格"],
        [
            ["首页、五步流程与算法说明", "6.1", "图 6-1"],
            ["CSV/PCAP 输入、标签、策略、污染率、清空、示例下载", "6.1、6.7", "图 6-2、6-11"],
            ["CSV 检测结果、KPI 与 Top-K", "6.2", "图 6-3"],
            ["风险环图、PCA、时间趋势、直方图、规则、模型一致性", "6.3", "图 6-4"],
            ["流表、搜索、风险筛选、分页、联动", "6.4", "图 6-5、6-7"],
            ["单流画像、理由、雷达图、IAT 序列", "6.4", "图 6-6"],
            ["标签评估、混淆矩阵、污染率敏感性、子类型召回", "6.5", "图 6-8"],
            ["策略对比、Novelty AUC", "6.5", "图 6-9"],
            ["PCAP 演示与解析", "6.6", "图 6-10"],
            ["自定义 CSV+标签上传", "6.7", "图 6-11、6-12"],
            ["标签不匹配与 PCAP 格式错误", "6.8", "图 6-13、6-14"],
            ["CSV 导出、HTML 报告", "6.9", "图 6-15"],
            ["API、健康检查、示例下载", "5.2、6.1", "表 5-1、图 6-2"],
            ["安全措施、自动化测试", "5.6、第 8 章", "表 5-2、表 8-1"],
        ],
        [8.0, 3.0, 5.2],
        caption="表 6-1  功能与截图对应关系",
        font_size=8.2,
        first_col_bold=True,
    )

    heading("6.11  本章小结", 2)
    body("本章用 15 幅真实截图展示了系统从输入到导出的完整交互：首页与输入配置、检测总览、六类统计图、流表与画像、标签评估、PCAP 演示、上传、两类错误提示和 HTML 报告。每幅图下的图释都说明“画面里有什么”和“为什么这样设计”，图后的正文补充操作语义和限制。至此，第 2–5 章的架构、算法和实现细节与第 6 章的界面形成了对应关系。")


def chapter_7():
    heading("7  实验结果与分析", 1, page_break=True)
    heading("7.1  实验设置", 2)
    body("实验使用固定种子 2026 生成的 600 条演示流：510 条正常、90 条异常；异常由 handshake_probe、covert_exfil、c2_beacon 各 30 条组成。默认检测策略为集成，污染率 0.10，Top-K=60。CPU 与内存未做专门隔离，所有数字均为本机单次运行结果。")
    body("需要先说明一个结构性事实：真实异常有 90 条，而默认 Top-K 只有 60 条，因此即使模型把 60 条全部选对，查全率上限也只有 60/90≈0.667。这个上限不是模型缺陷，而是“污染率参数”与“数据真实异常比例”不一致造成的。它也解释了为什么敏感性曲线中提高污染率会显著提升召回。")

    heading("7.2  默认参数下的整体结果", 2)
    body("表 7-1 给出默认集成策略的指标与混淆矩阵。")
    table(
        ["指标", "数值", "指标", "数值"],
        [
            ["Precision", "0.9333", "Recall", "0.6222"],
            ["F1", "0.7467", "AUC", "0.9721"],
            ["Accuracy", "0.9367", "Average Precision", "0.8302"],
            ["TP", "56", "FP", "4"],
            ["FN", "34", "TN", "506"],
        ],
        [4.1, 4.2, 4.1, 4.0],
        caption="表 7-1  默认参数下的集成指标与混淆矩阵",
        font_size=8.8,
        first_col_bold=True,
    )
    body("查准率 0.933（56/60）说明被系统标记的 60 条流中有 56 条确实是异常；查全率 0.622（56/90）说明 90 条真实异常中有 56 条被选中；只有 4 条正常流被误报。AUC 0.972 衡量的是排序质量，与 Top-K 阈值无关；AP 0.830 更关注高查准率区间的覆盖，因此低于 AUC 是正常现象。")
    table(
        ["策略", "Precision", "Recall", "F1", "AUC", "TP", "FP", "FN", "TN"],
        [
            ["Isolation Forest", "0.483", "0.322", "0.387", "0.894", "29", "31", "61", "479"],
            ["Local Outlier Factor", "0.733", "0.489", "0.587", "0.934", "44", "16", "46", "494"],
            ["PCA 重构误差", "0.867", "0.578", "0.693", "0.903", "52", "8", "38", "502"],
            ["统计规则", "0.483", "0.322", "0.387", "0.911", "29", "31", "61", "479"],
            ["集成评分", "0.933", "0.622", "0.747", "0.972", "56", "4", "34", "506"],
        ],
        [4.1, 1.65, 1.65, 1.65, 1.7, 1.4, 1.4, 1.4, 1.4],
        caption="表 7-2  五种策略在同一口径下的对比",
        font_size=8.0,
        first_col_bold=True,
    )
    body("单模型之间存在明显的偏置差异：IF 更保守，F1 只有 0.387；LOF 在局部密度上更敏感，F1 0.587；PCA 利用线性重构误差，F1 0.693。规则与 IF 的 TP/FP/FN/TN 完全相同，但 AUC 不同（0.911 对 0.894），因为规则分数是规则命中权重的百分位，不是简单的 0/1 标记；AUC 使用连续分数，能反映排序差异。集成在 F1、AUC 和查准率上均为最高，说明四类证据互补在本数据上成立。")

    heading("7.3  风险分布与子类型召回", 2)
    body("默认 Top-K 的 60 条流被进一步分为高危 37 条、中危 16 条、可疑 7 条；未进入 Top-K 的 540 条中，低危 48 条、正常 492 条。风险分级不是另一套检测，而是对同一组异常标记按票数和分数做的优先级排序。")
    table(
        ["风险等级", "数量", "占比", "含义"],
        [
            ["高危", "37", "6.17%", "进入 Top-K，且票数 ≥3 或分数 ≥0.98"],
            ["中危", "16", "2.67%", "进入 Top-K，且票数 ≥2 或分数 ≥0.94"],
            ["可疑", "7", "1.17%", "进入 Top-K，但分数与票数较低"],
            ["低危", "48", "8.00%", "未进入 Top-K，但票数 ≥2 或分数 ≥0.85"],
            ["正常", "492", "82.00%", "未进入 Top-K 且无足够旁路证据"],
        ],
        [3.2, 2.2, 2.4, 8.4],
        caption="表 7-3  默认参数下的风险分布",
        font_size=8.5,
        first_col_bold=True,
    )
    body("子类型召回揭示了不同异常的可分性差异。handshake_probe 的召回为 100%，因为它同时具有包数少、持续时间短、包长小等明显特征；covert_exfil 的召回为 63.3%，字节方向比例是有效信号，但与正常大流量存在重叠；c2_beacon 的召回只有 23.3%，说明“包间隔稳定”在 12 维统计特征和当前样本量下并不容易被稳定区分，可能被正常的短连接或交错包掩盖。")
    table(
        ["异常子类型", "真实数量", "检出数量", "召回率"],
        [
            ["c2_beacon", "30", "7", "23.3%"],
            ["covert_exfil", "30", "19", "63.3%"],
            ["handshake_probe", "30", "30", "100.0%"],
        ],
        [5.6, 3.4, 3.4, 4.0],
        caption="表 7-4  默认参数下的子类型召回",
        font_size=8.6,
        first_col_bold=True,
    )
    body("表 7-5 给出 Novelty AUC：只用 70% 正常流训练，在剩余正常流与全部异常上评估。集成仍然最高（0.982），IF 0.977、LOF 0.965、PCA 0.947。它说明多模型融合不仅在默认训练集上有效，在“训练集只有正常样本”的设定下也保持了较好的排序能力；但这仍不等于真实场景的泛化证明。")
    table(
        ["策略", "Novelty AUC"],
        [["Isolation Forest", "0.9775"], ["Local Outlier Factor", "0.9646"], ["PCA 重构误差", "0.9468"], ["集成评分", "0.9818"]],
        [10.4, 6.0],
        caption="表 7-5  Novelty 设定下的 AUC",
        font_size=8.8,
        first_col_bold=True,
    )

    heading("7.4  污染率敏感性", 2)
    body("污染率 c 直接决定 Top-K 的大小，是影响查全率的最强旋钮。表 7-6 扫描 0.05 至 0.30 的结果。")
    table(
        ["污染率", "Top-K", "Precision", "Recall", "F1"],
        [
            ["0.05", "30", "0.900", "0.300", "0.450"],
            ["0.10", "60", "0.933", "0.622", "0.747"],
            ["0.15", "90", "0.822", "0.822", "0.822"],
            ["0.20", "120", "0.675", "0.900", "0.771"],
            ["0.30", "180", "0.489", "0.978", "0.652"],
        ],
        [3.4, 2.8, 3.4, 3.4, 3.4],
        caption="表 7-6  污染率敏感性",
        font_size=8.8,
        first_col_bold=True,
    )
    body("随着 c 从 0.05 增加到 0.30，查准率从 0.900 降到 0.489，查全率从 0.300 升到 0.978，F1 在 c=0.15 达到最高 0.822。这个结果符合预期：阈值放宽会纳入更多真实异常，也会纳入更多正常流。值得注意的是，c=0.15 时 Top-K 恰好等于真实异常数 90，F1 与查全率均为 0.822；这说明在该数据上排序质量尚可，主要误差来自“异常比例先验”的选择，而不是模型完全无法排序。")
    body("AUC 在五个污染率下保持不变（0.97207），这是合理的：AUC 只依赖分数排序，不依赖 Top-K 阈值；Precision、Recall、F1 依赖阈值。因此，报告同时给出 AUC 与 Top-K 指标，分别回答“排序好不好”和“当前阈值下业务效果如何”。")

    heading("7.5  结果讨论", 2)
    body("第一，集成确实优于单模型，但提升幅度取决于数据。PCA 单模型 F1 0.693、LOF 0.587、IF 0.387，集成 0.747；AUC 从 IF 的 0.894 提升到 0.972。四路模型捕捉的是不同形状的偏离：IF 看全局稀疏性，LOF 看局部密度，PCA 看线性低维结构，规则看领域先验。百分位归一避免了量纲和分数尺度差异，使加权融合有可比性。")
    body("第二，查准率与查全率的取舍主要由污染率参数控制。默认 0.10 是从“Top-K 占 10%”的角度设置的，而演示数据的真实异常比例是 15%，两者错配直接造成召回上限。实际使用中，如果管理者更在意漏报，可将污染率调高到 0.15；如果更在意告警数量，则可保持在 0.10。系统没有自动“猜”最佳污染率，这是有意为之：污染率是业务先验，应由使用者显式配置。")
    body("第三，规则和模型的角色不同。规则只有 0.15 的权重，单独使用时 F1 与 IF 相同（0.387），但它的价值在于可解释：高风险流会带上“数据外传”“短握手探针”等可读证据。评估表里的 AUC 0.911 来自规则分数的百分位，不应被解读为“规则和 IF 一样好”；它只说明规则分数也具有一定的排序信息。")
    body("第四，本实验的结论受合成数据限制。演示数据由固定规则生成，模型与规则共享了一部分“世界知识”，因此结果偏乐观；真实流量中存在协议版本、CDN、NAT、代理、加密隧道和概念漂移，单靠 12 维统计特征难以覆盖。报告不把 0.933 的查准率或 0.972 的 AUC 当作真实网络性能承诺，而把它们当作可复现的课程基准。")

    heading("7.6  本章小结", 2)
    body("本章在 600 条演示流上比较了五种策略、五级风险、三类异常和五个污染率。结果显示：集成在默认参数下取得 0.933 查准率、0.622 查全率、0.747 F1 与 0.972 AUC；污染率 0.15 时 F1 提升到 0.822；c2_beacon 的召回偏低，是后续特征和模型改进的重点。第 8 章将说明这些结果对应的自动化测试与端到端验证。")


def chapter_8():
    heading("8  系统测试", 1, page_break=True)
    heading("8.1  测试方法与环境", 2)
    body("测试分为三层：第一层是 analyzer 与 pcap_io 的单元测试，直接用 Python 对象和内存字节验证算法、解析与导出；第二层是 Flask 的 API 测试，用 test_client 发起请求并断言状态码、JSON 和错误码；第三层是 Playwright 驱动的真实浏览器端到端测试，覆盖上传、演示、图表、表格、错误提示与下载。测试命令为：")
    code("python -m unittest tests.test_project -v")
    body("测试环境为 Windows 本机、Python 3.12.5，依赖版本见附录 A。单元测试不依赖浏览器，API 测试不需要启动端口；端到端测试需要 Flask 服务监听 127.0.0.1:5000，并使用本机 Chrome。")

    heading("8.2  自动化测试用例", 2)
    body("表 8-1 列出 tests/test_project.py 中的 19 个测试方法。用例覆盖了课程要求中的空文件、样本不足、标签缺失、标签不匹配、非法策略、污染率越界、PCAP 格式错误和导出测试，并补充了公式注入、API 与演示数据一致性。")
    table(
        ["测试方法", "验证重点", "结果"],
        [
            ["test_demo_csv_and_pcap_analysis", "CSV 与 PCAP 均为 600 条流；Top-K=60；风险计数合计 600", "通过"],
            ["test_demo_evaluation_is_consistent", "90 条异常；混淆矩阵合计 600；默认策略为集成", "通过"],
            ["test_empty_files_are_rejected", "空 CSV、空标签、空 PCAP 均返回 EMPTY_FILE", "通过"],
            ["test_insufficient_samples", "9 条流触发 INSUFFICIENT_SAMPLES", "通过"],
            ["test_label_missing", "缺少 label 列或标签未覆盖全部 flow_id 时返回 LABEL_MISSING", "通过"],
            ["test_label_mismatch", "未知 flow_id 或重复 flow_id 返回 LABEL_MISMATCH", "通过"],
            ["test_invalid_strategy_and_contamination", "非法策略、0.0/-0.1/0.9 污染率被拒绝", "通过"],
            ["test_pcap_format_error", "非 pcap 字节返回 PCAP_FORMAT_ERROR", "通过"],
            ["test_csv_missing_feature_columns", "缺少 12 个特征列返回 CSV_MISSING_FEATURES", "通过"],
            ["test_export_csv_has_bom_and_all_rows", "导出含 BOM、600 行、风险与理由字段", "通过"],
            ["test_export_html_report", "HTML 包含 doctype、flow_id、PCA 且闭合", "通过"],
            ["test_csv_export_neutralizes_formula_injection", "sni 以 = 开头时导出加单引号前缀", "通过"],
            ["test_index_page", "首页返回 200 且包含“加密流量”", "通过"],
            ["test_health_and_sample_download", "健康检查与 CSV 示例下载正常", "通过"],
            ["test_api_empty_upload", "API 空上传返回明确错误", "通过"],
            ["test_api_invalid_strategy", "API 非法策略返回错误码", "通过"],
            ["test_api_demo_analysis", "API 演示分析返回 200 与完整结果", "通过"],
            ["test_api_export_csv_and_html", "API 导出 CSV 与 HTML 的响应头和内容", "通过"],
            ["test_api_label_mismatch_upload", "API 标签不匹配返回错误码", "通过"],
        ],
        [6.6, 7.4, 2.4],
        caption="表 8-1  19 项自动化测试",
        font_size=7.8,
        first_col_bold=False,
    )
    body("本次运行结果为：Ran 19 tests in 2.584s，OK。说明 19 项全部通过。封面所述的“空文件、样本不足、标签缺失、标签不匹配、非法策略、污染率越界、PCAP 格式错误、导出”八类场景都在测试中有对应用例，且不只是“接口返回 200”这种弱断言。")

    heading("8.3  端到端测试", 2)
    body("端到端测试使用 Playwright 启动带界面的 Chrome，访问 127.0.0.1:5000，按真实用户路径操作。表 8-2 汇总了 7 组检查。")
    table(
        ["序号", "操作", "结果"],
        [
            ["1", "点击“演示 CSV”，等待结果出现", "600 条流、60 条异常、6 张统计图正常渲染"],
            ["2", "点击“演示 PCAP”，等待解析与结果", "600 条流；来源显示 PCAP；页面无报错"],
            ["3", "上传 mixed_demo.csv 与 mixed_demo_labels.csv", "结果与评估区出现；标签不参与排序"],
            ["4", "表格搜索 api.example 并筛选高危", "匹配 3 条 / 当前展示 3 条 / 共 600 条"],
            ["5", "点击表格行与 PCA 散点", "左侧画像、雷达图与 IAT 序列同步切换"],
            ["6", "点击导出 CSV 与 HTML 报告", "下载成功；HTML 可独立打开"],
            ["7", "检查 pageerror 与 console error", "无 pageerror、无 console error（favicon 404 已消除）"],
        ],
        [1.2, 7.6, 7.6],
        caption="表 8-2  浏览器端到端检查",
        font_size=8.4,
        first_col_bold=True,
    )
    body("端到端测试与单元测试互补：单元测试验证“边界条件是否返回正确错误码”，端到端测试验证“这些错误是否真的显示在页面上、图表是否绘制、交互是否联动”。在测试过程中，标签不匹配与 PCAP 格式错误两个夹具都曾因字段不完整而无法触发预期分支，修正夹具后才得到图 6-13、6-14 的截图；这也说明测试数据本身需要被当作代码审阅。")

    heading("8.4  性能与资源观察", 2)
    body("在本机 Python 3.12 环境下，对 600 条流做一次完整集成分析约需 0.31–0.34 秒（不包含 HTTP 传输与浏览器渲染），单次单元测试总耗时约 2.6 秒。对课程演示规模而言，这一性能足够；但项目没有做并发压测，也没有把完整分析限制在固定超时内，生产部署前需要补充进程隔离、队列与超时控制。")
    body("资源方面，文件大小、CSV 行数、PCAP 包数和前端渲染条数都有硬上限；PCAP 的轻量重组也会在异常输入下提前结束。上限的设计目标是“让课程演示不被一个坏文件拖垮”，而不是精确的容量规划。")

    heading("8.5  本章小结", 2)
    body("本章给出了 19 项自动化测试和 7 组端到端检查。测试覆盖了核心算法、错误分支、导出、API 与真实浏览器路径，结果为 19 项全部通过、无页面错误。测试不是“不报错即正确”的装饰，而是把空文件、样本不足、标签问题、非法参数、PCAP 格式和导出安全都纳入可重复的验证。")


def chapter_9():
    heading("9  安全设计、局限与改进方向", 1, page_break=True)
    heading("9.1  安全设计", 2)
    body("项目按“本地原型”的威胁模型设计：假定运行者可信、浏览器与服务端同机或同一局域网，主要防范的是恶意文件、畸形输入、跨站脚本、点击劫持和导出公式注入，而不是多租户隔离或远程攻击者提权。表 9-1 给出资产、威胁、现有控制与残余风险。")
    table(
        ["资产/入口", "威胁", "现有控制", "残余风险"],
        [
            ["上传文件", "超大、畸形、恶意构造的 CSV/PCAP", "64MB 请求上限；CSV 20000 行；PCAP 300000 包；解析异常转错误码", "解析器覆盖有限，未做模糊测试"],
            ["页面输出", "流字段注入 HTML/脚本", "html.escape；CSP；JSON 不拼接 HTML", "前端内联脚本需要 'unsafe-inline'"],
            ["CSV 导出", "表格软件公式注入", "对 = + - @ TAB CR 前缀单引号", "可能改变以符号开头的正常文本"],
            ["本地服务", "未授权访问", "绑定 127.0.0.1；不启用调试；不写数据库", "同机用户或端口转发仍可访问"],
            ["演示数据", "路径遍历/任意读取", "示例下载只接受固定 kind；上传文件名不参与路径", "无持久化，不需要清理"],
        ],
        [2.2, 4.4, 6.4, 3.4],
        caption="表 9-1  威胁模型与现有控制",
        font_size=8.0,
        first_col_bold=True,
    )
    body("其中两个取舍需要明确说明。第一，CSP 包含 'unsafe-inline'，因为前端是单文件内联脚本；这降低了 CSP 对脚本注入的防护强度，正确做法是在生产版把脚本拆到独立文件并使用 nonce。第二，CSV 公式前缀转义会改变以 =、+、-、@ 开头的正常文本，但这是为了避免 Excel 执行公式；源数据只读，导出副本的变形是可接受的。")

    heading("9.2  局限", 2)
    body("第一，实验基于合成数据。演示流由固定规则生成，模型与规则可能共享同一套“世界知识”，因此 0.933 的查准率不能外推到真实网络。第二，PCAP 解析只支持经典 pcap 与 IPv4/TCP，不支持 pcapng、IPv6、UDP 和 TLS 解密；对分片、乱序、重传和长连接的处理也只是轻量级。第三，特征只有 12 维，不足以覆盖 CDN、代理、QUIC、域前置等现代流量形态。")
    body("第四，模型没有持久化，也没有在线更新与漂移监测；每次分析重新拟合，适合演示但不适合长期运行。第五，没有用户认证、会话和访问审计；绑定 127.0.0.1 只能算最小化暴露，不是身份控制。第六，前端为了单文件交付而使用内联脚本，CSP 存在妥协；同时前端最多渲染 1500 条流，超大结果需要分页或后端查询。")
    table(
        ["局限", "影响", "可能的改进"],
        [
            ["合成数据偏乐观", "指标无法代表真实网络", "用公开数据集和脱敏真实流量复测"],
            ["只支持经典 pcap/IPv4/TCP", "覆盖范围有限", "增加 pcapng、IPv6、UDP/QUIC 解析"],
            ["不解密 payload", "无法识别内容级威胁", "与端点日志、证书信息或授权解密联动"],
            ["无持久化/无认证", "不适合多用户长期运行", "增加 SQLite/PostgreSQL、登录与审计"],
            ["Top-K 依赖人工污染率", "异常比例错配影响召回", "基于验证集自动选阈值或给出推荐区间"],
            ["c2_beacon 召回低", "周期性异常易漏报", "引入频域、序列模型或多时间尺度特征"],
        ],
        [4.2, 5.4, 6.8],
        caption="表 9-2  主要局限与改进方向",
        font_size=8.3,
        first_col_bold=True,
    )

    heading("9.3  改进方向", 2)
    body("从课程项目走向可用的原型，优先级最高的是数据与评估：引入公开的加密流量数据集，按时间切分训练/测试，增加跨数据集验证和真实标注的复核流程。其次是解析能力：支持 pcapng、IPv6、UDP/QUIC 和更多 TLS 扩展，并为解析器补充模糊测试与极限输入测试。再次是模型：在 12 维统计特征之外加入序列特征、图特征或轻量神经网络，但必须保留一个可解释的规则/特征旁路，避免把系统变成新的黑盒。")
    body("工程化方面，可以增加 SQLite 持久化、分析任务队列、并发限制、超时与取消、模型版本和结果审计；前端可拆分为多文件构建，使用 nonce CSP；部署时可加登录、角色和访问日志。对于课程展示，这些不是必须，但它们能让项目从“演示”走向“可运营”。")

    heading("9.4  本章小结", 2)
    body("本章讨论了系统的威胁模型和边界。项目对文件规模、输出转义、公式注入和本地暴露做了合理的最小防护，但仍存在合成数据、协议覆盖、无认证、无持久化和 CSP 妥协等限制。把这些限制写清楚，比声称“系统安全”更有价值；它们也是后续工作的路线图。")


def chapter_10():
    heading("10  总结与展望", 1, page_break=True)
    heading("10.1  项目总结", 2)
    body("本项目围绕“面向加密流量的无监督异常检测与可视化分析”这一课程题目，完成了一个可在本地离线运行的完整原型。系统从 CSV 与经典 PCAP 两种输入出发，构建 12 维流特征，使用 Isolation Forest、LOF、PCA 重构误差和四条统计规则进行多模型打分，通过百分位归一与加权集成得到排名，再按污染率确定 Top-K 与五级风险，并给出规则和稳健 Z 分数解释。")
    body("在交互层，系统提供风险环图、PCA 散点、时间趋势、得分直方图、规则命中、模型一致性、流表、画像、雷达图和 IAT 序列；在评估层，标签只在检测之后参与 Precision、Recall、F1、AUC、AP、混淆矩阵、策略对比、子类型召回、污染率敏感性和 Novelty AUC；在工程层，系统提供统一错误码、CSV/HTML 导出、CSP 与输出转义、资源上限，以及 19 项自动化测试和真实浏览器端到端验证。")
    body("实验结果显示：在 600 条演示流、90 条异常上，默认集成策略取得 0.933 查准率、0.622 查全率、0.747 F1 和 0.972 AUC；污染率提高到 0.15 时 F1 提升到 0.822。结果同时暴露了两个重要事实：Top-K 与真实异常比例的错配会直接限制召回；c2_beacon 这类周期异常在当前特征下仍难稳定检出。这些发现比单一指标更能说明“无监督检测不是调一个模型就结束”，而需要对数据、阈值、特征和评估方式共同负责。")

    heading("10.2  收获与反思", 2)
    body("通过这个项目，我把课程中学到的加密协议、流量分析、异常检测和 Web 安全知识串成了一条可运行的链路。纯 Python 解析 pcap 的工作量比预期大：链路层封装、字节序、TCP 标志、TLS 扩展长度和 GREASE 处理都需要回到协议格式逐字段核对；而“模型能跑”之后，更难的是避免标签泄漏、处理并列分数、解释风险分级和让错误信息可定位。")
    body("另一个收获是理解了“可解释性”和“检测效果”的张力。规则让结果可读，但规则阈值来自演示数据，容易过拟合；无监督模型不依赖标签，但分数不等于概率；集成能提升排序，却增加了维护和解释成本。把这些问题写进局限、用测试固定行为、用页面把假设显式展示出来，是课程项目里比追求一个漂亮数字更重要的工程习惯。")

    heading("10.3  后续工作", 2)
    body("后续工作可以沿三条线展开。数据线：引入公开加密流量数据集，按时间切分并做跨数据集验证，补充真实标注与误报复核。算法线：增加多时间尺度、序列、图或轻量神经网络特征，同时保留规则/特征旁路；研究污染率的自动推荐与阈值校准；对 c2_beacon 这类弱信号引入频域或周期检测。工程线：支持 pcapng、IPv6、UDP/QUIC，增加持久化、认证、任务队列与在线漂移监测，并把 CSP 改为 nonce + 外部脚本。")
    body("本项目已经完成课程设计所要求的主要功能，并提供了可复现的测试、截图和报告。它不是一个生产级 NDR，而是一个把“加密流量—统计特征—无监督检测—可解释评估—可视分析”讲清楚的本地原型；后续如果继续迭代，应优先保证真实数据验证和错误边界，而不是继续堆叠模型。")


def references():
    heading("参考文献", 1, page_break=True)
    items = [
        "[1] Liu F T, Ting K M, Zhou Z H. Isolation Forest[C]//Proceedings of the 8th IEEE International Conference on Data Mining. 2008: 413-422.",
        "[2] Breunig M M, Kriegel H P, Ng R T, et al. LOF: Identifying Density-Based Local Outliers[C]//Proceedings of the 2000 ACM SIGMOD International Conference on Management of Data. 2000: 93-104.",
        "[3] Jolliffe I T. Principal Component Analysis[M]. 2nd ed. New York: Springer, 2002.",
        "[4] Sommer R, Paxson V. Outside the Closed World: On Using Machine Learning for Network Intrusion Detection[C]//2010 IEEE Symposium on Security and Privacy. 2010: 305-316.",
        "[5] Paxson V. Bro: A System for Detecting Network Intruders in Real-Time[J]. Computer Networks, 1999, 31(23-24): 2435-2463.",
        "[6] Rescorla E. The Transport Layer Security (TLS) Protocol Version 1.3: RFC 8446[S]. IETF, 2018.",
        "[7] Althouse J. TLS Fingerprinting with JA3 and JA3S[R/OL]. Salesforce Engineering, 2017.",
        "[8] Rescorla E. Applying GREASE to TLS Extensibility: RFC 8701[S]. IETF, 2020.",
        "[9] Pedregosa F, Varoquaux G, Gramfort A, et al. Scikit-learn: Machine Learning in Python[J]. Journal of Machine Learning Research, 2011, 12: 2825-2830.",
        "[10] Flask. Flask Documentation[EB/OL]. https://flask.palletsprojects.com/.",
        "[11] Apache ECharts. Apache ECharts Documentation[EB/OL]. https://echarts.apache.org/.",
        "[12] Claise B. Specification of the IP Flow Information Export (IPFIX) Protocol for the Exchange of IP Traffic Flow Information: RFC 7011[S]. IETF, 2013.",
    ]
    for item in items:
        p = doc.add_paragraph(style="ReferenceCN")
        r = p.add_run(item)
        run_font(r, size=9.5)


def appendix_a():
    heading("附录 A  项目文件、环境与运行说明", 1, page_break=True)
    heading("A.1  运行环境", 2)
    body("项目在 Windows 本机开发与验证，使用 Python 3.12 环境。主要依赖版本如下表所示。")
    table(
        ["组件", "版本/说明", "用途"],
        [
            ["Python", "3.12.5", "运行时"],
            ["Flask", "3.1.3", "Web API 与静态资源服务"],
            ["numpy", "2.2.6", "数值计算"],
            ["pandas", "2.3.3", "CSV 读取与标签对齐"],
            ["scikit-learn", "1.8.0", "IF、LOF、PCA、指标"],
            ["scipy", "1.17.1", "scikit-learn 依赖"],
            ["ECharts", "5.5.1（本地文件）", "前端图表"],
            ["unittest", "Python 标准库", "自动化测试"],
            ["Playwright", "本机验证工具", "真实浏览器端到端测试"],
        ],
        [4.2, 7.0, 5.2],
        caption="表 A-1  运行环境与主要依赖",
        font_size=8.4,
        first_col_bold=True,
    )
    heading("A.2  运行步骤", 2)
    body("在项目根目录执行以下命令。首次启动若缺少演示文件，generate_demo_data.ensure_demo_data 会自动生成；也可以提前执行 python generate_demo_data.py。")
    code(
        "python -m pip install -r requirements.txt\n"
        "python generate_demo_data.py      # 可选：重新生成演示数据\n"
        "python app.py                      # 启动本地服务\n"
        "# 浏览器访问 http://127.0.0.1:5000\n"
        "python -m unittest tests.test_project -v"
    )
    body("如果 5000 端口被占用，可临时修改 app.py 末尾的端口参数，或使用 Flask 的启动参数；课程演示建议保持默认地址，避免前端同源提示混乱。首次运行时浏览器可能需要几秒下载本地 ECharts 文件，之后全部离线可用。")
    heading("A.3  常见问题", 2)
    body("（1）标签报“不匹配”：请确认标签文件的 flow_id 与主文件一致、不重复、没有多余 ID；标签文件至少包含 flow_id 与 label 两列。（2）PCAP 报格式错误：确认是经典 pcap 而不是 pcapng，且至少包含 24 字节全局头；当前只支持 IPv4/TCP。（3）样本不足：至少需要 10 条流，少于该数量会被拒绝。（4）页面没有评估区：说明没有上传标签文件，或标签文件为空；检测仍会正常完成。")


def appendix_b():
    heading("附录 B  核心流程伪代码", 1, page_break=True)
    body("下面的伪代码对应 analyzer.analyze_flows 的主流程，省略了错误处理和具体库调用，重点展示“检测—Top-K—风险—理由”的顺序。标签评估不在这段流程中，而是在返回结果后由 evaluate_dataset 单独执行。")
    code(
        "function analyze_flows(flows, contamination, strategy):\n"
        "    X = feature_matrix(flows)                 # n x 12\n"
        "    X = fill_non_finite_with_column_median(X)\n"
        "    Xs = standardize(X)\n"
        "    raw_if  = -isolation_forest(Xs).decision_function\n"
        "    raw_lof = -local_outlier_factor(Xs).negative_outlier_factor_\n"
        "    raw_pca = mean((Xs - pca.inverse_transform(pca.transform(Xs)))^2)\n"
        "    raw_rules = rule_weights(flows)            # 0..1\n"
        "    p_if, p_lof, p_pca, p_rules = percentile(raw_*)\n"
        "    primary = percentile(0.35*p_if + 0.30*p_lof + 0.20*p_pca + 0.15*p_rules)\n"
        "    k = max(1, min(n, round(contamination * n)))\n"
        "    flags = topk(primary, p_if, p_lof, p_pca, k)   # deterministic tie-break\n"
        "    votes = sum(model_flags)\n"
        "    risk = grade(flags, votes, primary)\n"
        "    reasons = rule_evidence + top_robust_z_features\n"
        "    return rows_with_scores_and_flags\n"
    )
    body("其中，四种模型标志分别由各自策略的 Top-K 得到；规则先转成百分位再参与集成；风险分级只依赖 flags、votes 和 primary，不读取任何标签。Novelty 评估另走 70% 正常流训练的分支，因此不会污染默认结果。")
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(30)
    r = p.add_run("— 报告完 —")
    run_font(r, size=9, color="6B7C8F")


doc = Document()
configure_styles(doc)
setup_page(doc)
cover()
doc.add_page_break()
abstract_cn()
doc.add_page_break()
abstract_en()
doc.add_page_break()
toc()
chapter_1()
chapter_2()
chapter_3()
chapter_4()
chapter_5()
chapter_6()
chapter_7()
chapter_8()
chapter_9()
chapter_10()
references()
appendix_a()
appendix_b()
doc.save(OUT)
print(f"Saved: {OUT}")
