"""Native Word layout shared by the four research reports."""

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

INK = "172D38"
ACCENT = "145D64"
MUTED = "415662"
LINE = "E9F1F1"
WIDTH = 6.8


def document(title, subtitle):
    report = Document()
    report.core_properties.title = title
    report.core_properties.subject = "Detection validation research assessment"
    section = report.sections[0]
    section.page_width, section.page_height = Inches(8.3), Inches(11.7)
    section.left_margin = section.right_margin = Inches(.75)
    section.top_margin, section.bottom_margin = Inches(.8), Inches(.75)

    for name, size, color in (("Normal", 10.5, INK), ("Title", 30, INK), ("Subtitle", 11, MUTED),
                              ("Heading 1", 17, ACCENT), ("Heading 2", 12, INK), ("Caption", 9, MUTED)):
        style = report.styles[name]
        style.font.name = "Calibri"
        style.font.size = Pt(size)
        style.font.color.rgb = RGBColor.from_string(color)
        style.paragraph_format.space_after = Pt(6)
        style.paragraph_format.line_spacing = 1.13
    report.styles["Caption"].paragraph_format.keep_with_next = True
    report.styles["Title"].paragraph_format.keep_with_next = True
    report.styles["Subtitle"].paragraph_format.keep_with_next = True
    report.styles["Heading 1"].paragraph_format.space_before = Pt(16)

    header = section.header.paragraphs[0].add_run("RESEARCH ASSESSMENT   /   DETECTION VALIDATION")
    header.bold = True
    header.font.size = Pt(8)
    header.font.color.rgb = RGBColor.from_string(ACCENT)
    footer = section.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    footer.add_run("Detection validation   /   Page ").font.size = Pt(9)
    field = OxmlElement("w:fldSimple")
    field.set(qn("w:instr"), "PAGE")
    footer._p.append(field)
    report.add_heading(title, 0)
    report.add_paragraph(subtitle, style="Subtitle")
    return report


def table(report, headers, fractions):
    grid = report.add_table(rows=0, cols=len(headers))
    grid.alignment = WD_TABLE_ALIGNMENT.CENTER
    grid.autofit = False
    for column, fraction in zip(grid.columns, fractions, strict=True):
        column.width = Inches(WIDTH * fraction)
    row(grid, headers, header=True)
    return grid


def row(grid, values, *, header=False):
    line = grid.add_row()
    props = line._tr.get_or_add_trPr()
    props.append(OxmlElement("w:cantSplit"))
    if header:
        props.append(OxmlElement("w:tblHeader"))
    for cell, value in zip(line.cells, values, strict=True):
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        shade = OxmlElement("w:shd")
        shade.set(qn("w:fill"), ACCENT if header else LINE if len(grid.rows) % 2 == 0 else "F7FAFA")
        cell._tc.get_or_add_tcPr().append(shade)
        p = cell.paragraphs[0]
        p.paragraph_format.space_before = p.paragraph_format.space_after = Pt(5)
        p.paragraph_format.keep_with_next = header
        run = p.add_run(value)
        run.bold = header
        run.font.size = Pt(9.5)
        run.font.color.rgb = RGBColor.from_string("FFFFFF" if header else INK)


def measurement(report, label, observed, reference, *, unit="requests"):
    """Render verified counts with a native Word bar, including an explicit zero."""
    p = report.add_paragraph()
    p.paragraph_format.space_after = Pt(3)
    p.add_run(f"{label}  ").bold = True
    if observed is None:
        p.add_run("Unavailable")
        return
    if reference is None:
        p.add_run(f"{observed} {unit}; no reference count")
        return
    p.add_run(f"{observed} / {reference} {unit}  ")
    if reference > 0:
        filled = min(12, round(12 * observed / reference))
        p.add_run("■" * filled).font.color.rgb = RGBColor.from_string(ACCENT)
        p.add_run("□" * (12 - filled)).font.color.rgb = RGBColor.from_string(MUTED)


def topology(report, client, listener, detail):
    report.add_paragraph("Figure. Recorded HTTP request path", style="Caption")
    grid = table(report, ("HTTP client", "Request path", "Listener"), (.37, .22, .41))
    row(grid, (client, "HTTP POST →", listener))
    report.add_paragraph(detail)
