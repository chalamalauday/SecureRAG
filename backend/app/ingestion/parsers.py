"""Modular, safe multi-format document parsers for TXT, Markdown, PDF, DOCX, and HTML."""
import hashlib
import io
import re
from abc import ABC, abstractmethod
from collections.abc import Iterable
from typing import Any

import docx
from bs4 import BeautifulSoup, Comment
from docx.oxml.table import CT_Tbl
from docx.oxml.text.paragraph import CT_P
from docx.table import Table
from docx.text.paragraph import Paragraph

from backend.app.ingestion.models import IngestionValidationError, ParsedBlock, ParsedDocument
from backend.app.ingestion.validator import UploadValidationConfig

_UNTRUSTED_HINT_RE = re.compile(r"^\s*\[(?:POLICY|ACCESS|CLASSIFICATION)\s*:\s*([^\]]+)\]\s*", re.IGNORECASE)


class DocumentParser(ABC):
    """Base interface for untrusted document extractors."""

    format_name: str = ""
    parser_name: str = ""
    parser_version: str = ""

    @abstractmethod
    def parse(self, payload: bytes, title_hint: str, config: UploadValidationConfig) -> ParsedDocument:
        """Parse validated bytes into structured source blocks without executing code."""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _extract_untrusted_hint(text: str) -> tuple[str | None, str]:
    """Strip explicit inline markers strictly as untrusted labels (never trusted permissions)."""
    match = _UNTRUSTED_HINT_RE.match(text)
    if not match:
        return None, text
    return match.group(1).strip(), text[match.end() :].strip()


class TextParser(DocumentParser):
    format_name = "txt"
    parser_name = "TextParser"
    parser_version = "1.0"

    def parse(self, payload: bytes, title_hint: str, config: UploadValidationConfig) -> ParsedDocument:
        raw = payload.decode("utf-8").replace("\r\n", "\n")
        if len(raw) > config.max_extracted_chars:
            raise IngestionValidationError("EXTRACTED_TEXT_LIMIT", "Text document exceeds character limit")

        blocks: list[ParsedBlock] = []
        section_title = title_hint or "General"
        section_ordinal = 1
        offset = 0
        idx = 0

        for part in re.split(r"\n{2,}", raw):
            pos = raw.find(part, offset)
            start = pos if pos >= 0 else offset
            end = start + len(part)
            offset = end
            stripped = part.strip()
            if not stripped:
                continue

            lines = stripped.splitlines()
            if len(lines) == 1 and len(stripped) <= 96 and (stripped.isupper() or stripped.endswith(":")):
                section_ordinal += 1 if blocks else 0
                section_title = stripped.rstrip(":")
                idx += 1
                blocks.append(
                    ParsedBlock(
                        block_id=f"blk_{idx:04d}",
                        block_type="heading",
                        text=section_title,
                        section_title=section_title,
                        section_ordinal=section_ordinal,
                        heading_level=1,
                        offset_start=start,
                        offset_end=end,
                    )
                )
                continue

            if len(lines) >= 2 and len(lines[0].strip()) <= 96 and (lines[0].strip().isupper() or lines[0].strip().endswith(":")):
                heading_line = lines[0].strip()
                section_ordinal += 1 if blocks else 0
                section_title = heading_line.rstrip(":")
                heading_end = start + len(lines[0])
                idx += 1
                blocks.append(
                    ParsedBlock(
                        block_id=f"blk_{idx:04d}",
                        block_type="heading",
                        text=section_title,
                        section_title=section_title,
                        section_ordinal=section_ordinal,
                        heading_level=1,
                        offset_start=start,
                        offset_end=heading_end,
                    )
                )
                stripped = "\n".join(lines[1:]).strip()
                lines = stripped.splitlines()
                start = heading_end + 1

            hint, clean_text = _extract_untrusted_hint(stripped)
            block_type = "list" if all(l.lstrip().startswith(("-", "*")) for l in lines) else "paragraph"
            idx += 1
            blocks.append(
                ParsedBlock(
                    block_id=f"blk_{idx:04d}",
                    block_type=block_type,
                    text=clean_text or stripped,
                    section_title=section_title,
                    section_ordinal=section_ordinal,
                    heading_level=None,
                    offset_start=start,
                    offset_end=end,
                    untrusted_label_hint=hint,
                )
            )

        if not blocks:
            raise IngestionValidationError("EMPTY_EXTRACTED_TEXT", "No extractable text blocks found")

        return ParsedDocument(
            title=title_hint,
            file_format="txt",
            blocks=tuple(blocks),
            raw_text_sha256=_sha256_text(raw),
            parser_name=self.parser_name,
            parser_version=self.parser_version,
        )


class MarkdownParser(DocumentParser):
    format_name = "md"
    parser_name = "MarkdownParser"
    parser_version = "1.0"

    def parse(self, payload: bytes, title_hint: str, config: UploadValidationConfig) -> ParsedDocument:
        raw = payload.decode("utf-8").replace("\r\n", "\n")
        if len(raw) > config.max_extracted_chars:
            raise IngestionValidationError("EXTRACTED_TEXT_LIMIT", "Markdown exceeds character limit")

        blocks: list[ParsedBlock] = []
        section_title = title_hint or "Introduction"
        section_ordinal = 1
        doc_title = title_hint
        idx = 0

        pos = 0
        lines = raw.splitlines(keepends=True)
        buf: list[str] = []
        buf_start = 0

        def _flush(end_pos: int) -> None:
            nonlocal idx
            chunk = "".join(buf).strip()
            buf.clear()
            if not chunk:
                return
            hint, clean = _extract_untrusted_hint(chunk)
            chunk_lines = clean.splitlines()
            if chunk_lines and all("|" in l for l in chunk_lines):
                btype = "table"
            elif chunk_lines and all(re.match(r"^\s*(?:[-*+]|\d+\.)\s+", l) for l in chunk_lines):
                btype = "list"
            else:
                btype = "paragraph"
            idx += 1
            blocks.append(
                ParsedBlock(
                    block_id=f"blk_{idx:04d}",
                    block_type=btype,
                    text=clean or chunk,
                    section_title=section_title,
                    section_ordinal=section_ordinal,
                    heading_level=None,
                    offset_start=buf_start,
                    offset_end=end_pos,
                    untrusted_label_hint=hint,
                )
            )

        for line in lines:
            stripped = line.strip()
            heading_match = re.match(r"^(#{1,6})\s+(.+?)\s*#*$", stripped)
            if heading_match:
                _flush(pos)
                level = len(heading_match.group(1))
                heading_text = heading_match.group(2).strip()
                if level == 1 and doc_title == title_hint:
                    doc_title = heading_text
                if blocks:
                    section_ordinal += 1
                section_title = heading_text
                idx += 1
                blocks.append(
                    ParsedBlock(
                        block_id=f"blk_{idx:04d}",
                        block_type="heading",
                        text=heading_text,
                        section_title=section_title,
                        section_ordinal=section_ordinal,
                        heading_level=level,
                        offset_start=pos,
                        offset_end=pos + len(line),
                    )
                )
            elif stripped == "":
                _flush(pos)
            else:
                if not buf:
                    buf_start = pos
                buf.append(line)
            pos += len(line)
        _flush(pos)

        if not blocks:
            raise IngestionValidationError("EMPTY_EXTRACTED_TEXT", "Markdown produced no text blocks")

        return ParsedDocument(
            title=doc_title,
            file_format="md",
            blocks=tuple(blocks),
            raw_text_sha256=_sha256_text(raw),
            parser_name=self.parser_name,
            parser_version=self.parser_version,
        )


class PDFParser(DocumentParser):
    """PDF parser using PyMuPDF when available, falling back to pure-Python pdfplumber.

    Known limitation: scanned image-only PDFs without an embedded text layer fail closed
    (`SCANNED_PDF_UNSUPPORTED`) rather than guessing via OCR, and complex merged tables are
    flattened row-by-row.
    """

    format_name = "pdf"
    parser_name = "PDFParser"
    parser_version = "1.0"

    def parse(self, payload: bytes, title_hint: str, config: UploadValidationConfig) -> ParsedDocument:
        try:
            import fitz  # type: ignore

            return self._parse_pymupdf(fitz, payload, title_hint, config)
        except (ImportError, OSError):
            return self._parse_pdfplumber(payload, title_hint, config)

    def _parse_pymupdf(self, fitz_mod: Any, payload: bytes, title_hint: str, config: UploadValidationConfig) -> ParsedDocument:
        try:
            doc = fitz_mod.open(stream=payload, filetype="pdf")
        except Exception as exc:
            raise IngestionValidationError("MALFORMED_PDF", "Unable to open PDF stream safely") from exc

        try:
            if doc.page_count == 0:
                raise IngestionValidationError("MALFORMED_PDF", "PDF has zero pages")
            if doc.page_count > config.pdf_max_pages:
                raise IngestionValidationError("PDF_PAGE_LIMIT", "PDF exceeds maximum allowed pages")

            blocks: list[ParsedBlock] = []
            section_title = title_hint or "Page 1"
            section_ordinal = 1
            offset = 0
            total_chars = 0
            idx = 0

            for page_idx in range(doc.page_count):
                page_num = page_idx + 1
                page = doc.load_page(page_idx)
                page_text_blocks = page.get_text("blocks") or []
                for blk in page_text_blocks:
                    if len(blk) >= 7 and blk[6] != 0:
                        continue
                    text = str(blk[4]).strip()
                    if not text:
                        continue
                    total_chars += len(text)
                    if total_chars > config.max_extracted_chars:
                        raise IngestionValidationError("EXTRACTED_TEXT_LIMIT", "PDF extracted text exceeds limit")
                    idx, section_ordinal, section_title, offset, block = _build_pdf_block(
                        idx, section_ordinal, section_title, offset, page_num, text
                    )
                    blocks.append(block)

            if not blocks or total_chars == 0:
                raise IngestionValidationError(
                    "SCANNED_PDF_UNSUPPORTED",
                    "PDF contains no extractable text layer (scanned/image PDFs are unsupported)",
                )

            all_text = "\n".join(b.text for b in blocks)
            return ParsedDocument(
                title=title_hint,
                file_format="pdf",
                blocks=tuple(blocks),
                raw_text_sha256=_sha256_text(all_text),
                parser_name="PyMuPDFParser",
                parser_version=str(getattr(fitz_mod, "__version__", "1.24.5")),
                page_count=doc.page_count,
            )
        finally:
            doc.close()

    def _parse_pdfplumber(self, payload: bytes, title_hint: str, config: UploadValidationConfig) -> ParsedDocument:
        import pdfplumber

        try:
            pdf = pdfplumber.open(io.BytesIO(payload))
        except Exception as exc:
            raise IngestionValidationError("MALFORMED_PDF", "Unable to open PDF stream safely") from exc

        with pdf:
            if len(pdf.pages) == 0:
                raise IngestionValidationError("MALFORMED_PDF", "PDF has zero pages")
            if len(pdf.pages) > config.pdf_max_pages:
                raise IngestionValidationError("PDF_PAGE_LIMIT", "PDF exceeds maximum allowed pages")

            blocks: list[ParsedBlock] = []
            section_title = title_hint or "Page 1"
            section_ordinal = 1
            offset = 0
            total_chars = 0
            idx = 0

            for page_idx, page in enumerate(pdf.pages):
                page_num = page_idx + 1
                raw_page_text = (page.extract_text() or "").replace("\r\n", "\n")
                for para in re.split(r"\n{2,}|(?<=\n)(?=[A-Z0-9#\[])", raw_page_text):
                    text = para.strip()
                    if not text:
                        continue
                    total_chars += len(text)
                    if total_chars > config.max_extracted_chars:
                        raise IngestionValidationError("EXTRACTED_TEXT_LIMIT", "PDF extracted text exceeds limit")
                    idx, section_ordinal, section_title, offset, block = _build_pdf_block(
                        idx, section_ordinal, section_title, offset, page_num, text
                    )
                    blocks.append(block)

            if not blocks or total_chars == 0:
                raise IngestionValidationError(
                    "SCANNED_PDF_UNSUPPORTED",
                    "PDF contains no extractable text layer (scanned/image PDFs are unsupported)",
                )

            all_text = "\n".join(b.text for b in blocks)
            return ParsedDocument(
                title=title_hint,
                file_format="pdf",
                blocks=tuple(blocks),
                raw_text_sha256=_sha256_text(all_text),
                parser_name="PdfplumberPDFParser",
                parser_version=str(getattr(pdfplumber, "__version__", "0.11.9")),
                page_count=len(pdf.pages),
            )


def _build_pdf_block(
    idx: int,
    section_ordinal: int,
    section_title: str,
    offset: int,
    page_num: int,
    text: str,
) -> tuple[int, int, str, int, ParsedBlock]:
    hint, clean = _extract_untrusted_hint(text)
    lines = clean.splitlines()
    if len(lines) == 1 and len(clean) <= 84 and (clean.isupper() or re.match(r"^\d+(\.\d+)*\s+\S+", clean)):
        if idx > 0:
            section_ordinal += 1
        section_title = clean
        btype = "heading"
        h_level = 1
    else:
        btype = "paragraph"
        h_level = None

    start = offset
    end = start + len(text)
    new_offset = end + 1
    new_idx = idx + 1
    return (
        new_idx,
        section_ordinal,
        section_title,
        new_offset,
        ParsedBlock(
            block_id=f"blk_{new_idx:04d}",
            block_type=btype,
            text=clean or text,
            section_title=section_title,
            section_ordinal=section_ordinal,
            heading_level=h_level,
            offset_start=start,
            offset_end=end,
            page_number=page_num,
            untrusted_label_hint=hint,
        ),
    )


class DOCXParser(DocumentParser):
    format_name = "docx"
    parser_name = "PythonDocxParser"
    parser_version = getattr(docx, "__version__", "1.2.0")

    def parse(self, payload: bytes, title_hint: str, config: UploadValidationConfig) -> ParsedDocument:
        try:
            document = docx.Document(io.BytesIO(payload))
        except Exception as exc:
            raise IngestionValidationError("MALFORMED_DOCX", "Failed to parse OOXML document") from exc

        blocks: list[ParsedBlock] = []
        section_title = title_hint or "Document"
        section_ordinal = 1
        doc_title = title_hint
        offset = 0
        total_chars = 0
        idx = 0

        for child in _iter_docx_body_items(document):
            if isinstance(child, Paragraph):
                text = child.text.strip()
                if not text:
                    continue
                total_chars += len(text)
                if total_chars > config.max_extracted_chars:
                    raise IngestionValidationError("EXTRACTED_TEXT_LIMIT", "DOCX extracted text exceeds limit")

                style_name = (child.style.name or "") if child.style else ""
                heading_match = re.match(r"Heading\s*(\d+)", style_name, re.IGNORECASE)
                start = offset
                end = start + len(text)
                offset = end + 1
                if heading_match:
                    level = int(heading_match.group(1))
                    if level == 1 and doc_title == title_hint:
                        doc_title = text
                    if blocks:
                        section_ordinal += 1
                    section_title = text
                    idx += 1
                    blocks.append(
                        ParsedBlock(
                            block_id=f"blk_{idx:04d}",
                            block_type="heading",
                            text=text,
                            section_title=section_title,
                            section_ordinal=section_ordinal,
                            heading_level=level,
                            offset_start=start,
                            offset_end=end,
                        )
                    )
                else:
                    hint, clean = _extract_untrusted_hint(text)
                    btype = "list" if "list" in style_name.lower() else "paragraph"
                    idx += 1
                    blocks.append(
                        ParsedBlock(
                            block_id=f"blk_{idx:04d}",
                            block_type=btype,
                            text=clean or text,
                            section_title=section_title,
                            section_ordinal=section_ordinal,
                            heading_level=None,
                            offset_start=start,
                            offset_end=end,
                            untrusted_label_hint=hint,
                        )
                    )
            elif isinstance(child, Table):
                row_texts = []
                for row in child.rows:
                    cells = [c.text.strip().replace("\n", " ") for c in row.cells]
                    if any(cells):
                        row_texts.append(" | ".join(cells))
                table_text = "\n".join(row_texts).strip()
                if not table_text:
                    continue
                total_chars += len(table_text)
                if total_chars > config.max_extracted_chars:
                    raise IngestionValidationError("EXTRACTED_TEXT_LIMIT", "DOCX table text exceeds limit")
                hint, clean = _extract_untrusted_hint(table_text)
                start = offset
                end = start + len(table_text)
                offset = end + 1
                idx += 1
                blocks.append(
                    ParsedBlock(
                        block_id=f"blk_{idx:04d}",
                        block_type="table",
                        text=clean or table_text,
                        section_title=section_title,
                        section_ordinal=section_ordinal,
                        heading_level=None,
                        offset_start=start,
                        offset_end=end,
                        untrusted_label_hint=hint,
                    )
                )

        if not blocks:
            raise IngestionValidationError("EMPTY_EXTRACTED_TEXT", "DOCX contains no extractable text")

        all_text = "\n".join(b.text for b in blocks)
        return ParsedDocument(
            title=doc_title,
            file_format="docx",
            blocks=tuple(blocks),
            raw_text_sha256=_sha256_text(all_text),
            parser_name=self.parser_name,
            parser_version=self.parser_version,
        )


def _iter_docx_body_items(document: docx.document.Document) -> Iterable[Paragraph | Table]:
    body = document.element.body
    for child in body.iterchildren():
        if isinstance(child, CT_P):
            yield Paragraph(child, document)
        elif isinstance(child, CT_Tbl):
            yield Table(child, document)


class HTMLParser(DocumentParser):
    """BeautifulSoup HTML extractor that strips active tags and never fetches remote URLs."""

    format_name = "html"
    parser_name = "BeautifulSoupHTMLParser"
    parser_version = "4.12.3"

    def parse(self, payload: bytes, title_hint: str, config: UploadValidationConfig) -> ParsedDocument:
        raw = payload.decode("utf-8")
        if len(raw) > config.max_extracted_chars:
            raise IngestionValidationError("EXTRACTED_TEXT_LIMIT", "HTML payload exceeds character limit")

        soup = BeautifulSoup(raw, "html.parser")
        for tag_name in ("script", "style", "iframe", "object", "embed", "noscript", "svg"):
            for node in soup.find_all(tag_name):
                node.decompose()
        for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
            comment.extract()
        for tag in soup.find_all(True):
            for attr in list(tag.attrs):
                if attr.lower().startswith("on"):
                    del tag.attrs[attr]

        doc_title = title_hint
        if soup.title and soup.title.string and soup.title.string.strip():
            doc_title = soup.title.string.strip()

        blocks: list[ParsedBlock] = []
        section_title = doc_title or "Body"
        section_ordinal = 1
        offset = 0
        total_chars = 0
        idx = 0

        body = soup.body or soup
        for elem in body.find_all(["h1", "h2", "h3", "h4", "h5", "h6", "p", "ul", "ol", "table"], recursive=True):
            # Avoid double-counting nested lists/paragraphs inside tables.
            if elem.name == "p" and elem.find_parent(["table", "ul", "ol"]) is not None:
                continue
            if elem.name in {"ul", "ol"} and elem.find_parent(["ul", "ol", "table"]) is not None:
                continue

            if elem.name == "table":
                rows = []
                for tr in elem.find_all("tr"):
                    cells = [td.get_text(" ", strip=True) for td in tr.find_all(["th", "td"])]
                    if any(cells):
                        rows.append(" | ".join(cells))
                text = "\n".join(rows).strip()
                btype = "table"
                h_level = None
            elif elem.name in {"ul", "ol"}:
                items = [f"- {li.get_text(' ', strip=True)}" for li in elem.find_all("li", recursive=False)]
                text = "\n".join(i for i in items if i != "- ").strip()
                btype = "list"
                h_level = None
            elif elem.name.startswith("h"):
                text = elem.get_text(" ", strip=True)
                btype = "heading"
                h_level = int(elem.name[1])
            else:
                text = elem.get_text(" ", strip=True)
                btype = "paragraph"
                h_level = None

            if not text:
                continue
            total_chars += len(text)
            if total_chars > config.max_extracted_chars:
                raise IngestionValidationError("EXTRACTED_TEXT_LIMIT", "HTML extracted text exceeds limit")

            start = offset
            end = start + len(text)
            offset = end + 1

            if btype == "heading":
                if blocks:
                    section_ordinal += 1
                section_title = text
                idx += 1
                blocks.append(
                    ParsedBlock(
                        block_id=f"blk_{idx:04d}",
                        block_type="heading",
                        text=text,
                        section_title=section_title,
                        section_ordinal=section_ordinal,
                        heading_level=h_level,
                        offset_start=start,
                        offset_end=end,
                    )
                )
            else:
                hint, clean = _extract_untrusted_hint(text)
                idx += 1
                blocks.append(
                    ParsedBlock(
                        block_id=f"blk_{idx:04d}",
                        block_type=btype,
                        text=clean or text,
                        section_title=section_title,
                        section_ordinal=section_ordinal,
                        heading_level=None,
                        offset_start=start,
                        offset_end=end,
                        untrusted_label_hint=hint,
                    )
                )

        if not blocks:
            raise IngestionValidationError("EMPTY_EXTRACTED_TEXT", "HTML produced no extractable content")

        all_text = "\n".join(b.text for b in blocks)
        return ParsedDocument(
            title=doc_title,
            file_format="html",
            blocks=tuple(blocks),
            raw_text_sha256=_sha256_text(all_text),
            parser_name=self.parser_name,
            parser_version=self.parser_version,
        )


PARSERS_BY_EXTENSION: dict[str, DocumentParser] = {
    ".txt": TextParser(),
    ".md": MarkdownParser(),
    ".pdf": PDFParser(),
    ".docx": DOCXParser(),
    ".html": HTMLParser(),
    ".htm": HTMLParser(),
}


def parse_document(file_extension: str, payload: bytes, title_hint: str, config: UploadValidationConfig | None = None) -> ParsedDocument:
    ext = file_extension.lower()
    parser = PARSERS_BY_EXTENSION.get(ext)
    if parser is None:
        raise IngestionValidationError("UNSUPPORTED_FILE_EXTENSION", f"No parser registered for {ext}")
    return parser.parse(payload, title_hint=title_hint, config=config or UploadValidationConfig())
