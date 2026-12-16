"""Local PDF compression. Images are never flattened with the text layer."""
from __future__ import annotations

import hashlib
import os
import tempfile
import zlib
from pathlib import Path
from collections import Counter
import fitz
from PIL import Image


def parse_pages(value, count):
    """One-based physical page numbers; only explicitly reviewed pages."""
    result = set()
    for part in value.split(","):
        if not part.strip():
            continue
        fields = part.strip().split("-")
        if len(fields) not in (1, 2) or not all(p.strip().isdigit() for p in fields):
            raise ValueError("Enter physical page numbers or ranges, e.g. 1-20, 25.")
        start, end = int(fields[0]), int(fields[-1])
        if not 1 <= start <= end <= count:
            raise ValueError("Page range outside this PDF.")
        result.update(range(start, end + 1))
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(page):
    # Preserve text verbatim, positions, pagination and page geometry.
    words = [(tuple(round(v, 3) for v in w[:4]), *w[4:]) for w in page.get_text("words")]
    return (page.get_label(), page.rotation, tuple(page.mediabox), tuple(page.cropbox),
            tuple(page.rect), digest(page.get_text("text").encode("utf-8")),
            digest(repr(words).encode("utf-8")))


def render_hash(page):
    pix = page.get_pixmap(matrix=fitz.Matrix(1, 1), alpha=False)
    return digest(pix.samples)


def _ocr(image, tessdata):
    # Compare actual visible image text, not just pre-existing hidden OCR.
    # Never store OCR text in logs or audits.
    if not tessdata or not Path(tessdata, "eng.traineddata").is_file():
        raise ValueError("Local English OCR data unavailable")
    import io
    buffer = io.BytesIO()
    image.convert("RGB").save(buffer, format="PNG")
    pix = fitz.Pixmap(buffer.getvalue())
    with fitz.open("pdf", pix.pdfocr_tobytes(language="eng", tessdata=str(tessdata))) as doc:
        return " ".join(doc[0].get_text().split())


def _eligible_image(doc, page, info, occurrences):
    xref = info.get("xref", 0)
    if not xref or occurrences[xref] != 1:
        return None
    if page.rotation or page.first_annot or page.first_widget or page.get_links():
        return None
    box = fitz.Rect(info["bbox"])
    if abs(box.get_area() - page.rect.get_area()) > page.rect.get_area() * .015:
        return None
    if any(abs(a-b) > 4 for a, b in zip(box, page.rect)):
        return None
    # Restrict to axis-aligned full-page scans without image masks or custom decode.
    a,b,c,d,e,f = info["transform"]
    if abs(b) > .01 or abs(c) > .01 or a <= 0 or d <= 0:
        return None
    for key in ("SMask", "Mask", "ImageMask", "Decode", "Alternates", "OC", "Metadata"):
        if doc.xref_get_key(xref, key)[0] != "null":
            return None
    cs = doc.xref_get_key(xref, "ColorSpace")[1]
    if cs not in ("/DeviceGray", "/DeviceRGB"):
        return None
    return xref, box


def _replace_bitonal(doc, xref, image):
    # A new, tightly defined monochrome image stream; no old source data retained.
    data = image.convert("1").tobytes()
    doc.update_object(xref, f"<< /Type /XObject /Subtype /Image /Width {image.width} /Height {image.height} /ColorSpace /DeviceGray /BitsPerComponent 1 >>")
    doc.update_stream(xref, data, compress=True)


def _strict_bitonal(pix):
    if pix.alpha or pix.n not in (1, 3):
        return None
    src = Image.frombytes("L" if pix.n == 1 else "RGB", (pix.width, pix.height), pix.samples)
    if src.mode == "RGB":
        # A colored pixel must not be converted to monochrome.
        from PIL import ImageChops
        r,g,b = src.split()
        if ImageChops.difference(r,g).getbbox() or ImageChops.difference(r,b).getbbox():
            return None
        src = r
    hist = src.histogram()
    if sum(hist[1:255]):
        return None
    return src.convert("1")


def compress_pdf(source, destination, *, profile="lossless", reviewed_pages="", tessdata=None, progress=lambda *_: None):
    """Compress a distinct PDF copy; validate before atomic publication.

    Standard mode is opt-in per reviewed scan page. Other pages are lossless.
    Compression does not certify de-identification of an arbitrary input.
    """
    if profile not in ("lossless", "standard"):
        raise ValueError("Unknown compression profile")
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve():
        raise ValueError("Original PDF cannot be overwritten.")
    if destination.exists() and os.path.samefile(source, destination):
        raise ValueError("Original PDF cannot be overwritten.")
    before_size = source.stat().st_size
    resized = []
    skipped = Counter()
    with tempfile.TemporaryDirectory(prefix=".pii-compress-", dir=destination.parent) as td:
        candidate = Path(td) / "candidate.pdf"
        with fitz.open(source) as doc:
            if not doc.is_pdf or doc.needs_pass or not doc.page_count:
                raise ValueError("A nonempty, unlocked PDF is required.")
            selected = parse_pages(reviewed_pages, doc.page_count) if profile == "standard" else set()
            if profile == "standard" and not selected:
                raise ValueError("Select reviewed ordinary printed-text pages for 107 DPI mode.")
            before = [snapshot(p) for p in doc]
            # Protected page render hashes detect any accidental visual change.
            before_visual = [render_hash(p) for p in doc]
            occurrences = Counter()
            if selected:
                for p in doc:
                    occurrences.update(i["xref"] for i in p.get_image_info(xrefs=True) if i.get("xref"))
            for index, page in enumerate(doc):
                progress("Compressing", index+1, doc.page_count)
                if index+1 not in selected:
                    continue
                images = page.get_image_info(xrefs=True)
                if len(images) != 1 or not page.get_text("text").strip():
                    skipped["not a single searchable scan"] += 1
                    continue
                eligible = _eligible_image(doc, page, images[0], occurrences)
                if not eligible:
                    skipped["protected page or complex image"] += 1
                    continue
                xref, box = eligible
                # Limit memory on unusual high-resolution inputs before decoding.
                if images[0]["width"] * images[0]["height"] > 40_000_000:
                    skipped["oversized image"] += 1
                    continue
                pix = fitz.Pixmap(doc, xref)
                image = _strict_bitonal(pix)
                if image is None:
                    skipped["grayscale or color detail preserved"] += 1
                    continue
                size = (min(image.width, round(box.width/72*107)), min(image.height, round(box.height/72*107)))
                if size == image.size:
                    skipped["already at or below target DPI"] += 1
                    continue
                smaller = image.convert("L").resize(size, Image.Resampling.LANCZOS).point(lambda v: 255 if v >= 128 else 0, mode="1")
                try:
                    original_text, reduced_text = _ocr(image, tessdata), _ocr(smaller, tessdata)
                except Exception:
                    skipped["local OCR comparison unavailable"] += 1
                    continue
                if not original_text or original_text != reduced_text:
                    skipped["visible text OCR mismatch"] += 1
                    continue
                # Avoid a larger replacement where source was already efficiently encoded.
                if len(zlib.compress(smaller.tobytes())) >= len(doc.xref_stream_raw(xref)):
                    skipped["no image stream saving"] += 1
                    continue
                _replace_bitonal(doc, xref, smaller)
                resized.append(index+1)
            # Non-incremental rewrite eliminates unused former image/object streams.
            doc.save(candidate, garbage=4, deflate=True, deflate_images=True,
                     deflate_fonts=True, use_objstms=1, compression_effort=100)
        with fitz.open(candidate) as out:
            if out.page_count != len(before):
                raise ValueError("Page count changed.")
            for i, page in enumerate(out):
                progress("Checking fidelity", i+1, len(before))
                if snapshot(page) != before[i]:
                    raise ValueError(f"Text, position, label or page geometry changed on page {i+1}.")
                if i+1 not in resized and render_hash(page) != before_visual[i]:
                    raise ValueError(f"Protected page rendering changed on page {i+1}.")
        # Never deliver a larger candidate; retain exact source if no improvement.
        if candidate.stat().st_size >= before_size:
            import shutil
            shutil.copyfile(source, candidate)
            resized = []
        after_size = candidate.stat().st_size
        os.replace(candidate, destination)
    return {"compression_profile": profile, "source_bytes": before_size,
            "output_bytes": after_size, "reduction_percent": round(100*(1-after_size/before_size), 2),
            "pages": len(before), "resampled_pages": resized, "skipped_reasons": dict(skipped),
            "fidelity_checks_passed": True, "target_dpi": 107 if profile == "standard" else None,
            "visible_ocr_comparison": "exact normalized text match required for resampled images",
            "warning": "Compression is not proof of PII removal or clinical image equivalence."}
