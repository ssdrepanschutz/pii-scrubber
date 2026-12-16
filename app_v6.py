"""PII Scrubber V6 candidate: original V5 scanner plus local PDF compression."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from pathlib import Path
from collections import defaultdict
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

import fitz
import app_v402
import app
from pdf_compression import compress_pdf

APP_VERSION = "6.0.1"
app.APP_VERSION = app_v402.APP_VERSION = APP_VERSION


class PIIScrubberV6(app.PIIScrubberApp):
    def _build(self):
        super()._build()
        # Capture the already-packed status frame before constructing the new frame.
        status_frame = self.pack_slaves()[-1]
        frame = ttk.LabelFrame(self, text="Local PDF compression", padding=8)
        frame.pack(fill="x", padx=10, pady=(0, 8), before=status_frame)
        self.compress_profile = tk.StringVar(value="lossless")
        self.reviewed_pages = tk.StringVar()
        ttk.Radiobutton(frame, text="Lossless (all pages)", value="lossless", variable=self.compress_profile).grid(row=0, column=0, sticky="w")
        ttk.Radiobutton(frame, text="107 DPI (reviewed printed bitonal scans only)", value="standard", variable=self.compress_profile).grid(row=0, column=1, sticky="w", padx=10)
        ttk.Label(frame, text="Reviewed physical pages:").grid(row=1, column=0, sticky="w")
        ttk.Entry(frame, textvariable=self.reviewed_pages, width=30).grid(row=1, column=1, sticky="w", padx=10)
        ttk.Button(frame, text="Compress already-scrubbed PDF", command=self.compress_existing).grid(row=0, column=2, rowspan=2, padx=8)
        ttk.Label(frame, text="Leave diagnostic images, handwriting, fine print and graphs out of reviewed ranges. All other pages retain original resolution.").grid(row=2, column=0, columnspan=3, sticky="w")

    def _tessdata(self):
        for parent in (self._app_root(), Path(getattr(app.sys, "_MEIPASS", self._app_root()))):
            for p in (parent / "Tesseract-OCR" / "tessdata", parent / "tessdata"):
                if (p / "eng.traineddata").is_file():
                    return p
        for p in (Path("/usr/share/tesseract-ocr/5/tessdata"), Path(os.environ.get("TESSDATA_PREFIX", "."))):
            if (p / "eng.traineddata").is_file():
                return p
        return None

    def _settings(self):
        profile, ranges = self.compress_profile.get(), self.reviewed_pages.get()
        if profile == "standard" and not ranges.strip():
            raise ValueError("Enter reviewed printed-text page numbers first.")
        return profile, ranges

    def open_pdf(self):
        if not self.operation_active:
            super().open_pdf()
            self.ocr_review_pages = set()

    def scan(self):
        if not self.operation_active:
            self.ocr_review_pages = set()
            super().scan()

    def export(self):
        if self.operation_active:
            return
        # Prevent worker reading Tk widgets on the background thread.
        try:
            self._compression_settings = self._settings()
        except ValueError as exc:
            messagebox.showerror("Compression", str(exc))
            return
        super().export()

    def _compression(self, source, destination, settings):
        profile, ranges = settings
        return compress_pdf(source, destination, profile=profile, reviewed_pages=ranges,
                            tessdata=self._tessdata(),
                            progress=lambda stage, n, total: self.q.put(("progress", stage, n, total, 55, 90)))

    def _export_worker(self, output_path):
        # Keep V5 redaction and sanitization calls and verification. The staged
        # scrubbed copy is never exposed as a completed export before validation.
        try:
            with tempfile.TemporaryDirectory(prefix=".pii-scrub-", dir=Path(output_path).parent) as td:
                scrubbed = Path(td, "scrubbed.pdf")
                compressed = Path(td, "compressed.pdf")
                by_page = defaultdict(list)
                for finding in self.findings:
                    by_page[finding.page].append(finding)
                with fitz.open(self.input_path) as doc:
                    for n, page_number in enumerate(sorted(by_page), 1):
                        page = doc.load_page(page_number - 1)
                        for finding in by_page[page_number]:
                            page.add_redact_annot(fitz.Rect(*finding.rect), fill=(0, 0, 0))
                        page.apply_redactions()
                        self.q.put(("progress", "Redacting", n, max(1, len(by_page)), 0, 55))
                    self._sanitize_document(doc)
                    doc.save(scrubbed, garbage=4, deflate=True, clean=True)
                baseline = self._verify_output(str(scrubbed))
                compression = self._compression(scrubbed, compressed, self._compression_settings)
                audit = self._verify_output(str(compressed))
                # Never let compression hide or reverse an earlier verification failure.
                if not baseline["verification_passed"]:
                    audit["verification_passed"] = False
                    for key in ("failure_categories", "pages_requiring_review"):
                        audit[key] = sorted(set(audit.get(key, [])) | set(baseline.get(key, [])))
                audit["compression"] = compression
                audit_path = str(Path(output_path).with_suffix(".audit.json"))
                staged_audit = Path(td, "audit.json")
                staged_audit.write_text(json.dumps(audit, indent=2), encoding="utf-8")
                os.replace(compressed, output_path)
                os.replace(staged_audit, audit_path)
                self.q.put(("export_done", output_path, audit_path, audit))
        except Exception as exc:
            self.q.put(("error", f"Export failed: {type(exc).__name__}: {exc}"))

    def compress_existing(self):
        if self.operation_active:
            return
        try:
            settings = self._settings()
        except ValueError as exc:
            messagebox.showerror("Compression", str(exc))
            return
        source = filedialog.askopenfilename(filetypes=[("PDF files", "*.pdf")], title="Choose already-scrubbed PDF")
        if not source:
            return
        if not messagebox.askyesno("Already-scrubbed PDF", "Compression does not remove or verify PII. Confirm this PDF has already been scrubbed and reviewed."):
            return
        dest = filedialog.asksaveasfilename(defaultextension=".pdf", initialfile=Path(source).stem + "-Compressed.pdf", filetypes=[("PDF files", "*.pdf")])
        if not dest:
            return
        self._start_operation("Compressing locally...")
        threading.Thread(target=self._existing_worker, args=(source, dest, settings), daemon=True).start()

    def _existing_worker(self, source, dest, settings):
        try:
            audit = self._compression(source, dest, settings)
            # Do not use the scrub-verification PASS label for compression-only.
            self.q.put(("compression_done", dest, audit))
        except Exception as exc:
            self.q.put(("error", f"Compression failed: {type(exc).__name__}: {exc}"))

    def _poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                kind = msg[0]
                if kind == "progress":
                    _, stage, current, total, start_pct, end_pct = msg
                    total = max(1, total)
                    pct = start_pct + (max(0, min(current, total)) / total) * (end_pct - start_pct)
                    self.progress["value"] = pct
                    self.progress_var.set(f"{pct:5.1f}%")
                    self.status_var.set(f"{stage}: {current}/{total}")
                elif kind == "identity":
                    self.identity = msg[1]
                    parts = []
                    if self.identity.get("surname"):
                        parts.append("claimant surname identified")
                    if self.identity.get("ssn"):
                        parts.append("SSN identified")
                    if self.identity.get("dob"):
                        parts.append("DOB identified")
                    if self.identity.get("address"):
                        parts.append("home address identified")
                    self.status_var.set("; ".join(parts) or "Identity discovery complete")
                elif kind == "scan_done":
                    _, self.findings, self.identity = msg
                    self._finish_operation()
                    self.progress["value"] = 100
                    self.progress_var.set("100%")
                    self._refresh_tree()
                    counts = app.Counter(f.category for f in self.findings)
                    self.status_var.set(
                        f"Scan complete: {len(self.findings)} exact targets. "
                        f"Surname {counts.get('Claimant Surname', 0)}, first name {counts.get('Claimant First Name', 0)}, "
                        f"SSN {counts.get('SSN', 0)}, DOB {counts.get('DOB', 0)}, address {counts.get('Claimant Address', 0)}."
                    )
                elif kind == "compression_done":
                    _, path, report = msg
                    self._finish_operation()
                    self.progress["value"] = 100
                    self.progress_var.set("100%")
                    self.status_var.set("Compression complete; PII verification not performed.")
                    messagebox.showinfo("Compression complete", self._size_summary(report) + "\nPII removal not verified by compression.\n" + path)
                elif kind == "export_done":
                    _, path, audit_path, audit = msg
                    self._finish_operation()
                    self.progress["value"] = 100
                    self.progress_var.set("100%")
                    summary = self._size_summary(audit["compression"])
                    if audit["verification_passed"]:
                        self.status_var.set("Verified export complete.")
                        messagebox.showinfo("Scrubbing complete", "Claimant PII verification: PASSED\n" + summary + "\nPDF: " + path + "\nAudit: " + audit_path)
                    else:
                        self.status_var.set("Export created; verification requires review.")
                        messagebox.showwarning("Review required", "PII verification did NOT pass. Do not treat output as verified.\n" + summary + "\nReview pages: " + str(audit["pages_requiring_review"]) + "\nCategories: " + str(audit["failure_categories"]) + "\nPDF: " + path + "\nAudit: " + audit_path)
                elif kind == "error":
                    self._finish_operation()
                    self.status_var.set(msg[1])
                    messagebox.showerror("PII Scrubber", msg[1])
        except app.queue.Empty:
            pass
        self.after(100, self._poll)

    @staticmethod
    def _size_summary(report):
        return (f"Before: {report['source_bytes']/1e6:.2f} MB\n"
                f"After: {report['output_bytes']/1e6:.2f} MB\n"
                f"Reduction: {report['reduction_percent']}%\n"
                f"Pages: {report['pages']}; 107 DPI resampled: {len(report['resampled_pages'])}\n"
                "Page/text fidelity checks passed. Review resampled pages visually.")


def _launch_smoke_test(marker):
    """Exercise the real Tk window initialization, even when frozen for Windows."""
    root = PIIScrubberV6()
    try:
        root.update_idletasks()
        root.update()
        panels = [w for w in root.pack_slaves()
                  if isinstance(w, ttk.LabelFrame) and w.cget("text") == "Local PDF compression"]
        if len(panels) != 1 or not panels[0].winfo_ismapped():
            raise RuntimeError("Compression panel did not render in the window")
        if root._settings() != ("lossless", ""):
            raise RuntimeError("Default compression settings are incorrect")
        Path(marker).write_text(APP_VERSION + " GUI launch passed", encoding="utf-8")
    finally:
        root.destroy()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--smoke-test":
        _launch_smoke_test(sys.argv[2])
    else:
        PIIScrubberV6().mainloop()
