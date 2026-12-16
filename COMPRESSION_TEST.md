# PII Scrubber V6 test edition

This test edition extends V5 without replacing the V5 application or its installer. It processes files locally.

- **Lossless**: all pages, no resampling; compress streams and remove unreachable objects in a non-incremental rewrite.
- **107 DPI**: select physical page numbers/ranges only after reviewing ordinary, printed, black-and-white scans. Scans must contain searchable text, have one unshared uncomplicated full-page image, and use exact black/white pixels. Higher-resolution color, grayscale, handwriting, graphs, diagrams, diagnostic images and fine print must be excluded. Exact normalized independent visible-image OCR must match before resampling; otherwise the image is preserved. Resampling is not mathematically lossless even though its image stream uses Flate compression.
- The output must retain all page labels, page geometry, rotation, exact extracted text and word positions. Protected pages must also render identically at 72 DPI. If the candidate is larger, the original scrubbed PDF is copied unchanged.
- A scrub-and-compress export uses the V5 redaction/sanitization and checks both the scrubbed baseline and final candidate using the existing verification logic. A failed baseline cannot be turned into a pass by compression. A compression-only export has no PII verification and must be used only after prior scrub/review.
- This is not a new general-purpose PII detector and does not guarantee medical image fidelity or perfect OCR. Review resampled pages visually, especially faint or tiny text and symbols. JBIG2 encoding is not enabled; no lossy JBIG2 substitution is used.
- Size reduction depends on input encoding. No target size is guaranteed.

Validation: `python -m unittest discover -s tests -v` (synthetic documents only). The standard-mode test requires local English Tesseract data; set `PII_TEST_TESSDATA` to its folder. Windows installer workflow builds a separate V6 Test installation and does not replace V5.
