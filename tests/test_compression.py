import tempfile
import os
import queue
import json
import unittest
import sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
import fitz
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pdf_compression import compress_pdf, parse_pages, snapshot, render_hash
from app_v6 import PIIScrubberV6

class CompressionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.source = self.root/'source.pdf'
        self.dest = self.root/'compressed.pdf'
        # Entirely fictional, synthetic text with a searchable invisible layer.
        self.phrase = "SYNTHETIC TEST RECORD"
        with fitz.open() as doc:
            p = doc.new_page(width=612, height=792)
            image = Image.new('1',(1700,2200),1)
            draw = ImageDraw.Draw(image)
            # Pillow default scalable font works on both Linux and Windows.
            font = ImageFont.load_default(size=60)
            for y in range(260, 1560, 150):
                draw.text((180,y), self.phrase, font=font, fill=0)
            # Hard-edged glyphs, no grayscale. Deliberately store uncompressed RGB
            # to demonstrate exact 1-bit downsample path on a large scan.
            pix = fitz.Pixmap(fitz.csRGB,1700,2200,image.convert('RGB').tobytes(),False)
            xref = p.insert_image(p.rect, pixmap=pix)
            doc.xref_set_key(xref, "ColorSpace", "/DeviceRGB")
            p.insert_text((65,105), self.phrase, fontsize=20, render_mode=3)
            p = doc.new_page(width=612,height=792)
            p.insert_text((50,50),"Protected diagnostic chart with color")
            p.draw_rect(fitz.Rect(50,70,250,200),fill=(1,0.2,0.3))
            p.insert_text((55,85),"Small print 123.45",fontsize=6)
            doc.set_page_labels([{"startpage":0,"prefix":"EX-","style":"D","firstpagenum":1}])
            doc.save(self.source)
    def tearDown(self): self.tmp.cleanup()
    def test_lossless(self):
        r=compress_pdf(self.source,self.dest)
        self.assertTrue(r['fidelity_checks_passed'])
        self.assertLessEqual(self.dest.stat().st_size,self.source.stat().st_size)
        with fitz.open(self.source) as a, fitz.open(self.dest) as b:
            self.assertEqual([snapshot(p) for p in a],[snapshot(p) for p in b])
            self.assertEqual([render_hash(p) for p in a],[render_hash(p) for p in b])
    def test_standard(self):
        tessdata=Path(os.environ.get('PII_TEST_TESSDATA','/usr/share/tesseract-ocr/5/tessdata'))
        if not (tessdata/'eng.traineddata').exists():
            self.skipTest('local OCR data unavailable')
        r=compress_pdf(self.source,self.dest,profile='standard',reviewed_pages='1-2',tessdata=tessdata)
        print('STANDARD REPORT',r)
        self.assertEqual(r['resampled_pages'],[1])
        with fitz.open(self.source) as a, fitz.open(self.dest) as b:
            self.assertEqual([snapshot(p) for p in a],[snapshot(p) for p in b])
            self.assertEqual(render_hash(a[1]),render_hash(b[1]))
            info=b[0].get_image_info()[0]
            self.assertEqual(info['width'],910)
            self.assertEqual(info['bpc'],1)
            self.assertEqual(b[0].get_text().strip(),self.phrase)
    def test_missing_ocr_skips_downsampling(self):
        r=compress_pdf(self.source,self.dest,profile='standard',reviewed_pages='1',tessdata=None)
        self.assertEqual(r['resampled_pages'],[])
    def test_no_overwrite_and_invalid_range(self):
        original=self.source.read_bytes()
        with self.assertRaises(ValueError): compress_pdf(self.source,self.source)
        with self.assertRaises(ValueError): compress_pdf(self.source,self.dest,profile='standard',reviewed_pages='3')
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.source.read_bytes(),original)
    def test_combined_scrub_verify_compress(self):
        import app
        input_pdf=self.root/'pii.pdf'
        with fitz.open() as d:
            p=d.new_page()
            p.insert_text((40,60),"FICTIONALPERSON")
            p.insert_text((40,100),"Medical evidence 2025-01-02")
            rect=tuple(p.search_for("FICTIONALPERSON")[0])
            d.set_metadata({"author":"FICTIONALPERSON"})
            d.save(input_pdf)
        worker=object.__new__(PIIScrubberV6)
        worker.input_path=str(input_pdf)
        worker.findings=[app.Finding(1,"Claimant Surname","FICTIONALPERSON",rect,"native")]
        worker.identity={"surname":"FICTIONALPERSON"}
        worker.ocr_pages=set()
        worker.ocr_review_pages=set()
        worker.q=queue.Queue()
        worker._compression_settings=("lossless","")
        worker._export_worker(str(self.dest))
        self.assertTrue(self.dest.is_file(), list(worker.q.queue))
        audit=json.loads(self.dest.with_suffix(".audit.json").read_text())
        self.assertTrue(audit["verification_passed"])
        self.assertTrue(audit["compression"]["fidelity_checks_passed"])
        with fitz.open(self.dest) as d:
            self.assertNotIn("FICTIONALPERSON",d[0].get_text())
            self.assertIn("Medical evidence",d[0].get_text())
        self.assertNotIn(b"FICTIONALPERSON",self.dest.read_bytes())

    def test_parser(self):
        self.assertEqual(parse_pages('1-3, 5',6),{1,2,3,5})
    def test_prior_redaction_remains_removed(self):
        redacted=self.root/'scrubbed.pdf'
        with fitz.open() as d:
            p=d.new_page()
            p.insert_text((50,50),"FICTIONAL IDENTITY")
            p.insert_text((50,100),"Evidence preserved")
            p.add_redact_annot(p.search_for('FICTIONAL IDENTITY')[0], fill=(0,0,0))
            p.apply_redactions()
            PIIScrubberV6._sanitize_document(d)
            d.save(redacted,garbage=4,deflate=True,clean=True)
        compress_pdf(redacted,self.dest)
        with fitz.open(self.dest) as d:
            self.assertNotIn('FICTIONAL',d[0].get_text())
            self.assertIn('Evidence preserved',d[0].get_text())
            self.assertFalse(any(d.metadata.get(k) for k in ('author','title','creator','producer')))
            self.assertNotIn(b'FICTIONAL',self.dest.read_bytes())

if __name__=='__main__': unittest.main()
