# build_pdf.py
# Turns paper.html into a PDF using Microsoft Edge (already installed on Windows).
# Run from the project root:
#   secure_voice\.venv\Scripts\python paper\build_pdf.py

import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HTML = os.path.join(HERE, "paper.html")
PDF = os.path.join(HERE, "CS401_Secure_Voice_Paper.pdf")

EDGE_PATHS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]
edge = next((p for p in EDGE_PATHS if os.path.exists(p)), None)
if edge is None:
    raise SystemExit("Microsoft Edge was not found.")

# A separate, temporary browser profile so it does not touch your normal Edge
profile = tempfile.mkdtemp(prefix="edge_pdf_")
subprocess.run([edge, "--headless=new", "--disable-gpu", "--no-first-run",
                "--user-data-dir=" + profile,
                "--no-pdf-header-footer", "--print-to-pdf-no-header",
                "--print-to-pdf=" + PDF,
                "file:///" + HTML.replace("\\", "/")],
               check=True, timeout=120)
print("Saved", PDF)
