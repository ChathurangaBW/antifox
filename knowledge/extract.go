package knowledge

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ErrExtractorIsolationUnavailable prevents running python-docx/pdfplumber as
// the controller. A filtered environment does not stop those children from
// reading controller files.
var ErrExtractorIsolationUnavailable = errors.New("binary document extraction requires a filesystem-isolated python; upload a text format or convert outside the controller")

// ExtractText returns the plain text of an uploaded document. Text formats are
// read raw. .docx/.pdf extraction used to spawn python; that path is fail-closed
// until a verified process boundary exists.
func ExtractText(path string, raw []byte) (string, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".md", ".markdown", ".txt", ".text", ".csv", ".json", ".log", ".yaml", ".yml", ".htm", ".html", "":
		return string(raw), nil
	case ".docx":
		return pythonExtract(path, docxPy, "docx", raw)
	case ".pdf":
		return pythonExtract(path, pdfPy, "pdfplumber", raw)
	default:
		return "", fmt.Errorf("Type of document not supported (support) .md/.txt/.csv/.json/.docx/.pdf)")
	}
}

const docxPy = `import sys
from docx import Document
d = Document(sys.argv[1])
parts = [p.text for p in d.paragraphs]
for t in d.tables:
    for r in t.rows:
        parts.append(" | ".join(c.text for c in r.cells))
print("\n".join(parts))
`

const pdfPy = `import sys
text = ""
try:
    import pdfplumber
    with pdfplumber.open(sys.argv[1]) as pdf:
        text = "\n".join((pg.extract_text() or "") for pg in pdf.pages)
except Exception:
    try:
        from pypdf import PdfReader
    except Exception:
        from PyPDF2 import PdfReader
    r = PdfReader(sys.argv[1])
    text = "\n".join((pg.extract_text() or "") for pg in r.pages)
print(text)
`

func pythonExtract(path, script, requireMod string, raw []byte) (string, error) {
	_ = path
	_ = script
	_ = requireMod
	_ = raw
	// Do not write a temp file or start python. A same-UID interpreter can
	// read controller secrets even with a filtered environment.
	return "", ErrExtractorIsolationUnavailable
}
