from weasyprint import HTML

def html_to_pdf_bytes(html_bytes: bytes, base_url: str | None = None) -> bytes:
	# WeasyPrint can render from string with base_url for relative assets
	return HTML(string=html_bytes.decode('utf-8', errors='ignore'), base_url=base_url).write_pdf()
