from pathlib import Path
from typing import Optional
from weasyprint import HTML


def print_to_pdf_from_html_with_base(
    html_path: str,
    base_dir: str,
    output_path: Optional[str] = None
) -> bytes:
    """
    Конвертация HTML -> PDF через WeasyPrint.
    Работает полностью локально, без скачивания внешних ресурсов.

    Args:
        html_path: путь к HTML-файлу
        base_dir: директория, относительно которой подгружаются CSS/JS/img
        output_path: куда сохранять PDF (если None — PDF возвращается байтами)

    Returns:
        bytes: готовый PDF
    """

    html_path = Path(html_path).resolve()
    base_dir = Path(base_dir).resolve()

    if not html_path.exists():
        raise FileNotFoundError(f"HTML file not found: {html_path}")

    # Загружаем HTML, указав base_url — ключ для оффлайн режима
    html_obj = HTML(filename=str(html_path), base_url=str(base_dir))

    if output_path:
        output_path = Path(output_path).resolve()
        html_obj.write_pdf(str(output_path))

        with open(output_path, "rb") as f:
            return f.read()
    else:
        return html_obj.write_pdf()
