"""Deterministic redaction for approved text and log messages."""

import logging
import re
import unicodedata
from collections.abc import Mapping


class PiiRedactionGuard:
    """Redact known names and structured identifiers before crossing a boundary."""

    _patterns = (
        (r"https?://[^\s<>]*(?:\?[^\s<>]*|/rest/[^\s<>]*)", "[URL]"),
        (r"[\w.+%-]+@[\w.-]+\.[^\W\d_]{2,}", "[EMAIL]"),
        (r"(?i)\bпаспорт(?:\s+(?:серия|номер))?[\s:№-]*\d{2}[ -]?\d{2}[ -]?\d{6}\b", "[PASSPORT]"),
        (r"(?i)\bСНИЛС[\s:№-]*\d{3}[ -]?\d{3}[ -]?\d{3}[ -]?\d{2}\b", "[SNILS]"),
        (r"(?i)\bИНН[\s:№-]*(?:\d[ -]?){9,11}\d\b", "[INN]"),
        (r"(?<!\w)\d{3}[- ]\d{3}[- ]\d{3}[ -]\d{2}(?!\w)", "[SNILS]"),
        (r"(?<!\w)\d{2}[ -]\d{2}[ -]\d{6}(?!\w)", "[PASSPORT]"),
        (r"(?<!\w)(?:\+7|8)[ -]?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{2}[ -]?\d{2}(?!\w)", "[PHONE]"),
        (r"(?<!\w)\+\d(?:[ ().-]*\d){7,14}(?!\w)", "[PHONE]"),
        (r"(?<!\w)(?:\d{10,12})(?!\w)", "[ID]"),
        (r"(?<!\w)[А-ЯЁ][а-яё]+\s+[А-ЯЁ][а-яё]+\s+[А-ЯЁ][а-яё]*(?:вич|вна)\b", "[NAME]"),
        (
            r"(?<!\w)(?:[А-ЯЁ][а-яё]+\s+[А-ЯЁ]\.\s*[А-ЯЁ]\."
            r"|[А-ЯЁ]\.\s*[А-ЯЁ]\.\s*[А-ЯЁ][а-яё]+)(?!\w)",
            "[NAME]",
        ),
    )

    def __init__(self, names: Mapping[str, str] | None = None) -> None:
        self._names: dict[str, str] = {}
        for name, alias in (names or {}).items():
            words = unicodedata.normalize("NFKC", name).split()
            if not words or not re.fullmatch(r"USER_[1-9][0-9]*", alias):
                raise ValueError("invalid name mapping")
            variants = [" ".join(words)]
            if len(words) == 3:
                surname, first, patronymic = words
                initials = f"{first[0]}. {patronymic[0]}."
                variants.extend(
                    (
                        f"{surname} {initials}",
                        f"{initials} {surname}",
                        f"{first} {patronymic} {surname}",
                        f"{surname} {first}",
                    )
                )
            for variant in variants:
                key = variant.casefold().replace("ё", "е")
                if self._names.setdefault(key, alias) != alias:
                    raise ValueError("ambiguous name mapping")

    def redact(self, text: str) -> str:
        """Clean identifiers while preserving known pseudonyms and surrounding text."""
        text = unicodedata.normalize("NFKC", text)
        text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]", "", text)
        for name in sorted(self._names, key=lambda name: (-len(name), name)):
            pattern = re.escape(name).replace(r"\ ", r"\s+").replace("е", "[её]")
            pattern = pattern.replace(r"\.\s+", r"\.\s*")
            text = re.sub(rf"(?<!\w){pattern}(?!\w)", self._names[name], text, flags=re.I)
        for pattern, replacement in self._patterns:
            text = re.sub(pattern, replacement, text)
        return text

    def log_filter(self) -> logging.Filter:
        """Return a handler filter that drops raw exception details."""
        return _RedactedLogFilter(self)


class _RedactedLogFilter(logging.Filter):
    def __init__(self, guard: PiiRedactionGuard) -> None:
        super().__init__()
        self.guard = guard

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.guard.redact(record.getMessage())
        record.args = ()
        record.exc_info = record.exc_text = record.stack_info = None
        return True
