from typing import Optional, Union


def _strip_known_suffixes(value: str) -> str:
    result = value
    while True:
        lower = result.lower()
        suffix = next(
            (candidate for candidate in (".conf", ".txt", ".text") if lower.endswith(candidate)),
            None,
        )
        if suffix is None:
            return result
        result = result[: -len(suffix)]


def _is_separator(value: str) -> bool:
    return value in ("-", "_")


def _trim_base(value: str) -> str:
    return value[:15].rstrip("-_")


def _clean_base(value: str) -> str:
    stripped = _strip_known_suffixes(value)
    out = []
    for char in stripped:
        if char.isascii() and char.isalnum():
            out.append(char)
        elif _is_separator(char):
            if out and not _is_separator(out[-1]):
                out.append(char)
        elif out and not _is_separator(out[-1]):
            out.append("-")
    return _trim_base("".join(out))


def sanitize_wireguard_filename(
    name: Optional[str],
    fallback_id: Optional[Union[str, int]] = None,
) -> str:
    base = _clean_base("" if name is None else str(name))
    if not base:
        fallback = _clean_base("" if fallback_id is None else str(fallback_id))
        base = _trim_base("wg-" + fallback) if fallback else "mixgate-wg"
    return base + ".conf"
