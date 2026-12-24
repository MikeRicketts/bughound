"""The end of a target app's log, with this round's planted values removed."""
from urllib.parse import quote

LIMIT = 16 * 1024
# Longer than any planted value, so a value cut in half at the start of the kept
# text always falls inside the part that is thrown away.
MARGIN = 1024
REDACTED = "[redacted]"


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            raise ValueError("BAD_LOG")
        data.extend(chunk)
    return bytes(data)


def redact(text, values):
    forms = {form for value in values if value for form in (value, quote(value, safe=""))}
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, REDACTED)
    return text


def tail(stream, values=(), limit=LIMIT):
    """Read Docker's framed log stream and return (text, truncated).

    Memory stays small however large the log or a single line is.
    """
    keep = limit + MARGIN
    kept = bytearray()
    truncated = False
    while True:
        first = stream.read(1)
        if not first:
            break
        header = first + read_exact(stream, 7)
        if header[0] not in (0, 1, 2) or header[1:4] != b"\0\0\0":
            raise ValueError("BAD_LOG")
        remaining = int.from_bytes(header[4:8], "big")
        while remaining:
            chunk = read_exact(stream, min(remaining, 65536))
            remaining -= len(chunk)
            kept.extend(chunk)
            if len(kept) > keep * 2:
                del kept[:-keep]
                truncated = True
    if len(kept) > keep:
        del kept[:-keep]
        truncated = True
    text = redact(kept.decode("utf-8", "replace"), values)
    if truncated:
        text = text[MARGIN:]
    if len(text) > limit:
        text = text[-limit:]
        truncated = True
    return text, truncated
