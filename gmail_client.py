"""Fetch recent messages and decode plain text for analysis."""

from __future__ import annotations

import base64
import re
from typing import Any

from googleapiclient.discovery import build

from auth import get_credentials


def _header_map(headers: list[dict[str, str]] | None) -> dict[str, str]:
    if not headers:
        return {}
    out: dict[str, str] = {}
    for h in headers:
        name = (h.get("name") or "").lower()
        if name:
            out[name] = h.get("value") or ""
    return out


def _collect_parts(part: dict[str, Any], plain: list[str], html: list[str]) -> None:
    mime = part.get("mimeType") or ""
    body = part.get("body") or {}
    data = body.get("data")
    if data and mime == "text/plain":
        try:
            plain.append(base64.urlsafe_b64decode(data + "===").decode("utf-8", errors="replace"))
        except Exception:
            pass
    elif data and mime == "text/html":
        try:
            raw = base64.urlsafe_b64decode(data + "===").decode("utf-8", errors="replace")
            html.append(raw)
        except Exception:
            pass
    for sub in part.get("parts") or []:
        _collect_parts(sub, plain, html)


def _strip_html_to_text(html: str) -> str:
    text = re.sub(r"(?is)<script[^>]*>.*?</script>", " ", html)
    text = re.sub(r"(?is)<style[^>]*>.*?</style>", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def decode_message_body(payload: dict[str, Any] | None) -> str:
    if not payload:
        return ""
    plain: list[str] = []
    html: list[str] = []
    _collect_parts(payload, plain, html)
    if plain:
        return "\n".join(plain)
    if html:
        return _strip_html_to_text("\n".join(html))
    body = (payload.get("body") or {}).get("data")
    if body:
        try:
            return base64.urlsafe_b64decode(body + "===").decode("utf-8", errors="replace")
        except Exception:
            pass
    return ""


def build_service():
    creds = get_credentials()
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def list_message_ids(
    service,
    query: str | None,
    max_results: int,
    *,
    label_ids: list[str] | None = None,
) -> list[str]:
    ids: list[str] = []
    page_token: str | None = None
    while len(ids) < max_results:
        batch = min(100, max_results - len(ids))
        kwargs: dict[str, Any] = {"userId": "me", "maxResults": batch}
        if page_token:
            kwargs["pageToken"] = page_token
        if label_ids:
            kwargs["labelIds"] = label_ids
        if query:
            kwargs["q"] = query
        req = service.users().messages().list(**kwargs)
        resp = req.execute()
        for m in resp.get("messages") or []:
            mid = m.get("id")
            if mid:
                ids.append(mid)
        page_token = resp.get("nextPageToken")
        if not page_token:
            break
    return ids[:max_results]


def get_message_full(service, msg_id: str) -> dict[str, Any]:
    return (
        service.users()
        .messages()
        .get(userId="me", id=msg_id, format="full")
        .execute()
    )


def message_to_fields(msg: dict[str, Any]) -> dict[str, str]:
    payload = msg.get("payload") or {}
    h = _header_map(payload.get("headers"))
    return {
        "id": msg.get("id") or "",
        "subject": h.get("subject", ""),
        "from_header": h.get("from", ""),
        "reply_to": h.get("reply-to", ""),
        "to": h.get("to", ""),
        "date": h.get("date", ""),
        "body": decode_message_body(payload),
    }
