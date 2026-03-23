"""Heuristic scam risk and response-need scoring from email text and headers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass
class Analysis:
    scam_score: int
    scam_label: str
    scam_signals: list[str]
    response_score: int
    response_label: str
    response_signals: list[str]


def _parse_from(from_header: str) -> tuple[str, str]:
    """Return (display_name, email_address) lowercased email."""
    from_header = from_header.strip()
    m = re.search(r"<([^>]+)>", from_header)
    if m:
        addr = m.group(1).strip().lower()
        name = re.sub(r"<[^>]+>", "", from_header).strip().strip('"').strip("'")
        return name, addr
    if "@" in from_header:
        return "", from_header.strip().lower()
    return from_header, ""


def _domain_from_email(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.split("@")[-1].lower()


_SCAM_PHRASES = re.compile(
    r"|".join(
        re.escape(p)
        for p in [
            "verify your account",
            "verify your identity",
            "suspended",
            "unusual activity",
            "click here immediately",
            "act now",
            "limited time",
            "you have won",
            "congratulations you",
            "claim your prize",
            "wire transfer",
            "western union",
            "gift card",
            "send bitcoin",
            "cryptocurrency",
            "crypto wallet",
            "irs refund",
            "tax refund",
            "social security number",
            "update your payment",
            "confirm your password",
            "reset your password",
            "login to avoid",
            "your account will be closed",
            "dear customer",
            "dear user",
            "kindly revert",
            "kindly send",
            "urgent assistance",
            "inheritance",
            "lottery",
            "nigerian",
        ]
    ),
    re.I,
)

_RESPONSE_PHRASES = re.compile(
    r"|".join(
        re.escape(p)
        for p in [
            "please reply",
            "please respond",
            "let me know",
            "get back to me",
            "when you have a moment",
            "could you",
            "can you",
            "would you",
            "your thoughts",
            "rsvp",
            "confirm your attendance",
            "looking forward to hearing",
            "reply by",
            "respond by",
            "schedule a",
            "pick a time",
            "are you available",
        ]
    ),
    re.I,
)

_NO_REPLY_LOCALPARTS = re.compile(
    r"^(no-?reply|donotreply|do_not_reply|mailer-daemon|bounce|notifications?|newsletter|marketing|updates?|info-blast|automated)\b",
    re.I,
)

_BRAND_SPOOF = [
    ("paypal", "paypal.com"),
    ("amazon", "amazon."),
    ("microsoft", "microsoft.com"),
    ("apple", "apple.com"),
    ("google", "google.com"),
    ("bank of america", "bankofamerica.com"),
    ("chase", "chase.com"),
    ("wells fargo", "wellsfargo.com"),
    ("netflix", "netflix.com"),
    ("stripe", "stripe.com"),
]


def _urls(text: str) -> list[str]:
    return re.findall(r"https?://[^\s\"'<>)\]]+", text, re.I)


def _shortener_domains(urls: list[str]) -> int:
    short = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly", "cutt.ly", "rebrand.ly"}
    n = 0
    for u in urls:
        try:
            host = (urlparse(u).hostname or "").lower()
            if host in short or host.endswith(".ly"):
                n += 1
        except Exception:
            pass
    return n


def analyze_email(
    subject: str,
    from_header: str,
    reply_to: str,
    body: str,
) -> Analysis:
    combined = f"{subject}\n{body}"
    combined_lower = combined.lower()
    display, from_addr = _parse_from(from_header)
    display_l = display.lower()
    from_domain = _domain_from_email(from_addr)
    _, reply_addr = _parse_from(reply_to) if reply_to.strip() else ("", "")
    reply_domain = _domain_from_email(reply_addr) if reply_addr else ""

    scam_points = 0
    scam_signals: list[str] = []

    phrase_hits = len(_SCAM_PHRASES.findall(combined_lower))
    if phrase_hits:
        scam_points += min(40, 8 * phrase_hits)
        scam_signals.append(f"Phishing-style phrases ({phrase_hits} hits)")

    urls = _urls(combined)
    if len(urls) >= 5:
        scam_points += min(15, (len(urls) - 4) * 3)
        scam_signals.append(f"Many links ({len(urls)})")
    short_n = _shortener_domains(urls)
    if short_n:
        scam_points += min(20, short_n * 8)
        scam_signals.append(f"URL shorteners present ({short_n})")

    if reply_addr and from_addr and reply_addr != from_addr:
        if reply_domain != from_domain:
            scam_points += 18
            scam_signals.append("Reply-To address differs from From (possible spoofing)")

    for brand, legit_substr in _BRAND_SPOOF:
        if brand in display_l or brand in subject.lower():
            if legit_substr not in from_domain:
                scam_points += 25
                scam_signals.append(f"Brand name ({brand}) in sender/subject but domain is not official")
                break

    subj_caps = re.findall(r"[A-Z]{4,}", subject)
    if len(subj_caps) >= 2:
        scam_points += 10
        scam_signals.append("Subject uses heavy capitalization")

    if re.search(r"[!?]{3,}", subject + body):
        scam_points += 8
        scam_signals.append("Excessive punctuation")

    ip_url = sum(1 for u in urls if re.search(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", u))
    if ip_url:
        scam_points += 15
        scam_signals.append("Links use raw IP addresses")

    scam_score = max(0, min(100, scam_points))
    if scam_score >= 70:
        scam_label = "High scam risk"
    elif scam_score >= 40:
        scam_label = "Suspicious — review carefully"
    elif scam_score >= 20:
        scam_label = "Some red flags"
    else:
        scam_label = "Likely legitimate (heuristics)"

    resp_points = 0
    resp_signals: list[str] = []

    if _RESPONSE_PHRASES.search(combined_lower):
        resp_points += 28
        resp_signals.append("Asks for reply or coordination")

    q_count = combined.count("?")
    if q_count >= 2:
        resp_points += min(20, q_count * 4)
        resp_signals.append("Multiple questions in the message")

    local = from_addr.split("@")[0] if "@" in from_addr else ""
    if local and _NO_REPLY_LOCALPARTS.match(local):
        resp_points -= 35
        resp_signals.append("From no-reply / automated address (usually no personal reply needed)")

    if re.search(r"\bunsubscribe\b", combined_lower):
        resp_points -= 20
        resp_signals.append("Newsletter/marketing markers (unsubscribe)")

    if re.search(r"\bview in browser\b|\bemail preferences\b", combined_lower):
        resp_points -= 10

    if len(body.strip()) > 80 and resp_points >= 0 and not _NO_REPLY_LOCALPARTS.match(local or "x"):
        resp_points += 8
        resp_signals.append("Substantive body from a non-broadcast address")

    if "calendar" in combined_lower and "invite" in combined_lower:
        resp_points += 15
        resp_signals.append("Possible calendar invite")

    response_score = max(0, min(100, resp_points))
    if response_score >= 55:
        resp_label = "Likely needs a response"
    elif response_score >= 30:
        resp_label = "May need a response"
    else:
        resp_label = "Unlikely to need a personal reply"

    return Analysis(
        scam_score=scam_score,
        scam_label=scam_label,
        scam_signals=scam_signals or ["No strong scam signals detected"],
        response_score=response_score,
        response_label=resp_label,
        response_signals=resp_signals or ["No clear request for a reply"],
    )
