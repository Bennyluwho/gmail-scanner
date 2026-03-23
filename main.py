#!/usr/bin/env python3
"""Scan recent Gmail messages for scam risk and whether a reply is likely needed."""

from __future__ import annotations

import argparse
import sys

from analyzer import Analysis, analyze_email
from gmail_client import build_service, get_message_full, list_message_ids, message_to_fields


def _print_result(fields: dict[str, str], a: Analysis) -> None:
    subj = fields["subject"] or "(no subject)"
    print("-" * 60)
    print(f"From:    {fields['from_header']}")
    print(f"Subject: {subj[:120]}{'…' if len(subj) > 120 else ''}")
    print()
    print(f"Scam risk:        {a.scam_score}/100 — {a.scam_label}")
    for s in a.scam_signals:
        print(f"  • {s}")
    print()
    print(f"Response need:    {a.response_score}/100 — {a.response_label}")
    for s in a.response_signals:
        print(f"  • {s}")


def main() -> int:
    p = argparse.ArgumentParser(
        description="Gmail scanner: heuristic scam risk + how likely you need to reply.",
        epilog=(
            "First-time setup: enable Gmail API in Google Cloud, create OAuth Desktop client, "
            "save as credentials.json next to main.py, then run this script to sign in."
        ),
    )
    p.add_argument("-n", "--max", type=int, default=15, help="Max messages to fetch (default 15)")
    p.add_argument(
        "--all-mail",
        action="store_true",
        help="Search the whole mailbox (All Mail). Default is Inbox only.",
    )
    p.add_argument(
        "-q",
        "--query",
        default="",
        help='Extra Gmail search terms, e.g. "newer_than:7d" or "is:unread" (optional)',
    )
    args = p.parse_args()

    try:
        service = build_service()
    except FileNotFoundError as e:
        print(e, file=sys.stderr)
        return 1

    label_ids = None if args.all_mail else ["INBOX"]
    q = args.query.strip() or None
    ids = list_message_ids(service, q, args.max, label_ids=label_ids)
    if not ids:
        print("No messages matched your query.")
        return 0

    scope = "All Mail" if args.all_mail else "Inbox"
    extra = f", filter: {q!r}" if q else ""
    print(f"Analyzing {len(ids)} message(s) from {scope}{extra}\n")

    for mid in ids:
        msg = get_message_full(service, mid)
        fields = message_to_fields(msg)
        a = analyze_email(
            fields["subject"],
            fields["from_header"],
            fields["reply_to"],
            fields["body"],
        )
        _print_result(fields, a)

    print("-" * 60)
    print("\nNote: Scores are heuristic, not legal or security guarantees. When in doubt, do not click links or reply with personal data.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
