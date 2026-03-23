# Gmail Scanner

Small Python tool that reads your Gmail (via the official Gmail API) and scores each message with **heuristic** checks for:

- **Scam / phishing risk** (0–100) with short reasons
- **How likely you need to reply** (0–100) with short reasons

By default it only looks at messages in your **Inbox** (messages that still have the Inbox label). It does not call external AI APIs; scores are rule-based and are **not** guarantees.

## Requirements

- Python 3.10+ (tested with 3.13)
- A [Google Cloud](https://console.cloud.google.com/) project with **Gmail API** enabled
- OAuth **Desktop app** credentials downloaded as `credentials.json`

## Google Cloud setup (one-time)

1. Create or select a project in Google Cloud Console.
2. **APIs & Services → Library** → enable **Gmail API**.
3. **APIs & Services → OAuth consent screen**
   - App type: **External** (or Internal if Workspace).
   - Add scopes if prompted; this app needs read-only Gmail access (`gmail.readonly`).
   - While the app is unverified, set **Publishing status** to **Testing** and add your Gmail address under **Test users**.
4. **APIs & Services → Credentials → Create credentials → OAuth client ID → Desktop app** → download JSON.
5. Save the file as `credentials.json` in this project directory (next to `main.py`).

**Security:** Never commit `credentials.json` or `token.json`. They are listed in `.gitignore`.

## Install

From the project directory:

```bash
python -m venv .venv
```

On Windows, activate the venv:

```bash
.venv\Scripts\activate
```

On macOS/Linux:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

If creating the venv fails on Windows (e.g. copy errors under OneDrive on Desktop), you can skip the venv:

```bash
python -m pip install --user -r requirements.txt
```

## Run

```bash
python main.py
```

The first run opens a browser to sign in with Google; a `token.json` file is saved for later runs.

## Command-line flags

| Flag | Description |
|------|-------------|
| `-n`, `--max` | Maximum number of messages to fetch and analyze. **Default: 15** |
| `--all-mail` | Search the **entire mailbox** (same idea as “All Mail”). **Default: off** — only **Inbox** is used (via the Gmail `INBOX` label). |
| `-q`, `--query` | Optional extra [Gmail search](https://support.google.com/mail/answer/7190) terms, combined with the Inbox scope. Examples: `is:unread`, `newer_than:7d`, `from:someone@example.com`. **Default: none** (all messages in the chosen scope, up to `--max`). |

### Examples

```bash
# Inbox, last 15 messages (default)
python main.py

# Inbox, up to 50 messages
python main.py -n 50

# Inbox, unread only
python main.py -q "is:unread"

# Inbox from the last week
python main.py -q "newer_than:7d"

# Whole mailbox, 20 messages
python main.py --all-mail -n 20
```

## Limitations

- Heuristic scores can miss real scams or flag legitimate mail; use judgment and do not treat output as legal or security advice.
- **Testing** OAuth apps only work for accounts listed as **Test users** until you complete Google’s verification (only needed for public use).

## License

Use and modify freely for personal use.
