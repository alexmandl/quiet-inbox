### quiet-inbox

Local, privacy first Gmail triage powered by YAML rules and a local LLM via Ollama. Turns a noisy inbox into a clean daily digest without sending private emails to external AI APIs.

**Why I built this**
Most email triage tools ask for full inbox access on a third party server. I wanted a small, auditable tool running on my own machine with almost zero dependencies. Deterministic rules handle what I already know, and a local model learns from my label corrections for everything else.

#### How it works

1. `quiet-inbox triage` reads new messages through the Gmail API.
2. Phishing checks read the SPF, DKIM and DMARC results stamped by Gmail and look for lookalike sender domains.
3. Your rules in `rules.yaml` run first. The first match decides the category and the label. `auto_archive` controls automatic archiving; a rule with `mark_read` can still mark messages as read while `auto_archive` is off, subject to the trusted DMARC pass and `never_archive` guards.
4. Senders you corrected repeatedly are classified from that history.
5. Everything else goes to a model served by Ollama on `127.0.0.1`, with the email wrapped as untrusted data.
6. quiet-inbox applies a Gmail label such as `quiet-inbox/newsletter`. Nothing is archived unless you turn on `auto_archive`.
7. `quiet-inbox learn` notices when you swap one of its labels for another in Gmail and learns from it.
8. `quiet-inbox digest` writes a daily HTML summary, and `quiet-inbox serve` opens a local viewer for it.

The digest puts suspected phishing first. An attention line counts those messages, and each one is listed with the sender name and address, the date, the reasons the checks gave and an Open in Gmail link. This is the default (`digest.suspicious_details: true`), also with `spam.enabled: false`. Set `digest.suspicious_details: false` for the short form, which with an empty `digest.timezone` is the same digest as before these options existed, apart from the "Suspected phishing" heading. Set `digest.timezone` (for example `Europe/Berlin`) to choose the time zone of the dates.

#### Spam button (optional)

With `spam.enabled: true`, the viewer shows a "Yes, it's spam" button on messages flagged as suspected phishing. After you confirm, the message moves to Spam in Gmail and leaves the inbox and its quiet-inbox label, and the digest no longer shows it. `spam.learn_senders` defaults to `false`, so one click moves only the message you confirm and never affects future mail. Set it to `true` to also remember the sender, and later suspected phishing from it goes straight to Spam when Gmail reports a DMARC pass and no strong phishing signal (failed SPF, DKIM or DMARC, impersonation of a protected domain, odd headers) is present. A message matched by one of your rules is never auto spammed: the rule decides. Webmail providers, shared sending platforms (`spam.never_learn_domains`) and lookalikes of `phishing.protected_domains` are never remembered. `quiet-inbox spam-senders` lists the remembered senders and `--forget ADDRESS` removes one. Anything moved to Spam can be restored from Spam in Gmail.

#### Security and privacy by design

* Zero email content is sent to external AI APIs. The model endpoint must be localhost.
* Gmail API endpoint allowlist: only profile, labels, list, read, label changes and an optional send. No delete or trash path exists. Mail moves to Spam only through one narrow call that stays blocked until you set `spam.enabled`, and with the defaults nothing moves to Spam: it happens only through the opt in "Yes, it's spam" button and, if you also set `spam.learn_senders`, for later mail from senders you confirmed. HTTP proxies are ignored and redirects are refused, so the access token cannot be forwarded elsewhere.
* SPF, DKIM and DMARC checks. Suspicious mail stays in the inbox with a warning, and only the first `Authentication-Results` header from a trusted server counts.
* One click unsubscribe (RFC 8058) is SSRF protected: https only, public IP addresses only, connection pinned to the checked address, no redirects, short timeout.
* Remote images are off by default, and the HTML sanitizer allows only http and https links.
* The viewer binds to `127.0.0.1`, requires a token, ignores identity headers set by proxies, and changes state only through POST with a CSRF token bound to the session. Sessions are random, live only in memory and expire after 8 hours.
* Archiving and marking as read, whether by a rule, a learned sender or the model, need a DMARC pass reported by a trusted server, and never happen when From is missing or lists more than one address. Suspected phishing is labeled right away and stays unread in the inbox. The one exception: with `spam.enabled` and `spam.learn_senders`, weakly suspicious mail from a sender you confirmed as spam (and that had a trusted DMARC pass) goes to Spam. Senders in `phishing.protected_domains`, `triage.never_archive_senders` and `triage.never_archive_domains` are never learned.
* Message bodies and snippets are kept in the local database only for the viewer and are cleared after `body_retention_days` (14 by default). Sender, subject, category and label stay. Set it to 0 to never store bodies or snippets. Label corrections keep the sender and subject so the model can learn from them.
* Tokens, the SQLite database and generated pages are written with 0600 permissions.
* Sending email is off by default and limited to recipients you list.

#### Quickstart

Requirements: Python 3.9 or newer, [Ollama](https://ollama.com) and a Google Cloud OAuth client of type Desktop app with the Gmail API enabled.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install .
ollama pull llama3.2:3b

cp config.example.yaml config.yaml
cp rules.example.yaml rules.yaml
mkdir -p secrets && cp ~/Downloads/client_secret_*.json secrets/credentials.json

quiet-inbox check
quiet-inbox auth
quiet-inbox triage --dry-run
quiet-inbox triage
quiet-inbox digest
quiet-inbox serve
```

Run `triage`, `learn` and `digest` on a schedule with cron, a systemd timer or launchd.

#### Development

```bash
pip install ".[test]"
pytest
```

#### License

MIT. See [LICENSE](LICENSE).
