### quiet-inbox

Local, privacy first Gmail triage powered by YAML rules and a local LLM via Ollama. Turns a noisy inbox into a clean daily digest without sending private emails to external AI APIs.

**Why I built this**
Most email triage tools ask for full inbox access on a third party server. I wanted a small, auditable tool running on my own machine with almost zero dependencies. Deterministic rules handle what I already know, and a local model learns from my label corrections for everything else.

#### Highlights

* Everything runs locally as long as you use local models. Ollama cloud models can send email content to Ollama servers.
* Phishing and payment scam detection uses the authentication results stamped by Gmail. A sender can pass DMARC for its own domain and still impersonate a brand.
* Verification codes stay in the inbox and are hidden from digests.
* Rules chat lets a local model propose a rule, shows its effect on the last 30 days and applies it only after you activate it. It can never archive, delete or override warnings.
* The experimental local Horizon detector scores incoming mail for hidden instructions aimed at AI assistants and writes the scores to a local log.

#### How it works

1. `quiet-inbox triage` reads new messages through the Gmail API.
2. Phishing checks read the SPF, DKIM and DMARC results stamped by Gmail and look for lookalike sender domains and payment scams.
3. After phishing and verification code checks, quiet-inbox checks [highlighted senders](#payment-warnings-and-verification-codes) and uses the first matching rule in `rules.yaml`. Optional chat rules can change an ordinary category or keep a message in the inbox. A YAML rule with `mark_read` can mark mail as read even with `auto_archive` off, subject to the authentication and sender safeguards.
4. Senders you corrected repeatedly are classified from that history.
5. Everything else goes to a model served by Ollama on `127.0.0.1`, with the email wrapped as untrusted data.
6. quiet-inbox applies a Gmail label such as `quiet-inbox/newsletter`. Nothing is archived unless you turn on `auto_archive`.
7. `quiet-inbox learn` notices when you swap one of its labels for another in Gmail and learns from it.
8. `quiet-inbox digest` writes a daily HTML summary, and `quiet-inbox serve` opens a local viewer for it.

The digest puts suspected phishing first, with a count, sender, date, reasons and an Open in Gmail link. Set `digest.suspicious_details: false` for a shorter summary. Dates use local time unless you set `digest.timezone`.

Classification always uses `llm.model` and `llm.timeout_seconds`. Rules chat uses `llm.chat_model` and `llm.chat_timeout_seconds`. Each omitted chat setting defaults to its classification counterpart. Both run locally through Ollama. Classification sends email content to `llm.model`. Rules chat never sends mailbox data, even when both settings point to the same model. Omit `llm.keep_alive` for the server default, use `"5m"` to keep the model loaded for five minutes or `"0"` to unload it after each call.

#### Payment warnings and verification codes

A declined card, failed payment or request to update billing details can signal a scam when the sender or payment link does not match the brand. A sender can pass DMARC for its own domain and still impersonate a service. A payment warning appears first in the reasons and always counts as a strong signal. With `triage.keep_suspicious_in_inbox` enabled, even an explicit archive rule leaves that message in the inbox. Turning this setting off lets normal archive rules apply.

The built in checks cover Netflix, Spotify, Apple, Amazon, PayPal, Microsoft, Google, Adobe, Dropbox and GitHub. Add services or banks and their official domains to `phishing.payment_brands`. Use `phishing.payment_phrases` for more literal phrases. Mail from these billing providers counts as legitimate only when it passes authentication: Stripe, Paddle, Chargebee, Recurly, FastSpring and Braintree. Only add domains you trust to `phishing.billing_domains`. These settings extend the defaults.

By default, `triage.protect_verification_codes` keeps verification, login, access and security code messages from any sender in the inbox. The subject is checked before rules, learned senders and the model. The message gets `important`, or `review` if your categories omit `important`. Suspected phishing never gets this protection. Local and emailed digests hide both the subject and snippet when either contains a recognized verification code.

Set `triage.always_highlight_senders` to exact addresses or domains such as `["news@example.com", "@updates.example.com"]`. With one unambiguous sender and a trusted DMARC pass, the message stays in the inbox and gets a digest highlight. Suspected phishing and strong warning signals block the highlight.

#### Local viewer

Sign in with the token in `server.token_file`. Choose **Digests** to browse saved summaries by month. The calendar reads `digest.output_dir` each time you open it. New digests appear on refresh. Each digest opens in the authenticated viewer with its HTML sanitized again.

The viewer follows your system theme until you click Dark mode. It saves your choice in browser storage when available. The emailed digest stays light.

Choose "Not suspicious" to dismiss an inbox warning locally. The next digest lists the message without the warning. Gmail labels and label corrections stay unchanged. Both this action and the Spam button check that the message is still in the inbox before proceeding.

Set `phishing.learn_dismissed_senders` to `true` to remember eligible senders with a trusted DMARC pass. This is off by default. A later warning is suppressed only for the same authenticated address when it has no strong signal and exactly the same weak reasons as a warning you dismissed from that address. If the warning flagged a different `Reply-To` domain, the full set of `Reply-To` domains must also match. Otherwise, the new message must have no `Reply-To` domains. Webmail, shared sending platforms, protected domains and their lookalikes are excluded. Use `quiet-inbox dismissed-senders` to list exemptions or `quiet-inbox dismissed-senders --forget ADDRESS` to revoke one. Remembering a sender as spam also revokes its exemption. Previous messages stay dismissed.

#### Local rules chat

Rules chat is off by default. Set `rules_chat.enabled: true`, restart the viewer and choose **Rules chat**. Describe a rule such as "Highlight news@example.com". Include all details in each request. Rules chat sends only the system instructions and your request to Ollama running on your machine. Sender search and preview run locally without adding mailbox data to the request.

Review the proposed conditions and the estimated effect on the last 30 days before choosing **Activate**. Preview uses stored metadata and available snippets. Drafts work once and expire after 30 minutes. You can shorten this period with `rules_chat.draft_ttl_minutes`. Changing the rule set invalidates older drafts. SQLite keeps the rule definitions and an append only history of changes. Chat transcripts are never saved.

Rules apply to mail received after activation. They can set a category, highlight authenticated mail or keep mail in the inbox. They cannot archive, delete, mark mail as read or override phishing warnings, verification codes, highlighted senders or high priority YAML rules. A rule can only assign a lower priority category to mail with a trusted DMARC pass. Add exceptions to `rules_chat.protected_domains` or `rules_chat.protected_senders`. By default you can have 20 active rules and activate or reactivate 10 per hour. Pause and undo remain available. Undo retires a rule permanently and leaves past messages alone.

The CLI accepts a request with `chat` or a JSON rule with `preview` or `draft`. Match an exact `from` or `from_domain`, or use literal `name_contains`, `subject_contains` and `snippet_contains` values. Set `mode` to `all` or `any`. Any match in `except` skips the rule. An optional `until` date uses local time. Use the returned token and rule number in the following commands.

```bash
quiet-inbox rules-chat chat "Highlight news@example.com"
quiet-inbox rules-chat preview '{"match":{"from":"news@example.com"},"action":{"highlight":true}}'
quiet-inbox rules-chat draft '{"match":{"from":"news@example.com"},"action":{"highlight":true}}'
quiet-inbox rules-chat activate TOKEN
quiet-inbox rules-chat list
quiet-inbox rules-chat affected ID
quiet-inbox rules-chat pause ID
quiet-inbox rules-chat reactivate ID
quiet-inbox rules-chat undo ID
quiet-inbox rules-chat history
```

#### Horizon shadow detector

Horizon is experimental and off by default. It detects hidden instructions aimed at AI assistants in incoming mail. It scores possible prompt injection locally without changing triage decisions. The repository includes code only. Install the optional dependencies with `pip install -e '.[horizon]'`. Train a binary classifier locally or supply an existing local model whose class 1 means injection. Point `horizon.model_dir` at its tokenizer and safetensors weights and set `horizon.enabled: true`. The worker loads files offline. Dry runs skip scoring. The log contains hashed message IDs, timestamps, scores, labels, latency and status.

#### Spam button (optional)

With `spam.enabled: true`, the viewer shows a "Yes, it's spam" button on messages flagged as suspected phishing. After you confirm, the message moves to Spam in Gmail and leaves the inbox and its quiet-inbox label, and the digest no longer shows it. `spam.learn_senders` defaults to `false`, so one click moves only the message you confirm and never affects future mail. Set it to `true` to also remember the sender, and later suspected phishing from it goes straight to Spam when Gmail reports a DMARC pass and no strong phishing signal (failed SPF, DKIM or DMARC, impersonation of a protected domain, odd headers) is present. A matching YAML rule prevents automatic moves to Spam. Webmail providers, shared sending platforms (`spam.never_learn_domains`) and lookalikes of `phishing.protected_domains` are never remembered. `quiet-inbox spam-senders` lists the remembered senders and `--forget ADDRESS` removes one. Anything moved to Spam can be restored from Spam in Gmail.

#### Security and privacy by design

* Prompt injection guard: when quiet-inbox detects instructions aimed at the classifier, it keeps the message in the inbox and does not archive it or mark it as read. Detection is heuristic: it can miss attacks, and security newsletters that quote prompt injection examples may stay in the inbox.
* Zero email content is sent to external AI APIs. The model endpoint must be localhost.
* Gmail API endpoint allowlist: only profile, labels, list, read, label changes and an optional send. No delete or trash path exists. Mail moves to Spam only through one narrow call that stays blocked until you set `spam.enabled`, and with the defaults nothing moves to Spam: it happens only through the opt in "Yes, it's spam" button and, if you also set `spam.learn_senders`, for later mail from senders you confirmed. HTTP proxies are ignored and redirects are refused, so the access token cannot be forwarded elsewhere.
* SPF, DKIM and DMARC checks. Suspicious mail stays in the inbox with a warning, and only the first `Authentication-Results` header from a trusted server counts.
* One click unsubscribe (RFC 8058) is SSRF protected: https only, public IP addresses only, connection pinned to the checked address, no redirects, short timeout.
* Remote images are off by default, and the HTML sanitizer allows only http and https links.
* The viewer accepts only loopback hosts. It checks the Host header, ignores proxy identity headers and requires a signed session cookie after login. Sessions expire after 8 hours or on restart. Actions require POST and a session bound CSRF token. The server rejects foreign origins, incomplete requests and oversized bodies. Rules chat requires an exact origin and limits JSON to 16 KB. The viewer allows scripts only from its own origin and blocks inline scripts.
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
mkdir -p secrets && cp client_secret_*.json secrets/credentials.json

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
