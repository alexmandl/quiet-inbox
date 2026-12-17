# Security policy

quiet-inbox handles access to your mailbox, so security reports are welcome.

## Reporting

Please open a private security advisory on the project page instead of a public issue.

## Threat model in short

* Email content is untrusted. It is sanitized before rendering and wrapped as data in LLM prompts.
* The only network destinations are the Gmail API, the Google OAuth endpoints, a local Ollama server and, when you click it, an https one click unsubscribe endpoint that resolves to a public address.
* The local viewer listens on the loopback interface only, needs a token, ignores identity headers from proxies and accepts state changes only through POST with a CSRF token.
* Tokens, the database and generated pages are written with 0600 permissions.
* Message bodies and snippets are stored only for the viewer. After `triage.body_retention_days` days (14 by default) the body text, body HTML and snippet are cleared with SQLite secure delete on; 0 never stores them. Sender, subject, category, label and phishing reasons stay, and label corrections keep the sender and subject. Cleanup runs at the end of each real triage run.
* Viewer sessions use random ids kept in memory, expire after 8 hours and end when the viewer stops. Browsers share localhost cookies across ports, so the cookie name includes the port. Avoid running untrusted local web servers next to the viewer.
* Rules, learned senders and the model archive or mark as read only mail with a trusted DMARC pass and a single From address, so a forged From cannot hide mail. Suspected phishing is labeled without asking the local model.
