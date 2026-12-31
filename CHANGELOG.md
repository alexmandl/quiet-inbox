# Changelog

All notable changes to quiet-inbox will be documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] - 2026-12-31

### Security

- When quiet-inbox detects instructions aimed at the classifier, it keeps the
  message in the inbox without archiving it or marking it as read. The check
  includes HTML comments, hidden text and sender display names and addresses.
  This heuristic can miss attacks and may keep security newsletters that quote
  prompt injection examples in the inbox.
- The classifier now accepts only a single JSON object with exactly three
  fields, `category`, `confidence` and `reason`. Invalid responses fall back
  to `review`.

### Changed

- For valid model responses, `Classification.reason` now holds a locally
  generated code in the form `category:<category>`, such as `category:newsletter`.
  **This may break external callers that relied on the model's free text.**
  No quiet-inbox component used that text. The digest and viewer continue to
  show reasons from local phishing checks.
