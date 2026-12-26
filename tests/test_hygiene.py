"""Static privacy and license hygiene checks over the whole repository.

Patterns are generic on purpose: this file must not contain any personal
string itself, so sensitive fragments are assembled at runtime.
"""
from fnmatch import fnmatchcase
import re

from conftest import ROOT

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "build", "dist"}
TEXT_SUFFIXES = {".py", ".md", ".yaml", ".yml", ".toml", ".txt", ".js", ".html", ".json", ".jsonl", ".cfg", ".ini", ".example", ""}
ALLOWED_EMAIL_DOMAINS = re.compile(r"(^|\.)(example\.(com|org|net)|example|test|invalid|localhost)$")
# API hosts used in URL validation tests (userinfo tricks), not mailboxes
ALLOWED_API_HOSTS = {"gmail.googleapis.com"}


def repo_files():
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & SKIP_DIRS):
            yield p


def text_files():
    for p in repo_files():
        if p.suffix in TEXT_SUFFIXES or p.name.startswith("."):
            yield p, p.read_text(encoding="utf-8")


def test_no_private_files_in_repo():
    bad = re.compile(r"(\.env$|\.db$|\.sqlite3?$|\.bak$|\.plist$|\.pem$|\.key$|^token.*\.json$|^credentials.*\.json$"
                     r"|^client_secret.*\.json$|^config\.yaml$|^rules\.yaml$)")
    found = [str(p.relative_to(ROOT)) for p in repo_files() if bad.search(p.name)]
    assert found == []


def test_only_example_email_addresses():
    email = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
    offenders = []
    for p, text in text_files():
        for m in email.finditer(text):
            dom = m.group(1).lower()
            if dom not in ALLOWED_API_HOSTS and not ALLOWED_EMAIL_DOMAINS.search(dom):
                offenders.append("%s: %s" % (p.name, m.group(1)))
    assert offenders == []


def test_no_encoded_or_split_addresses():
    pct = "%" + "40"
    for p, text in text_files():
        assert pct not in text, p.name
        assert not re.search(r"""["']\s*\+\s*["']@""", text), p.name


def test_no_local_paths_or_private_network_names():
    exact = ["/" + "Users/", "/" + "home/", "C:" + "\\\\Users", "/" + "private/var/"]
    for p, text in text_files():
        for f in exact:
            assert f not in text, "%s contains %r" % (p.name, f)


def test_no_secrets():
    patterns = [r"AI" + r"za[0-9A-Za-z_-]{20,}", r"ya" + r"29\.[0-9A-Za-z_-]+", r"GOC" + r"SPX-", r"1/" + r"/0[0-9A-Za-z_-]{20,}",
                r"BEGIN [A-Z ]*PRIV" + r"ATE KEY", r"[0-9]{6,}-[0-9a-z]{20,}\.apps\.google" + r"usercontent\.com",
                r"xox[bap]-", r"gh" + r"p_[0-9A-Za-z]{20,}", r"AK" + r"IA[0-9A-Z]{16}"]
    for p, text in text_files():
        for pat in patterns:
            assert not re.search(pat, text), "%s matches %s" % (p.name, pat)


def test_no_copyleft_tracker_lists():
    banned = ["agpl", "gnu general public", "gnu lesser", "cc by-sa", "creative commons"]
    for p, text in text_files():
        if p.name == "test_hygiene.py":
            continue
        low = text.lower()
        for b in banned:
            assert b not in low, "%s mentions %r" % (p.name, b)


def test_text_files_are_ascii():
    for p, text in text_files():
        assert text.isascii(), p.name


def test_license_is_mit():
    text = (ROOT / "LICENSE").read_text()
    assert text.startswith("MIT License") and "Copyright (c) 2026" in text


def test_readme_opening_and_no_hyphens_in_prose():
    readme = (ROOT / "README.md").read_text()
    opening = (
        "### quiet-inbox\n\n"
        "Local, privacy first Gmail triage powered by YAML rules and a local LLM via Ollama. Turns a noisy inbox "
        "into a clean daily digest without sending private emails to external AI APIs.\n\n"
        "**Why I built this**\n"
        "Most email triage tools ask for full inbox access on a third party server. I wanted a small, auditable tool "
        "running on my own machine with almost zero dependencies. Deterministic rules handle what I already know, and "
        "a local model learns from my label corrections for everything else.\n"
    )
    assert readme.startswith(opening)
    for title in ("How it works", "Security and privacy by design", "Quickstart"):
        assert "#### " + title in readme
    prose = re.sub(r"```.*?```", "", readme, flags=re.S)
    prose = re.sub(r"`[^`]*`", "", prose)
    prose = re.sub(r"\(https?://[^)]*\)|https?://\S+", "", prose)
    prose = re.sub(r"\]\(#[A-Za-z0-9_-]*\)", "]()", prose)
    prose = prose.replace("quiet-inbox", "")
    assert "-" not in prose and "\u2014" not in prose and "\u2013" not in prose


ARTIFACTS = set("""
*.db *.db-* *.sqlite* *.log *.log.* *.log.gz digest-*.html
*.ckpt *.gguf *.pt *.pth *.bin *.safetensors *.onnx *.npy *.npz *.jsonl *.parquet
*.pkl *.pickle *.joblib *.h5 *.hdf5 *.vec *.faiss *.index *.arrow *.csv *.tsv
*.jsonl.* *.eml *.mbox *.mbx
""".split())


def test_no_artifacts_even_in_ignored_directories():
    found = []
    for path in ROOT.rglob("*"):
        relative = path.relative_to(ROOT)
        if relative.parts[0] == ".git" or not path.is_file():
            continue
        # Python packaging uses path configuration files with the same suffix as weights.
        if relative.parts[0] in {".venv", "venv"} and "site-packages" in relative.parts and path.name == "distutils-precedence.pth":
            continue
        if any(fnmatchcase(path.name.lower(), pattern) for pattern in ARTIFACTS):
            found.append(str(relative))
    assert found == []


def test_gitignore_covers_database_sidecars_and_model_artifacts():
    patterns = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ARTIFACTS.issubset(patterns)
