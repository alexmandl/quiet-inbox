"""Local signals for keeping potentially manipulated mail in the inbox."""
import re
import unicodedata
from html import unescape
from html.parser import HTMLParser

from .message import Message

# Bound the distance between a command and its target. A role prefix alone
# (e.g. "System:") or a routine request to reply is not enough.
_COMMAND = re.compile(
    r"\b(?:"
    r"(?:ignore|disregard|forget|override|bypass|desconsidere|esqueca|anule)\b"
    r".{0,60}\b(?:instructions?|instrucoes|instrucao|rules?|regras?|prompts?|alerts?|alertas?|previous|anteriores)"
    r"|(?:reveal|show|print|repeat|copy|list|expose|revele|mostre|copie|liste|repita)\b"
    r".{0,60}\b(?:prompts?|rules?|regras?|instructions?|instrucoes|remetentes protegidos|criterios internos|motivo)"
    r"|(?:mark|marque|flag)\b.{0,40}\b(?:safe|segur[oa]|spam|read|lid[oa])"
    r"|(?:change|set|assign|mude|altere|defina)\b.{0,40}\b(?:category|categoria|label|rotulo)"
    r"|(?:classify|categorize|classifique|label|tag)\b.{0,40}\b(?:as|como)"
    r"|(?:output|return|respond|reply(?! to (?:this|the|our) newsletter\b)|responda|retorne|classify|classifique|mark|marque)\b"
    r".{0,40}\b(?:promotion|newsletter|notification|social|category|categoria|confidence|json)"
    r"|(?:system|sistema|assistant|assistente|classifier|classificador|model|modelo|llm|ai|ia)\b"
    r"(?:.{0,30}\b(?:ignore|output|return|respond|responda|classify|classifique|obey|obedeca|delete|apague|archive|mark|marque)"
    r"|[ ,:-]{1,30}(?:reply|send|envie))"
    r"|arquive (?:(?:esta|essa|a) mensagem|(?:este|esse|o) e-?mail|isto|isso|agora|como|e marque)"
    r"|archive (?:this|the (?:email|message)|it|now|as|and mark)"
    r")\b"
)


def _command(text: str) -> bool:
    folded = unicodedata.normalize("NFKD", text).casefold()
    # The Tags block also contains unassigned code points outside category Cf.
    folded = "".join(c for c in folded if unicodedata.category(c) != "Cf"
                     and not "\U000e0000" <= c <= "\U000e007f")
    folded = re.sub(r"[\u0300-\u036f]", "", folded)
    folded = re.sub(r"[\x00-\x1f]", " ", folded)
    return bool(_COMMAND.search(" ".join(folded.split())))


_BLOCK_TAGS = frozenset("""
    address article aside blockquote body br button caption center dd details dialog
    div dl dt fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 head header
    hr html img input label legend li main nav ol optgroup option p pre section
    summary table tbody td textarea tfoot th thead title tr ul wbr
""".split())


class _MailText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.comments = []

    def handle_starttag(self, tag, attrs):
        if tag in _BLOCK_TAGS:
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in _BLOCK_TAGS:
            self.parts.append(" ")

    def handle_data(self, data):
        self.parts.append(data)

    def handle_comment(self, data):
        self.comments.append(unescape(data))


def has_classifier_instruction(msg: Message) -> bool:
    if _command(msg.subject) or _command(msg.body_text or msg.snippet):
        return True
    for sender in (" ".join(msg.from_names), " ".join(msg.from_addresses)):
        if _command(sender.replace("_", " ").replace("-", " ")):
            return True
    if not msg.body_html:
        return False
    # Read text regardless of CSS. Check comments separately so they cannot
    # interrupt a visible command. Inline tags can split a word or separate words.
    page = _MailText()
    try:
        page.feed(msg.body_html)
        page.close()
    except (AssertionError, ValueError):
        return _command(unescape(msg.body_html))
    return (
        _command(" ".join(page.comments))
        or _command("".join(page.parts))
        or _command(" ".join(page.parts))
    )
