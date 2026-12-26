"""Authenticated viewer page for reviewing local proposals."""
import html
import json

from .rules_chat_api import COMMANDS
from .viewer import layout


def render(csrf):
    tokens = html.escape(json.dumps({key: csrf(key) for key in COMMANDS}), quote=True)
    return layout("Rules chat", """
<a href="/">Recent messages</a>
<main class="rules-chat" data-tokens="%s">
<h1>Rules chat</h1>
<p>Only your request goes to the local model. Include all details each time.
Review the draft before activating it. Matching mail stays unread in the inbox.</p>
<form id="request"><label>Describe a rule
<textarea required maxlength="1000" rows="3" placeholder="Highlight news@example.com"></textarea></label>
<button>Preview draft</button></form>
<details><summary>Find a sender locally</summary>
<form id="search"><label>Sender <input required minlength="2" maxlength="100"></label>
<button>Search past 90 days</button></form><p id="senders"></p></details>
<p role="status" id="status"></p><section id="proposal"></section>
<h2>Rules</h2><section id="rules"></section>
<details><summary>Rule history</summary><section id="history"></section></details>
</main><script src="/static/rules_chat.js"></script>""" % tokens)
