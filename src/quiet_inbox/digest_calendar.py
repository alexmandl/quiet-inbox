"""Read the saved digest archive afresh for each authenticated viewer request."""
from __future__ import annotations

import calendar
import os
import re
import stat
from collections import defaultdict
from datetime import date
from pathlib import Path
from typing import Optional

from .sanitize import MAX_INPUT_CHARS, _Sanitizer
from .viewer import layout

_NAME = re.compile(r"(?:digest-)?([0-9]{4}-[0-9]{2}-[0-9]{2})([A-Za-z0-9_-]{0,64})\.html")
_MONTHS = "January February March April May June July August September October November December".split()


def _open_directory(path: Path) -> int:
    """Pin every directory component so a symlink cannot redirect a scan."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor or ".", flags)
    try:
        for part in path.parts[1:] if path.anchor else path.parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _entries(directory):
    entries = []
    for name in os.listdir(directory):
        match = _NAME.fullmatch(name)
        if not match:
            continue
        try:
            day = date.fromisoformat(match[1])
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except (ValueError, OSError):
            continue
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            entries.append((day, match[2], name))
    return sorted(entries)


class _DigestBody(_Sanitizer):
    """Keep digest formatting and the warning link without trusting saved HTML."""

    def _attrs(self, tag, attrs):
        clean = super()._attrs(tag, attrs)
        for key, value in attrs:
            if key == "class" and value in ("item", "from", "snippet", "attention", "meta", "warn"):
                clean[key] = value
            if tag == "h2" and key == "id" and value == "suspicious":
                clean[key] = value
        return clean

    def handle_starttag(self, tag, attrs):
        if tag == "a" and ("href", "#suspicious") in attrs and not self.drop_stack:
            self.out.append('<a href="#suspicious">')
            self.stack.append(tag)
        else:
            super().handle_starttag(tag, attrs)


def _read(directory, name):
    # Open relative to the same directory we listed. Check the opened file
    # again in case it was replaced after the directory scan.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("invalid digest")
        markup = stream.read(MAX_INPUT_CHARS + 1)
        if len(markup) > MAX_INPUT_CHARS:
            raise ValueError("digest too large")
        parser = _DigestBody(False)
        parser.feed(markup)
        parser.close()
        return parser.result()


def _calendar(entries, month, current):
    by_day = defaultdict(list)
    months = set()
    for day, suffix, name in entries:
        months.add(day.replace(day=1))
        if day.replace(day=1) == month:
            by_day[day.day].append((suffix, name))
    parts = ['<nav aria-label="Digest months">']
    before = max((m for m in months if m < month), default=None)
    after = min((m for m in months if m > month), default=None)
    for target, label in ((before, "Previous month"), (after, "Next month")):
        if target:
            parts.append(' <a href="/digests?month=%s">%s</a>' % (target.isoformat()[:7], label))
    parts.append('</nav><table class="calendar"><caption>%s %d</caption><thead><tr>' %
                 (_MONTHS[month.month - 1], month.year))
    parts.extend("<th>%s</th>" % day for day in "Mon Tue Wed Thu Fri Sat Sun".split())
    parts.append("</tr></thead><tbody>")
    for week in calendar.Calendar().monthdayscalendar(month.year, month.month):
        parts.append("<tr>")
        for number in week:
            parts.append("<td>")
            links = by_day[number]
            if number and len(links) != 1:
                parts.append(str(number))
            for suffix, name in links:
                label = str(number) if len(links) == 1 else suffix.lstrip("-_") or "Digest"
                active = ' aria-current="page"' if name == current else ""
                parts.append('<a href="/digest/%s"%s>%s</a>' % (name, active, label))
            parts.append("</td>")
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def digest_page(directory: Path, name: Optional[str], query: str = "") -> Optional[str]:
    if name is not None and (query or not _NAME.fullmatch(name)):
        return None
    if query and not re.fullmatch(r"month=[0-9]{4}-[0-9]{2}", query):
        return None
    parts = ['<a href="/">Recent messages</a>']
    try:
        requested = date.fromisoformat(query[6:] + "-01") if query else None
        fd = _open_directory(Path(directory))
        try:
            entries = _entries(fd)
            if name is not None:
                names = [entry[2] for entry in entries]
                index = names.index(name)
                body = _read(fd, name)
                month = entries[index][0].replace(day=1)
                parts.append(' <a href="/digests">All digests</a><nav aria-label="Digests">')
                if index:
                    parts.append('<a rel="prev" href="/digest/%s">Previous digest</a>' % names[index - 1])
                if index + 1 < len(names):
                    parts.append(' <a rel="next" href="/digest/%s">Next digest</a>' % names[index + 1])
                parts.append("</nav>")
            elif entries:
                month = requested or entries[-1][0].replace(day=1)
        finally:
            os.close(fd)
    except FileNotFoundError:
        if name is not None:
            return None
        entries = []
    except (OSError, ValueError, AssertionError):
        return None
    if not entries:
        return layout("Digests", parts[0] + "<h1>Digests</h1><p>No saved digests.</p>")
    if name is None:
        parts.append("<h1>Digests</h1>")
    parts.append(_calendar(entries, month, name))
    if name is not None:
        parts.append('<main class="digest">%s</main>' % body)
    return layout("Digests", "".join(parts))
