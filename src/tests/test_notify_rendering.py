# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Notification emails cannot carry injected HTML (PLAN_security_and_function_gaps.md S4).

The core accepts any non-empty file name, so a file named
``<a href="https://evil">Sign in again</a>.pdf`` used to put a working link into
an email sent from the platform's trusted address. Extracted values
(extraction_rules) come from an LLM reading an attacker's document and take the
same path. Values are HTML-escaped in the HTML body only; the plain-text body
stays as typed; the subject is one header line; placeholders are expanded in ONE
pass, so a value containing ``{link}`` is not expanded again.
"""
import types

import pytest

from folder_actions.plugins.notify import NotifyAction

EVIL = '<a href="https://evil">Sign in again</a> & Tom\'s "file".pdf'


def _ctx(**kw):
    sent = []

    class Mailer:
        configured = True

        def send(self, to, subject, text, html):
            sent.append({"to": to, "subject": subject, "text": text, "html": html})
            return True

    class Directory:
        def resolve_principal(self, ident, tenant=None):
            return types.SimpleNamespace(user=ident, email=f"{ident}@x.com")

    ctx = types.SimpleNamespace(
        tenant="acme", folder_uid="fold-1", binding_id="b",
        mailer=Mailer(), directory=Directory(),
        core=types.SimpleNamespace(principal_can_read=lambda ident, uid: True),
        store=kw.get("store"),
        config=types.SimpleNamespace(frontend_base_url="https://app.example"),
    )
    return ctx, sent


def _render(tpl, event=None, link="https://app.example/files/f1"):
    ctx, _ = _ctx()
    ev = {"type": "file.created", "actor": "bob", "file_uid": "f1", "tenant": "acme",
          **(event or {})}
    return NotifyAction._render_template(tpl, ev["type"], ev, link, ctx)


def test_a_file_name_with_markup_is_escaped_in_the_html_body():
    _, _, html = _render({"subject": "s", "body_text": "t",
                          "body_html": "<p>{name} was added</p>"}, {"name": EVIL})
    assert "<a href" not in html
    assert ("<p>&lt;a href=&quot;https://evil&quot;&gt;Sign in again&lt;/a&gt; &amp; "
            "Tom&#x27;s &quot;file&quot;.pdf was added</p>") == html


def test_the_template_markup_itself_is_kept():
    _, _, html = _render({"body_html": '<p><a href="{link}">Open</a></p>'})
    assert html == '<p><a href="https://app.example/files/f1">Open</a></p>'


def test_a_link_with_a_quote_cannot_break_out_of_the_href():
    _, _, html = _render({"body_html": '<a href="{link}">Open</a>'},
                         link='https://app.example/x" onclick="steal()')
    assert 'onclick="' not in html
    assert '&quot; onclick=&quot;steal()' in html


def test_the_plain_text_body_is_left_as_typed():
    _, text, _ = _render({"body_text": "{name} was added"}, {"name": EVIL})
    assert text == f"{EVIL} was added"


def test_a_placeholder_inside_a_value_is_not_expanded_again():
    subject, text, html = _render(
        {"subject": "{name}", "body_text": "{name}", "body_html": "<p>{name}</p>"},
        {"name": "see {link} and {actor}"})
    assert text == "see {link} and {actor}"
    assert html == "<p>see {link} and {actor}</p>"
    assert subject == "see {link} and {actor}"


def test_unknown_placeholders_and_literal_braces_are_left_alone():
    _, text, _ = _render({"body_text": "{nope} {} {{x}} {name}"}, {"name": "n"})
    assert text == "{nope} {} {{x}} n"


@pytest.mark.parametrize("name", ["a\r\nBcc: victim@x.com", "a\nb", "a\x00\x07b\tc"])
def test_the_subject_is_one_header_line(name):
    subject, text, _ = _render({"subject": "[{tenant}] {name} added", "body_text": "{name}"},
                               {"name": name})
    assert not any(ord(c) < 32 or ord(c) == 127 for c in subject)
    assert subject.startswith("[acme] a") and subject.endswith(" added")
    assert text == name                         # the body is not the header


def test_the_subject_is_not_html_escaped():
    subject, _, _ = _render({"subject": "{name}"}, {"name": "Smith & Co's"})
    assert subject == "Smith & Co's"


def test_an_extracted_value_is_escaped_in_html_only():
    ev = {"template_values": {"fire_rating": "EI 60' <img src=x onerror=alert(1)>"}}
    subject, text, html = _render({"subject": "{fire_rating}", "body_text": "{fire_rating}",
                                   "body_html": "<b>{fire_rating}</b>"}, ev)
    assert html == "<b>EI 60&#x27; &lt;img src=x onerror=alert(1)&gt;</b>"
    assert text == "EI 60' <img src=x onerror=alert(1)>"
    assert subject == "EI 60' <img src=x onerror=alert(1)>"


def test_the_pre_fallback_escapes_the_text():
    _, text, html = _render({"body_text": "{name} & more"}, {"name": EVIL})
    assert html.startswith("<pre>") and html.endswith("</pre>")
    assert "<a href" not in html and "&amp; more" in html and "&quot;" in html


def test_an_empty_template_still_escapes():
    _, text, html = _render({"subject": "s"}, {"name": EVIL})
    assert EVIL in text
    assert "<a href" not in html


def test_the_built_in_default_body_is_escaped():
    text, html = NotifyAction._body("file.created", {"name": EVIL, "actor": "<b>bob</b>"},
                                    'https://app.example/f"x')
    assert "<a href=\"https://evil\"" not in html and "<b>bob</b>" not in html
    assert "&lt;a href=&quot;https://evil&quot;&gt;" in html
    assert 'href="https://app.example/f&quot;x"' in html
    assert EVIL in text and "<b>bob</b>" in text


def test_the_default_path_end_to_end_sends_escaped_html_and_a_clean_subject():
    ctx, sent = _ctx()
    ev = {"type": "file.created", "actor": "bob", "file_uid": "f1",
          "tenant": "acme\r\nBcc: x@y", "name": EVIL}
    res = NotifyAction().execute(ev, NotifyAction.ConfigModel(recipients=["carl"]), ctx)
    assert res.status == "done", res
    (mail,) = sent
    assert "\r" not in mail["subject"] and "\n" not in mail["subject"]
    assert "<a href=\"https://evil\"" not in mail["html"]
    assert EVIL in mail["text"]


def test_the_help_names_the_real_menu_path():
    (tpl,) = [f for f in NotifyAction.config_fields() if f.key == "template"]
    assert "System → Email templates → Event notifications" in tpl.help
