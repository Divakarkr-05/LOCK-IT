from __future__ import annotations

import asyncio

import pytest

from app.services.website_inspector import (
    WebsiteInspectionError,
    _PageEvidenceParser,
    inspect_website,
)


def test_static_parser_extracts_title_text_forms_and_links():
    parser = _PageEvidenceParser()
    parser.feed(
        """
        <html><head><title>Secure Account</title>
        <meta name="description" content="Verify your account"></head>
        <body><h1>Claim your reward</h1>
        <form action="/submit" method="post">
          <input type="email" name="email">
          <input type="password" name="password">
          <input type="text" name="otp">
          <textarea name="message"></textarea>
          <select name="country"></select>
          <button type="submit">Continue</button>
        </form>
        <a href="/terms">Terms</a>
        <script>ignore_this_secret()</script>
        </body></html>
        """
    )
    assert parser.title == "Secure Account"
    assert parser.description == "Verify your account"
    assert any("Claim your reward" in item for item in parser.text_parts)
    assert parser.forms[0]["method"] == "post"
    assert [field["type"] for field in parser.forms[0]["fields"]] == [
        "email", "password", "text", "textarea", "select", "submit"
    ]
    assert "/terms" in parser.links
    assert all("ignore_this_secret" not in item for item in parser.text_parts)


def test_static_parser_excludes_navigation_header_footer_and_hidden_content():
    parser = _PageEvidenceParser()
    parser.feed(
        """
        <body>
          <header><a href="/home">Site navigation</a></header>
          <nav><a href="/login">Login menu</a></nav>
          <main><h1>Account security notice</h1><p>Enter your details only on the official site.</p></main>
          <div hidden>Hidden tracking text</div>
          <footer>Privacy · Terms · Copyright</footer>
        </body>
        """
    )
    visible_text = " ".join(parser.text_parts)
    assert "Account security notice" in visible_text
    assert "official site" in visible_text
    assert "Site navigation" not in visible_text
    assert "Login menu" not in visible_text
    assert "Hidden tracking text" not in visible_text
    assert "Copyright" not in visible_text


def test_private_destination_is_blocked_before_fetch():
    with pytest.raises(WebsiteInspectionError, match="Blocked unsafe destination"):
        asyncio.run(inspect_website("http://127.0.0.1/admin"))


def test_non_resolving_destination_returns_controlled_error(monkeypatch):
    import app.services.website_inspector as inspector

    monkeypatch.setattr(
        inspector,
        "assert_safe_url_target",
        lambda *args, **kwargs: ("example.invalid", []),
    )
    with pytest.raises(WebsiteInspectionError, match="did not resolve"):
        asyncio.run(inspect_website("https://example.invalid/"))
