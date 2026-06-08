"""Tests for ZARTI music search helpers."""

from src.bot.features.zarti_music_search import (
    _parse_keys,
    _validate_keys,
    do_music_search,
)


def test_parse_keys_json_array():
    assert _parse_keys('["KhalidTalk", "DrakeGodsPlan"]') == ["KhalidTalk", "DrakeGodsPlan"]


def test_parse_keys_embedded():
    assert _parse_keys("Here: [\"a\", \"b\"]") == ["a", "b"]


def test_validate_keys_filters_unknown():
    assert _validate_keys(["a", "b", "c"], {"a", "b"}) == ["a", "b"]


def test_do_music_search_empty_query():
    assert do_music_search({"q": "", "tracks": [{"artist": "A", "title": "B", "key": "AB"}]}) == {
        "ok": False,
        "error": "empty_query",
    }


def test_do_music_search_no_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    out = do_music_search(
        {
            "q": "chill",
            "tracks": [{"artist": "Khalid", "title": "Talk", "key": "KhalidTalk"}],
        }
    )
    assert out == {"ok": False, "error": "no_api_key"}
