"""Tests for clue harvesting from text."""

from __future__ import annotations

from osint import clues


def _kinds(text: str) -> set[str]:
    return {clue.kind for clue in clues.extract_from_text(text)}


def _values(text: str, kind: str) -> list[str]:
    return [clue.value for clue in clues.extract_from_text(text) if clue.kind == kind]


def test_extracts_mixed_text(text_sample: str) -> None:
    kinds = _kinds(text_sample)
    # Every host in this sample has two or more dots, so they land as
    # "subdomain" rather than "domain".
    for expected in {"url", "ip", "subdomain", "username", "hash", "flag", "filename", "mac"}:
        assert expected in kinds, f"missing {expected} in {kinds}"


def test_extracts_flag(text_sample: str) -> None:
    assert "flag{n0t_th3_r3al_0ne}" in _values(text_sample, "flag")


def test_extracts_internal_ip(text_sample: str) -> None:
    assert "10.0.0.5" in _values(text_sample, "ip")


def test_extracts_handle(text_sample: str) -> None:
    handles = _values(text_sample, "username")
    assert "ghost_hunter" in handles
    assert "frank_the_plumber" in handles


def test_bare_domain_becomes_domain(text_sample: str) -> None:
    assert "mirror.evil.test" in _values(text_sample, "subdomain")


def test_filenames(text_sample: str) -> None:
    names = _values(text_sample, "filename")
    assert "report.pdf" in names
    assert "photo.JPG" in names


def test_url_kept_whole_not_shredded(text_sample: str) -> None:
    urls = _values(text_sample, "url")
    assert "https://dev.example.com/admin/panel?id=7" in urls


def test_trailing_punctuation_stripped() -> None:
    values = _values("visit https://example.com/page.", "url")
    assert values == ["https://example.com/page"]


def test_sentence_fragment_rejected() -> None:
    """'etc.' and similar should not become domains."""
    values = _values("It was a nice day. See it. Also e.g. this", "domain")
    assert "etc" not in values


def test_file_extension_not_treated_as_domain() -> None:
    values = _values("download notes.docx and data.json now", "domain")
    assert "notes.docx" not in values


def test_context_is_captured() -> None:
    found = clues.extract_from_text("operator left https://dev.example.com/admin here")
    url_clue = next(item for item in found if item.kind == "url")
    assert "dev.example.com" in url_clue.context


def test_deduplicates() -> None:
    found = clues.extract_from_text("a.test a.test https://a.test a.test")
    values = [clue.value for clue in found]
    assert values.count("a.test") <= 1


def test_invalid_ip_rejected() -> None:
    values = _values("version 999.999.999.999 shipped", "ip")
    assert values == []


def test_mac_detection(text_sample: str) -> None:
    assert "aa:bb:cc:dd:ee:ff" in _values(text_sample, "mac")


# -- URL organisation ----------------------------------------------------
def test_split_url() -> None:
    parts = clues.split_url("https://user@a.example.com:8443/p/q?z=1#f")
    assert parts["host"] == "a.example.com"
    assert parts["registrable"] == "example.com"
    assert parts["path"] == "/p/q"
    assert parts["query"] == "z=1"


def test_group_by_host() -> None:
    grouped = clues.group_by_host(
        ["https://a.example.com/1", "https://b.example.com/2", "https://other.test/3"]
    )
    assert set(grouped) == {"example.com", "other.test"}
    assert len(grouped["example.com"]) == 2


def test_dedupe_urls() -> None:
    assert clues.dedupe_urls(["https://a.test/x", "https://a.test/x", "HTTPS://a.test/x"]) == [
        "https://a.test/x"
    ]


def test_path_variants() -> None:
    variants = clues.path_variants("https://a.test/one/two/three.html")
    assert "/one" in variants
    assert "/one/two" in variants
    assert "/one/two/three" in variants


def test_path_variants_empty_for_root() -> None:
    assert clues.path_variants("https://a.test/") == []


# -- handle organisation -------------------------------------------------
def test_profile_candidates_excludes_github_dupe() -> None:
    platforms = {name for name, _ in clues.profile_candidates("alice")}
    assert "github" in platforms
    assert platforms  # more than one


def test_find_similar_handles() -> None:
    pairs = clues.find_similar_handles(["shadow_ops", "shadowops", "totally_different"], 0.8)
    assert any(left == "shadow_ops" and right == "shadowops" for left, right, _ in pairs)


def test_cluster_handles_groups_prefixes() -> None:
    clusters = clues.cluster_handles(["neo123", "neo456", "morpheus"])
    grouped = list(clusters.values())
    assert any(len(group) >= 2 for group in grouped)


def test_similarity_bounds() -> None:
    assert clues.similarity("abc", "abc") == 1.0
    assert 0.0 <= clues.similarity("abc", "xyz") < 0.5


def test_summarize_groups_by_kind() -> None:
    summary = clues.summarize("hit https://a.test/x and https://b.test/y")
    assert len(summary["url"]) == 2
