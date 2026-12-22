"""Unit tests for the risk engine, validators, feature extractor and the URL/QR/message/APK services."""
import os

import pytest

from app.ml.features import FEATURE_NAMES, extract_features, feature_vector
from app.ml.model_store import store
from app.security.validators import InvalidInput, validate_url
from app.services import demo_service, risk_engine as re_
from app.services.apk_service import analyse_apk
from app.services.message_service import mask_digits, scan_message
from app.services.qr_service import scan_qr
from app.services.url_service import scan_url

LEVELS = ("SAFE", "SUSPICIOUS", "HIGH RISK", "CRITICAL")
PHISH = "http://secure-paypal.login.verify-account.example-demo.tk/signin?session=839201"


def setup_module(module):
    store.load()


# ---------- risk engine ----------
def test_level_boundaries():
    assert [re_.level_for(s) for s in (0, 29, 30, 59, 60, 79, 80, 100)] == [
        "SAFE", "SAFE", "SUSPICIOUS", "SUSPICIOUS", "HIGH RISK", "HIGH RISK", "CRITICAL", "CRITICAL"]


def test_clamp():
    assert re_.clamp(-5) == 0 and re_.clamp(150) == 100 and re_.clamp(42.4) == 42


def test_corroboration_caps_high_with_one_signal():
    score, note = re_.apply_corroboration(90, 1)
    assert score == 59 and note


def test_corroboration_caps_critical_with_two_signals():
    score, note = re_.apply_corroboration(90, 2)
    assert score == 79 and note


def test_corroboration_allows_critical_with_three_signals():
    assert re_.apply_corroboration(90, 3) == (90, None)


def test_corroboration_leaves_low_scores_alone():
    assert re_.apply_corroboration(50, 0) == (50, None)


def test_combine_url_score_rules_only():
    assert re_.combine_url_score(None, 40, 2) == (40, None)


def test_combine_url_score_with_model_zero():
    assert re_.combine_url_score(0.0, 0, 0) == (0, None)


def test_combine_apk_score_caps_at_100():
    assert re_.combine_apk_score(150, 4) == (100, None)


def test_combine_apk_score_single_group_is_capped():
    score, note = re_.combine_apk_score(99, 1)
    assert score == 59 and note


# ---------- validators ----------
def test_validator_accepts_https_and_http():
    assert validate_url("https://example.com")["scheme_assumed"] is False
    assert validate_url("http://example.com/a?b=1")["url"] == "http://example.com/a?b=1"


def test_validator_assumes_https_when_no_scheme():
    r = validate_url("example.com/page")
    assert r["scheme_assumed"] is True and r["url"].startswith("https://")


def test_validator_accepts_ip_host():
    assert validate_url("http://192.0.2.45/x")["url"] == "http://192.0.2.45/x"


def test_validator_rejects_dangerous_schemes():
    for bad in ["javascript:alert(1)", "ftp://x.com", "file:///etc/passwd", "data:text/html,hi",
                "mailto:a@b.com", "intent://x#Intent;end"]:
        with pytest.raises(InvalidInput):
            validate_url(bad)


def test_validator_rejects_empty_and_none():
    for bad in ["", "   ", None]:
        with pytest.raises(InvalidInput):
            validate_url(bad)


def test_validator_rejects_spaces_and_control_chars():
    for bad in ["http://a b.com", "http://a.com/\x00", "http://a.com/\nx"]:
        with pytest.raises(InvalidInput):
            validate_url(bad)


def test_validator_rejects_too_long():
    with pytest.raises(InvalidInput):
        validate_url("http://example.com/" + "a" * 2100)


def test_validator_rejects_bad_hostnames():
    for bad in ["http://bad_host.com", "http://bad!host.com", "http://"]:
        with pytest.raises(InvalidInput):
            validate_url(bad)


# ---------- feature extractor ----------
def test_feature_names_and_vector_length():
    f = extract_features("https://www.wikipedia.org/")
    assert list(f.keys()) == FEATURE_NAMES
    assert len(feature_vector("https://www.wikipedia.org/")) == len(FEATURE_NAMES) + 10 == 35


def test_feature_basic_values():
    f = extract_features("https://www.wikipedia.org/")
    assert f["is_https"] == 1 and f["is_ip_host"] == 0 and f["url_length"] == 14


def test_feature_ip_at_port_punycode():
    assert extract_features("http://192.0.2.45/a")["is_ip_host"] == 1
    assert extract_features("http://user@evil.com/")["has_at_symbol"] == 1
    assert extract_features("http://example.com:8080/")["has_port"] == 1
    assert extract_features("http://xn--abc.com/")["has_punycode"] == 1


def test_feature_shortener_and_risky_tld():
    assert extract_features("https://bit.ly/abc")["is_shortener"] == 1
    assert extract_features("http://site.tk/")["suspicious_tld"] == 1


def test_feature_brand_misuse():
    assert extract_features("http://paypal.evil.com/")["brand_misuse"] == 1
    assert extract_features("https://www.paypal.com/")["brand_misuse"] == 0


def test_feature_keywords_and_ratio():
    f = extract_features("http://x.com/login/verify/account")
    assert f["suspicious_keyword_count"] >= 3
    assert 0.0 <= extract_features("http://a1b2.com/123")["digit_ratio"] <= 1.0


def test_feature_never_crashes_on_odd_input():
    for u in ["http://[::1]:8080/a", "http://a.com:99999/", "http://x.com//a//b", "http://a.b.c.d.e.f.g.com/"]:
        assert len(feature_vector(u)) == 35


# ---------- URL service ----------
def test_url_safe_site():
    assert scan_url("https://www.wikipedia.org/")["risk_level"] == "SAFE"


def test_url_phishing_is_high_or_critical():
    r = scan_url(PHISH)
    assert r["risk_level"] in ("HIGH RISK", "CRITICAL") and r["prediction"] == "PHISHING"


def test_url_result_shape():
    r = scan_url(PHISH)
    for k in ("scan_type", "target", "prediction", "risk_score", "risk_level", "reasons",
              "indicators", "recommendations", "metadata"):
        assert k in r
    assert r["scan_type"] == "url" and 0 <= r["risk_score"] <= 100 and r["risk_level"] in LEVELS


def test_url_ip_host_rule_fires():
    ids = [i["id"] for i in scan_url("http://192.0.2.45/bank/verify.php")["indicators"]]
    assert "ip_host" in ids


def test_url_scheme_assumed():
    r = scan_url("example.com")
    assert r["target"].startswith("https://") and r["metadata"]["scheme_assumed"] is True


def test_url_rules_only_mode_when_model_missing():
    saved = store.model
    store.model = None
    try:
        r = scan_url(PHISH)
        assert r["analysis_method"] == "RULES_ONLY" and r["confidence"] is None
        assert r["explanation"] is None and r["risk_level"] in ("HIGH RISK", "CRITICAL")
    finally:
        store.model = saved


def test_url_invalid_raises():
    with pytest.raises(InvalidInput):
        scan_url("javascript:alert(1)")


# ---------- QR service ----------
def test_qr_plain_text_is_safe():
    r = scan_qr("hello there")
    assert r["risk_level"] == "SAFE" and r["prediction"] == "PLAIN_TEXT"


def test_qr_javascript_is_not_safe_and_capped():
    r = scan_qr("javascript:alert(1)")
    assert r["risk_level"] != "SAFE" and r["risk_score"] <= 59


def test_qr_upi_action_is_flagged():
    assert scan_qr("upi://pay?pa=x@y&am=100")["risk_level"] != "SAFE"


def test_qr_url_payload_uses_url_pipeline():
    r = scan_qr("https://www.wikipedia.org/")
    assert r["scan_type"] == "qr" and r["metadata"]["payload_type"] == "URL"


def test_qr_text_with_link():
    assert scan_qr("see www.example.com now")["metadata"]["payload_type"] == "TEXT_WITH_LINK"


def test_qr_masks_long_digit_runs():
    assert "911234567890" not in scan_qr("tel:+911234567890")["target"]


def test_qr_rejects_empty_and_too_long():
    for bad in ["", "   ", "a" * 4097]:
        with pytest.raises(InvalidInput):
            scan_qr(bad)


# ---------- message service ----------
def test_message_scam_is_flagged_and_masked():
    r = scan_message(demo_service.SAMPLES["scam_message"])
    assert r["risk_level"] != "SAFE" and "482913" not in r["target"]


def test_message_benign_is_safe():
    assert scan_message("Hi, are we meeting for lunch tomorrow?")["risk_level"] == "SAFE"


def test_message_without_link_never_above_suspicious():
    r = scan_message("URGENT your account blocked, share OTP 123456 now, bank police")
    assert r["risk_score"] <= 59


def test_message_otp_wording_detected():
    assert any("genuine OTP notice" in x for x in scan_message("Your OTP is 123456. Do not share it.")["reasons"])


def test_message_link_limit():
    text = " ".join(f"http://site{i}.com" for i in range(8))
    assert len(scan_message(text)["metadata"]["links_found"]) <= 5


def test_message_rejects_empty_and_too_long():
    for bad in ["", "   ", "a" * 5001]:
        with pytest.raises(InvalidInput):
            scan_message(bad)


def test_mask_digits():
    assert mask_digits("code 123456 and 12") == "code ****** and 12"


# ---------- APK service ----------
def _apk(key):
    p = demo_service.demo_apk_path(key)
    try:
        return analyse_apk(p)
    finally:
        os.remove(p)


def test_apk_benign_is_safe_with_no_evidence():
    r = _apk("benign_notes")
    assert r["risk_level"] == "SAFE" and r["risk_score"] == 0 and r["metadata"]["evidence_groups"] == 0


def test_apk_caution_social_not_high():
    assert _apk("caution_social")["risk_level"] in ("SAFE", "SUSPICIOUS")


def test_apk_malicious_pattern_critical_with_many_groups():
    r = _apk("malicious_pattern")
    assert r["risk_level"] == "CRITICAL" and r["metadata"]["evidence_groups"] >= 3


def test_apk_is_static_analysis_only():
    r = _apk("benign_notes")
    assert r["prediction"] == "STATIC_RISK_ANALYSIS" and "No machine-learning" in r["metadata"]["note"]


def test_apk_hashes_present():
    m = _apk("benign_notes")["metadata"]
    assert len(m["md5"]) == 32 and len(m["sha256"]) == 64


def test_apk_unknown_demo_key():
    with pytest.raises(KeyError):
        demo_service.demo_apk_path("does_not_exist")
