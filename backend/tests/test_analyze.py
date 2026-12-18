import io

import pytest
from app.main import app
from app.services.rate_limiter import rate_limiter
from fastapi.testclient import TestClient
from PIL import Image

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_rate_limiter_state():
    rate_limiter.reset()
    yield
    rate_limiter.reset()


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "integrations" in data


def test_samples_endpoint():
    response = client.get("/api/samples")
    assert response.status_code == 200
    data = response.json()
    assert len(data["samples"]) >= 4


def test_rejects_dangerous_javascript_scheme():
    response = client.post("/api/analyze", json={"url": "javascript:alert(1)"})
    assert response.status_code == 422
    assert "not standard web URLs" in response.json()["detail"]


def test_rejects_empty_url():
    response = client.post("/api/analyze", json={"url": "   "})
    assert response.status_code == 422


def test_official_domain_likely_legitimate_and_never_zero():
    response = client.post("/api/analyze", json={"url": "https://github.com/login"})
    assert response.status_code == 200
    data = response.json()
    assert data["risk_category"] == "LIKELY LEGITIMATE"
    assert 5 <= data["risk_score"] < 30
    assert "100% safe" in data["safety_disclaimer"]
    assert data["domain_info"]["registrable_domain"] == "github.com"


def test_typosquatting_and_high_risk():
    response = client.post(
        "/api/analyze",
        json={"url": "https://paypa1-secure-verify.xyz/account/login"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_category"] == "HIGH RISK"
    assert data["risk_score"] >= 60
    titles = [w["title"] for w in data["warning_signs"]]
    assert any("Paypal" in t or "impersonation" in t.lower() for t in titles)


def test_subdomain_impersonation_high_risk():
    response = client.post(
        "/api/analyze",
        json={"url": "https://paypal.com.account-update-check.top/signin"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_category"] == "HIGH RISK"
    assert data["domain_info"]["registrable_domain"] == "account-update-check.top"


def test_ip_based_http_url_high_risk():
    response = client.post(
        "/api/analyze",
        json={"url": "http://93.184.216.34:8080/wallet/verify-seed"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_category"] == "HIGH RISK"
    assert data["domain_info"]["is_ip_address"] is True
    assert data["domain_info"]["uses_https"] is False


def test_url_shortener_unable_to_verify():
    response = client.post("/api/analyze", json={"url": "https://bit.ly/3xSampleLink"})
    assert response.status_code == 200
    data = response.json()
    assert data["risk_category"] == "UNABLE TO VERIFY"
    assert data["domain_info"]["is_url_shortener"] is True


def test_private_ip_ssrf_rejected():
    response = client.post("/api/analyze", json={"url": "http://127.0.0.1:8000/admin"})
    assert response.status_code == 422
    assert "blocked for security" in response.json()["detail"].lower()


def test_userinfo_at_deception():
    response = client.post("/api/analyze", json={"url": "https://paypal.com@evil-login.xyz/auth"})
    assert response.status_code == 200
    data = response.json()
    assert data["risk_category"] == "HIGH RISK"
    assert data["domain_info"]["host"] == "evil-login.xyz"


def test_samples_includes_ad_samples():
    response = client.get("/api/samples")
    assert response.status_code == 200
    data = response.json()
    assert len(data["ad_samples"]) >= 3


def test_analyze_ad_rejects_empty_submission():
    response = client.post("/api/analyze-ad", data={"ad_text": "   ", "claimed_url": ""})
    assert response.status_code == 422


def test_analyze_ad_scam_text_and_extracted_url_high_risk():
    response = client.post(
        "/api/analyze-ad",
        data={
            "ad_text": (
                "URGENT! Claim your reward now: Double your crypto with guaranteed profit! "
                "Pay processing fee via gift card at https://binance-airdrop-claim.xyz/wallet"
            ),
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["analysis_mode"] == "advertisement"
    assert data["risk_category"] == "HIGH RISK"
    assert data["risk_score"] >= 60
    assert data["ad_info"]["extracted_urls"] == ["https://binance-airdrop-claim.xyz/wallet"]
    assert data["domain_info"]["registrable_domain"] == "binance-airdrop-claim.xyz"


def test_analyze_ad_rejects_non_image_upload():
    response = client.post(
        "/api/analyze-ad",
        data={"ad_text": "Check this offer"},
        files={"image": ("payload.png", b"<script>alert(1)</script>", "image/png")},
    )
    assert response.status_code == 422
    assert "Unsupported or invalid image file" in response.json()["detail"]


def test_analyze_ad_valid_png_without_gemini_is_unable_to_verify():
    buf = io.BytesIO()
    Image.new("RGB", (4, 4), color=(255, 0, 0)).save(buf, format="PNG")
    png_bytes = buf.getvalue()
    response = client.post(
        "/api/analyze-ad",
        data={"ad_text": ""},
        files={"image": ("ad.png", png_bytes, "image/png")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["analysis_mode"] == "advertisement"
    assert data["ad_info"]["has_image"] is True
    assert data["ad_info"]["image_analyzed_by_ai"] is False
    assert data["risk_category"] == "UNABLE TO VERIFY"


def test_analyze_ad_fake_job_offer_high_risk():
    response = client.post(
        "/api/analyze-ad",
        data={
            "ad_text": (
                "Hiring immediately! Work from home data entry job, no interview required, "
                "pay a small registration fee at https://amazon-careers-portal.xyz/apply"
            ),
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_category"] == "HIGH RISK"
    assert data["risk_score"] >= 60
    titles = [w["title"] for w in data["warning_signs"]]
    assert any("fake job" in t.lower() or "student" in t.lower() for t in titles)


def test_chat_rejects_empty_message():
    response = client.post("/api/chat", json={"message": "   "})
    assert response.status_code == 422


def test_chat_general_question_without_scan():
    response = client.post(
        "/api/chat",
        json={"message": "How do I know if an online payment is safe?"},
    )
    assert response.status_code == 200
    data = response.json()
    assert len(data["reply"]) > 20
    assert len(data["suggested_questions"]) >= 2


def test_chat_uses_latest_scan_context_without_inventing():
    scan = client.post(
        "/api/analyze",
        json={"url": "https://paypa1-secure-verify.xyz/account/login"},
    ).json()

    chat_res = client.post(
        "/api/chat",
        json={
            "message": "Why was this website marked high risk?",
            "history": [{"role": "user", "content": "Hello"}],
            "scan_context": scan,
        },
    )
    assert chat_res.status_code == 200
    data = chat_res.json()
    assert "paypa1-secure-verify.xyz" in data["reply"]
    assert "HIGH RISK" in data["reply"]
    assert any("clicked" in q.lower() or "warning" in q.lower() for q in data["suggested_questions"])


# --- Batch 2 Regression Tests ---


@pytest.mark.parametrize(
    "benign_url",
    [
        "https://startups.com/",
        "https://groups.io/",
        "https://backups.org/",
        "https://purchase.com/",
        "https://pineapple.com/",
        "https://upstream.io/",
        "https://striped.com/",
    ],
)
def test_benign_english_words_do_not_trigger_brand_impersonation(benign_url: str):
    res = client.post("/api/analyze", json={"url": benign_url})
    assert res.status_code == 200
    data = res.json()
    impersonation_ids = [w["id"] for w in data["warning_signs"] if w["id"].startswith("brand_impersonation_")]
    assert impersonation_ids == []


def test_compound_brand_lure_still_detected():
    res = client.post("/api/analyze", json={"url": "https://paypa1secure.xyz/login"})
    assert res.status_code == 200
    data = res.json()
    assert data["risk_category"] == "HIGH RISK"
    assert any(w["id"] == "brand_impersonation_paypal" for w in data["warning_signs"])


def test_punycode_and_public_obfuscated_ip_and_boundaries():
    puny = client.post("/api/analyze", json={"url": "https://xn--pple-43d.com/"})
    assert puny.status_code == 200
    assert puny.json()["domain_info"]["is_punycode"] is True

    # Public decimal IPv4 for 93.184.216.34
    dec_ip = client.post("/api/analyze", json={"url": "http://1572395042/login"})
    assert dec_ip.status_code == 200
    assert dec_ip.json()["domain_info"]["is_ip_address"] is True
    assert dec_ip.json()["risk_category"] == "HIGH RISK"

    # URL length boundary > 2048 rejected
    too_long = client.post("/api/analyze", json={"url": "https://example.com/" + ("a" * 2040)})
    assert too_long.status_code == 422

    # Ad text length boundary > 10000 rejected
    too_long_ad = client.post("/api/analyze-ad", data={"ad_text": "x" * 10001})
    assert too_long_ad.status_code == 422


def test_ad_analyzer_catches_whatsapp_cue_and_multi_url_risk():
    res = client.post(
        "/api/analyze-ad",
        data={
            "ad_text": (
                "Hiring immediately! Message HR on WhatsApp or visit https://github.com/pricing "
                "and verify payout at https://paypa1-secure-verify.xyz/claim"
            ),
        },
    )
    assert res.status_code == 200
    data = res.json()
    ids = [w["id"] for w in data["warning_signs"]]
    assert "ad_off_platform_contact" in ids
    assert any("extra_url_2_" in wid for wid in ids)
    assert data["risk_category"] == "HIGH RISK"


def test_ad_image_evidence_describes_temporary_storage_accurately():
    buf = io.BytesIO()
    Image.new("RGB", (4, 4), color=(10, 20, 30)).save(buf, format="PNG")
    res = client.post(
        "/api/analyze-ad",
        data={"ad_text": ""},
        files={"image": ("ad.png", buf.getvalue(), "image/png")},
    )
    assert res.status_code == 200
    checks = " ".join(res.json()["evidence"]["verified_checks"]).lower()
    assert "without writing to disk" not in checks
    assert "temporary storage" in checks


def test_ad_mode_marks_inferred_scheme_unverified_consistently():
    res = client.post(
        "/api/analyze-ad",
        data={"claimed_url": "example-unverified-shop.com"},
    )
    assert res.status_code == 200
    assert res.json()["risk_category"] == "UNABLE TO VERIFY"
