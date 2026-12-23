import io
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.main import app
from app.schemas.analysis import ReputationResult
from app.routes import analyze as analyze_routes
from app.services.rate_limiter import rate_limiter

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


def test_unverified_unknown_xyz_domain_is_not_labelled_legitimate():
    response = client.post("/api/analyze", json={"url": "https://juyd.kzakn.xyz/claim"})
    assert response.status_code == 200
    data = response.json()
    assert data["risk_category"] == "UNABLE TO VERIFY"
    assert data["risk_score"] >= 35
    assert any("high-abuse top-level domain" in w["title"].lower() for w in data["warning_signs"])


def test_high_abuse_tld_with_clean_reputation_is_not_likely_legitimate(monkeypatch):
    async def clean_reputation(**kwargs):
        return ReputationResult(
            status="checked_clean",
            verified=True,
            threat_types=[],
            summary="No known threat match.",
        )

    monkeypatch.setattr(analyze_routes, "check_url_reputation", clean_reputation)
    response = client.post("/api/analyze", json={"url": "https://juyd.kzakn.xyz/claim"})
    assert response.status_code == 200
    data = response.json()
    assert data["reputation"]["status"] == "checked_clean"
    assert data["risk_category"] == "UNABLE TO VERIFY"
    assert data["risk_score"] >= 35


def test_government_cash_benefit_message_with_unrelated_domain_is_high_risk():
    response = client.post(
        "/api/analyze-ad",
        data={
            "ad_text": (
                "PM Narendra Modi approved a cash benefit of ₹2,500 for all Indian citizens. "
                "Click the link below and instantly receive the cash benefit provided by the Government of India. "
                "Claim now at https://juyd.kzakn.xyz/claim"
            ),
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_category"] == "HIGH RISK"
    assert data["risk_score"] >= 60
    assert any(
        "government cash-benefit impersonation" in w["title"].lower()
        for w in data["warning_signs"]
    )


def test_government_benefit_message_on_recognized_gov_domain_not_flagged_as_impersonation():
    response = client.post(
        "/api/analyze-ad",
        data={
            "ad_text": (
                "Government of India information about a cash benefit for all citizens. "
                "Check the official information at https://india.gov.in/"
            ),
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert not any(
        "government cash-benefit impersonation" in w["title"].lower()
        for w in data["warning_signs"]
    )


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



