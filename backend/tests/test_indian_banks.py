import pytest

from app.services.url_analyzer import analyze_url_patterns


@pytest.mark.parametrize(
    "url",
    [
        "https://www.sbi.co.in",
        "https://sbi.bank.in",
        "https://onlinesbi.sbi.bank.in",
        "https://onlinesbi.sbi",
        "https://www.hdfcbank.com",
        "https://www.hdfc.bank.in",
        "https://www.icicibank.com",
        "https://www.icici.bank.in",
    ],
)
def test_official_indian_bank_sites_are_not_flagged(url):
    result = analyze_url_patterns(url, check_dns=False)
    assert result.is_known_official_brand_domain
    assert result.warning_signs == []


@pytest.mark.parametrize(
    "url",
    [
        "https://icicibank-kyc-update.top/login",
        "https://hdfcbank.verify-user.xyz",
        "https://onlinesbi-reward.click",
    ],
)
def test_fake_indian_bank_sites_are_still_flagged(url):
    result = analyze_url_patterns(url, check_dns=False)
    assert not result.is_known_official_brand_domain
    assert result.warning_signs
