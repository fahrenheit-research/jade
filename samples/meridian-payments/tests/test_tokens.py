from services.api.app.tokens import issue_merchant_token


def test_token():
    assert issue_merchant_token('m_1').count('.') == 2
