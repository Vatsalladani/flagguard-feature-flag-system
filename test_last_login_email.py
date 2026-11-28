"""
Verification test for Last Login Email helper and hardcoded credential removal.
"""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


def test_auth_frontend_security():
    print("=" * 60)
    print("VERIFYING CREDENTIAL PURGE & LAST LOGIN EMAIL HELPER")
    print("=" * 60)

    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    auth_js = (STATIC_DIR / "js" / "auth.js").read_text(encoding="utf-8")
    style_css = (STATIC_DIR / "css" / "style.css").read_text(encoding="utf-8")

    # 1. Verify completely deleted Admin Seed Credentials box
    assert "Admin Seed Credentials" not in index_html, "Found 'Admin Seed Credentials' in index.html!"
    assert "admin@flagguard.io" not in index_html, "Found 'admin@flagguard.io' in index.html!"
    assert "btn-autofill" not in index_html, "Found 'btn-autofill' in index.html!"
    assert "demo-credentials-banner" not in index_html, "Found demo-credentials-banner in index.html!"
    print("  ✓ Completely deleted hardcoded Admin Seed Credentials from static/index.html")

    assert "Admin Seed Credentials" not in auth_js, "Found 'Admin Seed Credentials' in auth.js!"
    assert "admin@flagguard.io" not in auth_js, "Found 'admin@flagguard.io' in auth.js!"
    assert "btn-autofill" not in auth_js, "Found 'btn-autofill' in auth.js!"
    print("  ✓ Completely deleted demo autofill handlers from static/js/auth.js")

    assert "demo-credentials-banner" not in style_css, "Found demo-credentials-banner in style.css!"
    assert "btn-autofill" not in style_css, "Found btn-autofill in style.css!"
    print("  ✓ Completely cleaned up demo credentials styles from static/css/style.css")

    # 2. Verify localStorage password security
    assert "localStorage.setItem" in auth_js
    # Ensure password is NEVER saved to localStorage
    assert "localStorage.setItem(\"password\"" not in auth_js
    assert "localStorage.setItem('password'" not in auth_js
    assert "localStorage.setItem(\"fg_password\"" not in auth_js
    assert "localStorage.setItem('fg_password'" not in auth_js
    print("  ✓ Verified: NEVER stores passwords in localStorage")

    # 3. Verify flagguard_last_login_email key
    assert 'const LAST_LOGIN_EMAIL_KEY = "flagguard_last_login_email"' in auth_js
    assert 'localStorage.setItem(LAST_LOGIN_EMAIL_KEY, email.trim())' in auth_js
    assert 'localStorage.removeItem(LAST_LOGIN_EMAIL_KEY)' in auth_js
    print("  ✓ Verified: Uses exact localStorage key 'flagguard_last_login_email'")

    # 4. Verify autocomplete attributes on forms and inputs
    assert 'autocomplete="email"' in index_html
    assert 'autocomplete="current-password"' in index_html
    assert 'id="form-register" style="display: none;" autocomplete="off"' in index_html
    assert 'autocomplete="new-password"' in index_html
    print("  ✓ Verified: HTML autocomplete attributes on Sign In & Create Account forms")

    # 5. Verify UI elements and interactions
    assert 'id="last-login-bar"' in index_html
    assert 'id="last-login-email-display"' in index_html
    assert 'id="btn-fill-last-email"' in index_html
    assert 'id="btn-clear-last-email"' in index_html
    assert '.last-login-bar' in style_css
    print("  ✓ Verified: Last login email UI elements and subtle dark SaaS styling")

    # 6. Verify tab-switch hiding behavior
    assert 'tabRegister.addEventListener("click"' in auth_js
    assert 'lastLoginBar.style.display = "none"' in auth_js
    print("  ✓ Verified: Bar hides immediately when switching to Create Account tab")

    print("\n" + "=" * 60)
    print("ALL FRONTEND SECURITY & LAST LOGIN TESTS PASSED (100%)!")
    print("=" * 60)


if __name__ == "__main__":
    test_auth_frontend_security()
