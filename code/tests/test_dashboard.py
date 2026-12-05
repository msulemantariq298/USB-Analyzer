from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from usb_analyzer.api.main import app

DIST_DIR = Path(__file__).resolve().parent.parent / "usb_analyzer" / "api" / "static" / "dist"

FORBIDDEN_CDN_HOSTS = (
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
)


def _assert_security_headers(headers: object) -> None:
    hdrs = headers  # Starlette Headers mapping
    assert hdrs["X-Content-Type-Options"] == "nosniff"
    assert hdrs["X-Frame-Options"] == "DENY"
    assert hdrs["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert hdrs["Cross-Origin-Resource-Policy"] == "same-origin"
    vary = hdrs["Vary"]
    for tok in ("Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site"):
        assert tok in vary


def test_vite_dist_dashboard_served_offline_with_security_headers() -> None:
    assert (DIST_DIR / "index.html").is_file(), "Vite production dist/index.html must exist"
    assets_dir = DIST_DIR / "assets"
    assert assets_dir.is_dir()

    client = TestClient(app)
    response = client.get("/")
    assert response.status_code == 200
    _assert_security_headers(response.headers)

    html = response.text
    assert "USB Analyzer Dashboard" in html
    assert '<div id="root"></div>' in html
    assert 'href="/favicon.ico"' in html
    for bad_cdn in FORBIDDEN_CDN_HOSTS:
        assert bad_cdn not in html
    assert "http://" not in html
    assert "https://" not in html

    # Verify CSS asset linked from dist/index.html is served cleanly from /assets/*
    css_match = re.search(r'href="(/assets/[^"]+\.css)"', html)
    assert css_match is not None, "Expected compiled Vite CSS link in dist/index.html"
    css_resp = client.get(css_match.group(1))
    assert css_resp.status_code == 200
    _assert_security_headers(css_resp.headers)
    css_text = css_resp.text
    for bad_cdn in FORBIDDEN_CDN_HOSTS:
        assert bad_cdn not in css_text
    assert "Montserrat" in css_text
    assert "JetBrains Mono" in css_text
    css_lower = css_text.lower()
    assert "--loden-900:#1d422e" in css_lower or "--loden-900: #1d422e" in css_lower
    assert "--pachino-red:#f0422a" in css_lower or "--pachino-red: #f0422a" in css_lower
    assert "--sidebar-bg:#f6f2ea" in css_lower or "--sidebar-bg: #f6f2ea" in css_lower
    assert "--bg-app:#e8e0d2" in css_lower or "--bg-app: #e8e0d2" in css_lower
    assert "linear-gradient" not in css_lower
    assert "radial-gradient" not in css_lower
    assert "::-webkit-scrollbar" in css_text
    assert ".custom-menu-panel" in css_text
    assert ".custom-checkbox-box" in css_text
    assert ".seg-glider" in css_text
    assert "overscroll-behavior:contain" in css_text or "overscroll-behavior: contain" in css_text

    # Verify bundled local .woff2 fonts are served locally from /assets/*
    woff2_files = list(assets_dir.glob("*.woff2"))
    assert len(woff2_files) >= 10
    font_resp = client.get(f"/assets/{woff2_files[0].name}")
    assert font_resp.status_code == 200
    assert len(font_resp.content) > 1000
    _assert_security_headers(font_resp.headers)

    # Verify main JS bundle linked from dist/index.html and Wave 2 API integration markers
    js_match = re.search(r'src="(/assets/[^"]+\.js)"', html)
    assert js_match is not None, "Expected compiled Vite JS module script in dist/index.html"
    js_resp = client.get(js_match.group(1))
    assert js_resp.status_code == 200
    _assert_security_headers(js_resp.headers)

    all_js_text = "\n".join(p.read_text(encoding="utf-8") for p in assets_dir.glob("*.js"))
    for bad_cdn in FORBIDDEN_CDN_HOSTS:
        assert bad_cdn not in all_js_text
    assert "/auth/session" in all_js_text
    assert "X-CSRF-Token" in all_js_text
    assert "/ws/telemetry" in all_js_text
    assert "/ws/telemetry?token=" not in all_js_text
    assert "/summary" in all_js_text
    assert "/capabilities" in all_js_text
    assert "/quarantine" in all_js_text
    assert "/events/integrity" in all_js_text
    assert "/database/backup" in all_js_text
    assert "/storage/results" in all_js_text
    assert "/reports/events.csv" in all_js_text
    assert "/reports/events.json" in all_js_text
    assert "/reports/incident/pdf" in all_js_text
    assert "File Forensic Inspection" in all_js_text
    assert "File Threat Assessment" not in all_js_text
    assert "runSimulation" not in all_js_text

    # Verify our frontend source code itself never uses dangerouslySetInnerHTML or innerHTML
    src_dir = Path(__file__).resolve().parent.parent / "frontend" / "src"
    for ts_file in src_dir.rglob("*.ts*"):
        src_text = ts_file.read_text(encoding="utf-8")
        assert "dangerouslySetInnerHTML" not in src_text
        assert ".innerHTML" not in src_text


def test_loden_favicon_and_security_headers() -> None:
    client = TestClient(app)
    fav = client.get("/favicon.ico")
    assert fav.status_code == 200
    _assert_security_headers(fav.headers)
    assert "image/svg+xml" in fav.headers["content-type"]
    assert "#1D422E" in fav.text
    assert "#1D4ED8" not in fav.text


def test_no_legacy_cdn_static_files_remain() -> None:
    static_root = DIST_DIR.parent
    assert not (static_root / "index.html").exists(), "Legacy static/index.html with CDN fonts must stay removed"
    for html_or_js in static_root.rglob("*"):
        if html_or_js.is_file() and html_or_js.suffix.lower() in {".html", ".css", ".js"}:
            text = html_or_js.read_text(encoding="utf-8", errors="replace")
            for bad_cdn in FORBIDDEN_CDN_HOSTS:
                assert bad_cdn not in text, f"Forbidden CDN host {bad_cdn} in {html_or_js}"

