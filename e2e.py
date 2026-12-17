"""Run against a disposable local workspace with a test admin account."""

import os
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("CHROME_BIN"))
    page = browser.new_page(viewport={"width": 1440, "height": 980})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(7000)
    page.goto("http://127.0.0.1:5173")
    page.get_by_label("Username").fill("tester")
    page.get_by_label("Password").fill(os.environ["TEST_PASS"])

    def click(name):
        page.get_by_role("button", name=name, exact=True).click()

    click("Sign in")
    click("Assets")
    page.get_by_label("Asset name").fill("Local QA")
    click("Add asset")
    page.get_by_text("Local QA", exact=True).first.wait_for()
    click("Analyze")
    page.locator("textarea").first.fill(
        "Review outdated dependency CVE-2024-12345 CVE-2024-12345"
    )
    click("Run Multi-Agent Analysis")
    page.locator(".review-queue").wait_for()
    assert page.locator(".review-queue tbody tr").count() == 1
    click("Overview")
    click("Sign out")
    page.get_by_label("Username").wait_for()
    assert not errors, errors
    print("PASS: sign in, asset creation, analysis, CVE deduplication, sign out")
    browser.close()
