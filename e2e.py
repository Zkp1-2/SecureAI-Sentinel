"""Run against a disposable local workspace with a test admin account."""

import json
import os
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("CHROME_BIN"))
    page = browser.new_page(viewport={"width": 1440, "height": 980})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(15000)
    page.goto("http://127.0.0.1:5173")
    page.get_by_label("Username").fill("tester")
    page.get_by_label("Password").fill(os.environ["TEST_PASS"])

    def click(name):
        page.get_by_role("button", name=name, exact=True).click()

    def download(name):
        with page.expect_download() as event:
            click(name)
        return event.value.path().read_bytes()

    with page.expect_response("**/api/login") as login:
        click("Sign in")
    assert login.value.ok, login.value.status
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
    assert b"CVE-2024-12345" in download("Download Markdown")
    assert json.loads(download("Download JSON"))["metadata"]["llm_mode"] == "disabled"
    click("Create Project")
    page.get_by_text("Created project #").wait_for()
    click("Save")
    page.get_by_text("Active saved analysis: #").wait_for()
    click("Remediation")
    page.get_by_label("Saved analysis").select_option(index=1)
    page.locator('select[name="asset_id"]').select_option(label="Local QA")
    page.get_by_label("Owner").fill("QA owner")
    page.get_by_label("Due date").fill("2030-01-01")
    click("Create task")
    page.get_by_text("QA owner", exact=True).wait_for()
    click("Copilot")
    page.get_by_label("Saved analysis").select_option(index=1)
    page.get_by_label("Question").fill("Explain the risk")
    click("Ask")
    page.get_by_text("Related references").wait_for()
    click("Reports")
    assert download("Export CSV").startswith(b"ID,Title,Severity,Score,Created")
    assert len(json.loads(download("Export JSON"))) >= 1
    assert download("Export PDF").startswith(b"%PDF")
    click("Overview")
    click("Sign out")
    page.get_by_label("Username").wait_for()
    assert not errors, errors
    print("PASS: sign in, asset, analysis, CVE deduplication, save, task, Copilot, exports, sign out")
    browser.close()
