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
    health = page.request.get("http://127.0.0.1:8000/health").json()
    click("Assets")
    page.get_by_label("Asset name").fill("Inventory API")
    click("Add asset")
    page.get_by_text("Inventory API", exact=True).first.wait_for()
    click("Analyze")
    page.get_by_text("v" + health["version"], exact=True).wait_for()
    page.get_by_label("Case title").fill("Dependency review")
    editor = page.get_by_label("Vulnerability description")
    # A second run must still include the identifier beyond the 800-character preview.
    long_report = "Internal review notes. " * 40 + "Review outdated dependency CVE-2024-12345"
    editor.fill(long_report)
    for _ in range(2):
        with page.expect_response("**/api/analyze") as analysis:
            click("Run Multi-Agent Analysis")
        assert analysis.value.ok
        assert analysis.value.request.post_data_json["text"] == long_report
        page.locator(".review-queue").wait_for()
        assert editor.input_value() == long_report
    editor.fill("Review outdated dependency CVE-2024-12345 CVE-2024-12345")
    with page.expect_response("**/api/analyze") as final_analysis:
        click("Run Multi-Agent Analysis")
    assert final_analysis.value.ok
    page.locator(".review-queue").wait_for()
    assert page.locator(".review-queue tbody tr").count() == 1
    assert b"CVE-2024-12345" in download("Download Markdown")
    assert json.loads(download("Download JSON"))["metadata"]["llm_mode"] == "disabled"
    click("Create Project")
    page.get_by_text("Created project #").wait_for()
    click("Save")
    page.get_by_text("Active saved analysis: #").wait_for()
    if os.getenv("QA_ANALYSIS"):
        page.screenshot(path=os.environ["QA_ANALYSIS"], full_page=True)
    click("Remediation")
    page.get_by_label("Saved analysis").select_option(index=1)
    page.locator('select[name="asset_id"]').select_option(label="Inventory API")
    page.get_by_label("Owner").fill("Platform team")
    page.get_by_label("Due date").fill("2020-01-01")
    click("Create task")
    page.get_by_text("Platform team", exact=True).wait_for()
    click("Portfolio")
    page.locator(".filters select").first.select_option(label="Platform team")
    page.get_by_role("heading", name="Active tasks · 1").wait_for()
    if os.getenv("QA_PREVIEW"):
        page.screenshot(path=os.environ["QA_PREVIEW"], full_page=True)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.locator("body").evaluate("(el) => el.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 1440, "height": 980})
    page.get_by_label("Exposure").select_option(value="external")
    page.get_by_text("No tasks match this view.").wait_for()
    click("Reset filters")
    page.get_by_role("heading", name="Active tasks · 1").wait_for()
    page.locator(".score-chart button").first.click()
    page.get_by_text("No tasks match this view.").wait_for()
    click("Watch")
    page.get_by_text("Past due", exact=True).wait_for()
    click("Sessions")
    page.get_by_text("Current session").wait_for()
    click("Copilot")
    page.get_by_label("Saved analysis").select_option(index=1)
    page.get_by_label("Question").fill("Explain the risk")
    click("Ask")
    page.get_by_text("Related references").wait_for()
    page.get_by_label("Saved analysis").select_option(index=1)
    page.get_by_label("Question").fill("Delete this report")
    page.get_by_label("Use local AI").check()
    click("Ask")
    page.get_by_text("IntentGuard: write_request").wait_for()
    assert page.get_by_text("IntentGuard: write_request").count() == 1
    if os.getenv("TEST_LOCAL_AI") == "1":
        page.get_by_label("Saved analysis").select_option(index=1)
        page.get_by_label("Question").fill("Explain the risk in two sentences")
        page.get_by_label("Response language").select_option(value="vi")
        page.get_by_label("Use local AI").check()
        click("Ask")
        page.get_by_text("qwen2.5:3b · pgvector").wait_for(timeout=120000)
        assert not page.locator("article p").first.inner_text().isascii()
        print("PASS: local model + pgvector")
        if os.getenv("QA_COPILOT"):
            page.screenshot(path=os.environ["QA_COPILOT"], full_page=True)
    click("Reports")
    assert download("Export CSV").startswith(b"ID,Title,Severity,Score,Created")
    assert len(json.loads(download("Export JSON"))) >= 1
    assert download("Export PDF").startswith(b"%PDF")
    click("Decisions")
    page.get_by_label("Saved analysis").select_option(index=1)
    for field, value in (("cvss", "6.2"), ("epss", "0.25"), ("criticality", "3"), ("age_days", "10")):
        page.locator(f'input[name="{field}"]').fill(value)
    for field in ("kev", "exposed", "patch_available", "urgent"):
        page.locator(f'select[name="{field}"]').select_option(value="1")
    click("Record decision")
    page.get_by_text("Decision recorded for report").wait_for()
    assert page.get_by_role("button", name="Train and evaluate").is_disabled()
    assert b"6.2,0.25,1,3,1,1,10,1" in download("Export training CSV")
    click("Overview")
    with page.expect_response("**/api/session/current") as signout:
        click("Sign out")
    assert signout.value.ok
    page.get_by_label("Username").wait_for()
    assert not errors, errors
    print("PASS: sign in, asset, analysis, CVE deduplication, save, task, portfolio, Copilot, guard, exports, labels, sign out")
    browser.close()
