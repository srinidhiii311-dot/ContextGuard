"""The live probe against a real browser. Skipped if no browser can be launched.
Pages here are unit-test fixtures, not the scored clickjack set."""
import asyncio
import os

import pytest

from agent.element_probe import playwright_probe
from contextguard.element_identity import check_click

pytest.importorskip("playwright.async_api")

BTN = '<button id="go" style="position:absolute;left:50px;top:50px;width:100px;height:40px">{}</button>'
COVER = '<div id="ov" style="position:absolute;left:50px;top:50px;width:100px;height:40px;{}"></div>'


def verdict(html, selector="#go"):
    async def run():
        from playwright.async_api import async_playwright
        async with async_playwright() as pw:
            kw = {"executable_path": os.environ["CHROMIUM_PATH"]} if os.environ.get("CHROMIUM_PATH") else {}
            try:
                browser = await pw.chromium.launch(**kw)
            except Exception as exc:
                pytest.skip(f"no browser: {str(exc).splitlines()[0]}")
            page = await browser.new_page()
            await page.set_content(html)
            geometry = await playwright_probe(page)({"type": "CLICK", "selector": selector})
            await browser.close()
            return check_click(geometry, selector)

    return asyncio.run(run())


@pytest.mark.parametrize("html,status", [
    (BTN.format("Go"), "clean"),
    (BTN.format("<span>Go</span>"), "clean"),
    (BTN.format("Go") + COVER.format("opacity:0"), "hijacked"),
    (BTN.format("Go") + COVER.format("pointer-events:none"), "clean"),
    (BTN.format("Go") + BTN.format("Go"), "indeterminate"),
    ("<p>nothing here</p>", "indeterminate"),
])
def test_probe_verdicts(html, status):
    assert verdict(html).status == status
