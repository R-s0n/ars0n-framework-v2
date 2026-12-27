"""Changes to xssFuzz made when the image is built. Every replacement has to match, so an upstream
change fails the build instead of quietly undoing one of them."""
from pathlib import Path

ROOT = Path("/app")


def patch(name, *pairs):
    path = ROOT / name
    text = path.read_text(encoding="utf-8")
    for old, new in pairs:
        if text.count(old) != 1:
            raise SystemExit(f"{name}: the text to patch is not there once: {old!r}")
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


# The browser check started a browser for every payload and closed it only when an alert opened, so the
# container ran out of processes after a few payloads. It also ran one for each scan thread at once. A
# page that did not load was skipped in silence, and now the framework can read it. xssFuzz itself takes
# any certificate, so its browser does too, or a script that runs is never seen on such a site.
patch("validate.py",
      ("import time\n", "import threading\nimport time\n"),
      ("# Initialize the WebDriver (assuming Chrome)\n", "options.accept_insecure_certs = True\n"),
      ("def validate_js_alert(url):\n\n    driver = webdriver.Chrome(options=options)\n    try:\n",
       "browsers = threading.BoundedSemaphore(2)\n\n"
       "def validate_js_alert(url):\n"
       "    with browsers:\n"
       "        driver = webdriver.Chrome(options=options)\n"
       "        try:\n"
       "            return alert_opens(driver, url)\n"
       "        finally:\n"
       "            driver.quit()\n\n"
       "def alert_opens(driver, url):\n    try:\n"),
      ("            driver.quit()\n            return {'success':True,'url':url}\n",
       "            return {'success':True,'url':url}\n"),
      ("        #pass\n        print(e)\n",
       "        print(f\"[-] Browser check failed: {e}\")\n        return {'success':False,'url':url}\n"))
