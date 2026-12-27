"""Changes to LFIHunt made when the image is built. Every replacement has to match, so an upstream
change fails the build instead of quietly undoing one of them."""
from pathlib import Path

ROOT = Path("/opt/LFIHunt")


def patch(name, *pairs):
    path = ROOT / name
    text = path.read_text(encoding="utf-8")
    for old, new in pairs:
        if old not in text:
            raise SystemExit(f"{name}: the text to patch is not there: {old!r}")
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


# The batch scanner asks before its last two checks, and without a terminal the question is a crash. Path
# traversal, the plain form of this bug, always runs. The PEAR check writes a PHP file on the target, so
# it never does.
patch("scanner.py", ("        proceed = prompt(HTML(f'<b><ansired>\\nRunning {checker_class.__name__} can take a while. "
                     "Do you want to proceed? </ansired></b>'), default='N')",
                     "        proceed = 'y' if checker_class is LFIChecker else 'n'"))

# The path traversal check called any page of an unusual length vulnerable, which is every page that
# repeats its input. It now needs the content of one of the two files it asks for. The short word list
# holds both, and keeps the check at about 600 requests instead of 9500.
patch("core/LFIChecker.py",
      ("import random\n", "import random\nimport re\n"),
      ("            # ('/etc/passwd'", "            ('/etc/passwd'"),
      ("            # ('/Windows/", "            ('/Windows/"),
      ("wordlist_path('big.txt')", "wordlist_path('mini.txt')"),
      ("if file_regex and file_regex.search(response_text):",
       "if any(proof.search(response_text) for _, proof in self.LFI_TEST_FILES):"),
      ("                    lfi_detected = True\n                    self.param_name = param_name\n\n"
       "                if lfi_detected:", "\n                if lfi_detected:"),
      # A target that stops answering ends the check with a message instead of hanging it or crashing it.
      ("verify=False)", "verify=False, timeout=10)"),
      ("requests.exceptions.ConnectionError", "requests.exceptions.RequestException"),
      ("max_workers=100", "max_workers=20"))
