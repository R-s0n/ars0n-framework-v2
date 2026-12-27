"""Changes to SSRFmap made when the image is built. Every replacement has to match, so an upstream
change fails the build instead of quietly undoing one of them."""
from pathlib import Path

ROOT = Path("/opt/SSRFmap")


def patch(name, old, new):
    path = ROOT / name
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise SystemExit(f"{name}: the text to patch is not there: {old!r}")
    path.write_text(text.replace(old, new), encoding="utf-8")


# SSRFmap writes its log and what it collects into its own folder, which belongs to root while the tool
# runs as ars0n, so it crashed on the first file it read. Both now go next to the request file, which is
# per scan and is removed by the framework afterwards.
patch("ssrfmap.py", 'log_file_path = str(Path(__file__).resolve().parent) + "/SSRFmap.log"',
      'log_file_path = args.reqfile + ".log"')
patch("ssrfmap.py", "    args.reqfile = os.path.abspath(args.reqfile)\n",
      "    args.reqfile = os.path.abspath(args.reqfile)\n"
      '    os.environ["SSRFMAP_LOOT"] = args.reqfile + ".loot"\n')
patch("core/utils.py", 'Path("loot")', 'Path(os.environ["SSRFMAP_LOOT"])')
patch("core/utils.py", "import socket\n", "import os\nimport socket\n")

# A request that gets no answer comes back as None. An address the target cannot reach is the normal
# case for the cloud modules, and it ended the whole run with a traceback.
for module in ("alibaba", "aws", "digitalocean", "gce", "readfiles"):
    patch(f"modules/{module}.py", "diff_text(r.text, default)",
          "diff_text(r.text if r is not None else default, default)")

# SSRFmap also exits 0 when not one request was answered. The last line says how many were, so the
# framework can tell "nothing there" from "nothing was tested".
patch("core/requester.py", "    def do_request(self, ", """    answered = 0
    failed = 0

    def do_request(self, *args, **kwargs):
        response = self._send_request(*args, **kwargs)
        if response is None:
            Requester.failed += 1
        else:
            Requester.answered += 1
        return response

    def _send_request(self, """)
patch("ssrfmap.py", "    ssrf = SSRF(args)\n", """    ssrf = SSRF(args)
    from core.requester import Requester

    print(f"\\n[INFO] Requests answered: {Requester.answered}, failed: {Requester.failed}")
""")
