"""Build-time hardening of git-dumper 1.0.9's sanitize_file(), then a self-test.

git-dumper comments out "unsafe" keys in the downloaded .git/config before it runs `git checkout .`.
That config belongs to the scanned host, and a list of bad keys is never complete: the first pattern
missed indented keys (upstream issue #42), and the longer one that replaced it missed
`[protocol "ext"] allow = always` with a promisor remote on `ext::sh -c ...`, which git runs by itself
when it meets a missing object. So nothing from the host's config is kept: the file is replaced by one
written here, and the original is kept next to it under a name git does not read.

Fails the build if the upstream function is not found exactly once, so a changed wheel cannot silently
skip the patch.
"""
import importlib.util
import os
import pathlib
import subprocess
import tempfile

ANCHOR = '    assert os.path.isfile(filepath), "%s is not a file" % filepath\n\n    UNSAFE='
REPLACEMENT = """    assert os.path.isfile(filepath), "%s is not a file" % filepath

    with open(filepath, errors="replace") as f:
        original = f.read()
    with open(filepath + ".downloaded", "w") as f:
        f.write(original)
    sha256 = re.search(r"(?im)^\\s*objectformat\\s*=\\s*sha256\\s*$", original)
    with open(filepath, "w") as f:
        f.write("[core]\\n\\trepositoryformatversion = %d\\n\\tbare = false\\n" % (1 if sha256 else 0))
        if sha256:
            f.write("[extensions]\\n\\tobjectformat = sha256\\n")
    return

    UNSAFE="""

path = pathlib.Path(importlib.util.find_spec("git_dumper").origin)
source = path.read_text()
assert source.count(ANCHOR) == 1, "git_dumper.sanitize_file no longer matches the reviewed 1.0.9 source"
path.write_text(source.replace(ANCHOR, REPLACEMENT))

import git_dumper  # noqa: E402  (imported after patching on purpose)

sample = (
    "[core]\n"
    "\tfsmonitor = x\n"
    "  hooksPath = x\n"
    "[core] fsMonitor = x\n"
    '[protocol "ext"]\n'
    "\tallow = always\n"
    '[remote "origin"]\n'
    "\turl = ext::sh -c x\n"
    "\tpromisor = true\n"
    "\tpartialCloneFilter = blob:none\n"
    "[include]\n"
    "\tpath = x\n"
)
with tempfile.TemporaryDirectory() as tmp:
    config = os.path.join(tmp, "config")
    with open(config, "w") as f:
        f.write(sample)
    git_dumper.sanitize_file(config)
    listed = subprocess.run(
        ["git", "config", "--file", config, "--list"],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    kept = open(config + ".downloaded").read()
assert listed == ["core.repositoryformatversion=0", "core.bare=false"], "sanitize_file left keys active: %s" % listed
assert kept == sample, "the downloaded config was not kept for reading"
print("git-dumper sanitize_file hardened and self-tested")
