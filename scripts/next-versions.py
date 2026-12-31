#!/usr/bin/env python3
"""Says which images need a new version, and which one.

Usage: scripts/next-versions.py [DIRECTORY]

Prints a line for each image: its name, its version, and "new" or "same". With
DIRECTORY, writes the release notes of the new ones there, as NAME.md.

An image has versions of its own, tagged NAME-vVERSION. It gets a new one when a
commit after the last tag changed what is in it, by the type of the commit:
"feat" the second number, "fix", "perf" and "build" the third. "!" after the type
says that users must act: the first number, or before 1.0 the second. The notes
show such commits first and in full, so their messages must say what to do.
Commits of other types change nothing for users and wait for the next release.
"""

import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIRST = (0, 1, 0)
IMAGES = {"ulna": "ulna-server", "ulna-api": "ulna-api", "ulna-admin": "ulna-admin"}
# Besides the programs and their parts in crates/.
ALSO = {"ulna-admin": ["web/"]}
ALL = ["packaging/container/Containerfile", "rust-toolchain.toml"]
TESTS = re.compile(r"/tests?/|/tests\.rs$|\.test\.ts$")
SUBJECT = re.compile(r"(?P<type>\w+)(\([^)]*\))?(?P<breaking>!)?: ")
PATCH, MINOR, MAJOR = 1, 2, 3
REPOSITORY = "https://github.com/pantyetta/ulna"
GUIDE = REPOSITORY + "/blob/{tag}/docs/guide/database.md#更新する"
TYPES = {"feat": MINOR, "fix": PATCH, "perf": PATCH, "build": PATCH}


def run(*command, cwd=ROOT):
    return subprocess.run(command, cwd=cwd, check=True, stdout=subprocess.PIPE, text=True).stdout


def last_version(image):
    tags = run("git", "tag", "--list", f"{image}-v*").split()
    versions = [re.fullmatch(rf"{image}-v(\d+)\.(\d+)\.(\d+)", tag) for tag in tags]
    return max((tuple(map(int, v.groups())) for v in versions if v), default=None)


def parts(crate, root):
    """The directories of our own crates that are linked, and all other libraries."""
    ours, others = set(), set()
    metadata = json.loads(run("cargo", "metadata", "--locked", "--no-deps", "--format-version=1", cwd=root))
    directories = {p["name"]: pathlib.Path(p["manifest_path"]).parent for p in metadata["packages"]}
    tree = run("cargo", "tree", "--locked", "-p", crate, "-e", "normal,build", "--prefix", "none", "-f", "{p} {f}", cwd=root)
    for line in filter(None, tree.splitlines()):
        name = line.split()[0]
        if name in directories:
            ours.add(f"{directories[name].relative_to(pathlib.Path(root).resolve())}/")
        else:
            others.add(line.removesuffix(" (*)"))
    return ours, others


def commits(tag):
    """Hash, subject, body and changed files of each commit after the tag."""
    log = run("git", "log", "--no-merges", "--name-only", "--format=%x1e%H%x1f%s%x1f%b%x1f", f"{tag}..HEAD")
    for entry in log.split("\x1e")[1:]:
        commit, subject, body, files = entry.split("\x1f")
        yield commit, subject, body, files.split()


def change(subject, body):
    match = SUBJECT.match(subject)
    if (match and match["breaking"]) or re.search(r"^BREAKING[ -]CHANGE: ", body, re.M):
        return MAJOR
    return TYPES.get(match["type"], 0) if match else 0


def bump(version, size):
    major, minor, patch = version
    if size == MAJOR and major > 0:
        return major + 1, 0, 0
    return (major, minor + 1, 0) if size >= MINOR else (major, minor, patch + 1)


def libraries_before(crate, tag):
    with tempfile.TemporaryDirectory() as directory:
        run("git", "worktree", "add", "--quiet", "--detach", directory, tag)
        try:
            return parts(crate, directory)[1]
        finally:
            run("git", "worktree", "remove", "--force", directory)


def plan(image, crate):
    """The version, and the size and message of each change in it, if any."""
    last = last_version(image)
    if last is None:
        return FIRST, [(MINOR, "First release", "")]
    tag = f"{image}-v{'.'.join(map(str, last))}"
    ours, libraries = parts(crate, ROOT)
    paths = (*ours, *ALSO.get(image, []), *ALL)
    size, notes = 0, []
    for commit, subject, body, files in commits(tag):
        if any(f.startswith(paths) and not TESTS.search(f) for f in files) and change(subject, body):
            size = max(size, change(subject, body))
            link = f"([{commit[:7]}]({REPOSITORY}/commit/{commit}))"
            notes.append((change(subject, body), f"{subject} {link}", body))
    if libraries != libraries_before(crate, tag):
        size = max(size, PATCH)
        notes.append((PATCH, "Other versions of libraries", ""))
    return (bump(last, size), notes) if size else (last, [])


def describe(notes, tag):
    """The release notes, with what users must act on first."""
    breaking = [f"### {subject}\n\n{body.strip()}".strip() for size, subject, body in notes if size == MAJOR]
    others = "\n".join(f"- {subject}" for size, subject, _ in notes if size != MAJOR)
    if not breaking:
        return others
    guide = f"Before you update, read [how to]({GUIDE.format(tag=tag)})."
    sections = ["## Breaking changes", guide, *breaking]
    return "\n\n".join(sections + (["## Other changes", others] if others else []))


def main():
    plans = {image: plan(image, crate) for image, crate in IMAGES.items()}
    versions = {image: ".".join(map(str, version)) for image, (version, _) in plans.items()}
    for image, (_, notes) in plans.items():
        print(image, versions[image], "new" if notes else "same")
        if notes and len(sys.argv) > 1:
            together = ", ".join(f"{name} {version}" for name, version in versions.items())
            tag, last = f"{image}-v{versions[image]}", last_version(image)
            text = describe(notes, tag)
            if last:
                before = f"{image}-v{'.'.join(map(str, last))}"
                text += f"\n\n[All commits since {before}]({REPOSITORY}/compare/{before}...{tag})"
            text += f"\n\nTested together: {together}\n"
            (pathlib.Path(sys.argv[1]) / f"{image}.md").write_text(text)


main()
