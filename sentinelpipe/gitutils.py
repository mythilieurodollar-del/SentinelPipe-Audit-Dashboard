"""
Module 1 helper - repository access through GitPython.

Collects exactly what a pre-commit hook needs: the ADDED lines of the staged
diff (so only new code is judged), the staged file list, and repo/commit info
for the audit log.
"""

import re
from pathlib import Path

try:
    import git
    from git.exc import InvalidGitRepositoryError, GitCommandError
except ImportError:           # GitPython missing - everything degrades gracefully
    git = None

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def get_repo(start: str = "."):
    """Return a GitPython Repo for the repository containing `start`, or None."""
    if git is None:
        return None
    try:
        return git.Repo(start, search_parent_directories=True)
    except (InvalidGitRepositoryError, Exception):
        return None


def repo_info(repo, staged: bool = False):
    """(repo_name, commit_hash) for the audit log."""
    if repo is None:
        return Path.cwd().name, "n/a"
    name = Path(repo.working_tree_dir).name
    try:
        head = repo.head.commit.hexsha[:7]
    except (ValueError, Exception):
        head = "no-commits"
    return name, (f"{head}+staged" if staged else head)


def _diff_cached(repo, *extra):
    return repo.git.execute(["git", "-c", "core.quotepath=off", "diff", "--cached", "--no-color",
                             "--diff-filter=ACM", *extra])


def staged_files(repo):
    out = _diff_cached(repo, "--name-only")
    return [line for line in out.splitlines() if line.strip()]


def changed_files(repo, base=None):
    """Return paths changed between a base ref and HEAD, plus working-tree changes."""
    if repo is None:
        return []

    candidates = []
    if base:
        candidates.append(base)
        candidates.append(f"origin/{base}")
    candidates.extend(["main", "master", "origin/main", "origin/master", "HEAD~1", "HEAD"])

    resolved = None
    for candidate in candidates:
        try:
            resolved = repo.commit(candidate)
            break
        except (GitCommandError, ValueError, Exception):
            continue
    if resolved is None:
        return []

    paths = set()
    try:
        merge_base = repo.git.execute(["git", "merge-base", resolved.hexsha, "HEAD"]).strip()
        if merge_base:
            out = repo.git.execute(["git", "diff", "--name-only", "--diff-filter=ACM", merge_base, "HEAD"])
            for line in out.splitlines():
                if line.strip():
                    paths.add(line.strip().replace("\\", "/"))
    except (GitCommandError, Exception):
        pass

    for args in (("diff", "--name-only", "--diff-filter=ACM", "HEAD"),
                 ("diff", "--cached", "--name-only", "--diff-filter=ACM")):
        try:
            out = repo.git.execute(["git", *args])
            for line in out.splitlines():
                if line.strip():
                    paths.add(line.strip().replace("\\", "/"))
        except (GitCommandError, Exception):
            pass
    try:
        out = repo.git.execute(["git", "ls-files", "--others", "--exclude-standard"])
        for line in out.splitlines():
            if line.strip():
                paths.add(line.strip().replace("\\", "/"))
    except (GitCommandError, Exception):
        pass
    return sorted(paths)


def staged_added_lines(repo):
    """
    Parse `git diff --cached -U0` into {file: [(line_number, text), ...]} containing
    only lines the commit ADDS. Works even before the first commit exists.
    """
    out = _diff_cached(repo, "-U0")
    result, current, lineno = {}, None, 0
    for raw in out.splitlines():
        if raw.startswith("+++ "):
            target = raw[4:].strip()
            current = target[2:] if target.startswith("b/") else None
            if current:
                result.setdefault(current, [])
        elif raw.startswith("@@"):
            m = _HUNK.match(raw)
            lineno = int(m.group(1)) if m else 0
        elif current and raw.startswith("+") and not raw.startswith("+++"):
            result[current].append((lineno, raw[1:]))
            lineno += 1
    return result
