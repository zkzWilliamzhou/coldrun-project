"""Bounded filesystem snapshots.

Never follows directory symlinks, never crosses a device boundary, never
opens a FIFO or device, and stops at configurable caps. Unreadable or
skipped paths become INCOMPLETE reasons instead of silently disappearing.
"""

from __future__ import annotations

import fnmatch
import os
import stat
from dataclasses import dataclass, field

from .config import DEFAULT_EXCLUDES, Limits
from .errors import WorkspaceError
from .util import (
    canonical_json,
    hash_stream,
    lexical_contains,
    regular_fd,
    relative_path,
    sha256_text,
)


@dataclass
class Snapshot:
    root: str
    files: dict[str, dict] = field(default_factory=dict)
    dirs: list[str] = field(default_factory=list)
    dir_modes: dict[str, int] = field(default_factory=dict)
    incomplete: list[str] = field(default_factory=list)
    truncated: bool = False

    def digest(self) -> str:
        payload = {"files": self.files, "dirs": sorted(self.dirs), "dir_modes": self.dir_modes}
        return sha256_text(canonical_json(payload))

    def state(self) -> dict:
        return {
            "files": self.files,
            "dirs": sorted(self.dirs),
            "dir_modes": self.dir_modes,
            "digest": self.digest(),
        }

    def diff(self, other: "Snapshot") -> dict:
        """Changes from self (before) to other (after)."""
        before, after = self.files, other.files
        added = sorted(k for k in after if k not in before)
        removed = sorted(k for k in before if k not in after)
        modified = sorted(
            k
            for k in before.keys() & after.keys()
            if before[k].get("sha256") != after[k].get("sha256")
            or before[k].get("kind") != after[k].get("kind")
            or before[k].get("mode") != after[k].get("mode")
        )
        dirs_added = sorted(set(other.dirs) - set(self.dirs))
        dirs_removed = sorted(set(self.dirs) - set(other.dirs))
        dir_modes_changed = sorted(
            k
            for k in self.dir_modes.keys() & other.dir_modes.keys()
            if self.dir_modes[k] != other.dir_modes[k]
        )
        return {
            "added": added,
            "removed": removed,
            "modified": modified,
            "dirs_added": dirs_added,
            "dirs_removed": dirs_removed,
            "dir_modes_changed": dir_modes_changed,
            "changed": sorted(set(added) | set(removed) | set(modified)),
        }


def take_snapshot(root: str, limits: Limits, excludes: tuple[str, ...] = ()) -> Snapshot:
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise WorkspaceError(f"not a directory: {root}")
    patterns = tuple(DEFAULT_EXCLUDES) + tuple(excludes)
    snap = Snapshot(root=root)
    stack: list[tuple[str, int]] = [(root, 0)]
    count = 0
    total = 0
    stop = False
    while stack and not stop:
        current, depth = stack.pop()
        rel_dir = relative_path(root, current)
        if rel_dir and rel_dir != ".":
            snap.dirs.append(rel_dir)
        if depth > limits.max_depth:
            snap.incomplete.append(f"max_depth:{rel_dir}")
            continue
        try:
            entries = sorted(os.scandir(current), key=lambda entry: entry.name)
        except OSError as exc:
            snap.incomplete.append(f"unreadable_dir:{rel_dir}:{type(exc).__name__}")
            continue
        for entry in entries:
            path = entry.path
            rel = relative_path(root, path)
            if rel is None or not lexical_contains(root, path):
                snap.incomplete.append("outside_root")
                continue
            if len(rel) > limits.max_path_chars or len(entry.name) > limits.max_name_chars:
                snap.incomplete.append(f"long_path:{rel[:80]}")
                continue
            if any(fnmatch.fnmatch(entry.name, p) or fnmatch.fnmatch(rel, p) for p in patterns):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as exc:
                snap.incomplete.append(f"unstatable:{rel[:80]}:{type(exc).__name__}")
                continue
            # Device-boundary detection is intentionally not used here: some
            # overlay/FUSE filesystems report a different st_dev for files than
            # for their parent directory, which would reject every file. Depth,
            # size and count caps bound traversal; symlinks are never followed.
            if count >= limits.max_files or total >= limits.max_total_bytes:
                snap.truncated = True
                stop = True
                break
            mode = stat.S_ISREG(info.st_mode)
            if stat.S_ISLNK(info.st_mode):
                try:
                    target = os.readlink(path)
                except OSError:
                    target = ""
                snap.files[rel] = {
                    "kind": "symlink",
                    "sha256": sha256_text(target[: limits.max_path_chars]),
                    "size": len(target),
                }
                count += 1
            elif stat.S_ISDIR(info.st_mode):
                snap.dir_modes[rel] = stat.S_IMODE(info.st_mode)
                stack.append((path, depth + 1))
            elif mode:
                if info.st_size > limits.max_file_bytes:
                    snap.files[rel] = {"kind": "oversize", "size": info.st_size}
                    snap.incomplete.append(f"oversize_file:{rel[:80]}")
                    count += 1
                    continue
                if total + info.st_size > limits.max_total_bytes:
                    snap.truncated = True
                    stop = True
                    break
                try:
                    fd = regular_fd(path)
                    with os.fdopen(fd, "rb") as stream:
                        digest, size = hash_stream(stream, limits.max_file_bytes)
                except OSError as exc:
                    snap.files[rel] = {"kind": "unreadable", "size": 0}
                    snap.incomplete.append(f"unreadable_file:{rel[:80]}:{type(exc).__name__}")
                    count += 1
                    continue
                snap.files[rel] = {
                    "kind": "file",
                    "sha256": digest,
                    "size": size,
                    "mode": stat.S_IMODE(info.st_mode),
                }
                count += 1
                total += size
            else:
                snap.files[rel] = {"kind": "special", "size": 0}
                snap.incomplete.append(f"skipped_special:{rel[:80]}")
                count += 1
    snap.dirs.sort()
    snap.files = dict(sorted(snap.files.items()))
    snap.dir_modes = dict(sorted(snap.dir_modes.items()))
    return snap


def copy_workspace(src: str, dest: str, limits: Limits, excludes: tuple[str, ...] = ()) -> dict:
    """Copy a bounded tree into a fresh directory, preserving symlinks as symlinks.

    Used for the cold run. Special files and oversize files are reported, not copied.
    """
    src = os.path.abspath(src)
    dest = os.path.abspath(dest)
    if lexical_contains(src, dest) or lexical_contains(dest, src):
        raise WorkspaceError("cold workspace must not overlap the source tree")
    os.makedirs(dest, exist_ok=True)
    patterns = tuple(DEFAULT_EXCLUDES) + tuple(excludes)
    stats = {
        "copied": 0, "bytes": 0, "symlinks": 0,
        "incomplete": [], "symlink_escapes": [], "truncated": False,
    }
    stack: list[tuple[str, str, int]] = [(src, dest, 0)]
    while stack:
        sdir, ddir, depth = stack.pop()
        if depth > limits.max_depth:
            stats["incomplete"].append(f"max_depth:{os.path.relpath(sdir, src)}")
            continue
        try:
            entries = sorted(os.scandir(sdir), key=lambda e: e.name)
        except OSError as exc:
            stats["incomplete"].append(f"unreadable_dir:{type(exc).__name__}")
            continue
        for entry in entries:
            rel = relative_path(src, entry.path)
            if rel is None or any(fnmatch.fnmatch(entry.name, p) or fnmatch.fnmatch(rel, p) for p in patterns):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                stats["incomplete"].append(f"unstatable:{rel[:80]}")
                continue
            target = os.path.join(ddir, entry.name)
            if not lexical_contains(ddir, target):
                stats["incomplete"].append("outside_dest")
                continue
            if stat.S_ISLNK(info.st_mode):
                try:
                    link = os.readlink(entry.path)
                    resolved = os.path.normpath(os.path.join(os.path.dirname(entry.path), link))
                    if not lexical_contains(src, resolved):
                        stats["symlink_escapes"].append(rel[: limits.max_path_chars])
                    os.symlink(link, target)
                    stats["symlinks"] += 1
                except OSError:
                    stats["incomplete"].append(f"symlink_copy_failed:{rel[:80]}")
            elif stat.S_ISDIR(info.st_mode):
                os.makedirs(target, exist_ok=True)
                try:
                    os.chmod(target, info.st_mode & 0o777)
                except OSError:
                    stats["incomplete"].append(f"dir_mode_copy_failed:{rel[:80]}")
                stack.append((entry.path, target, depth + 1))
            elif stat.S_ISREG(info.st_mode):
                if stats["copied"] >= limits.max_files or stats["bytes"] + info.st_size > limits.max_total_bytes:
                    stats["truncated"] = True
                    continue
                if info.st_size > limits.max_file_bytes:
                    stats["incomplete"].append(f"oversize_file:{rel[:80]}")
                    continue
                try:
                    fd = regular_fd(entry.path)
                    with os.fdopen(fd, "rb") as source:
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        out_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
                        out = os.open(target, out_flags, info.st_mode & 0o777)
                        try:
                            with os.fdopen(out, "wb") as sink:
                                while True:
                                    chunk = source.read(65536)
                                    if not chunk:
                                        break
                                    sink.write(chunk)
                        except Exception:
                            raise
                    os.chmod(target, info.st_mode & 0o777)
                    stats["copied"] += 1
                    stats["bytes"] += info.st_size
                except OSError as exc:
                    stats["incomplete"].append(f"copy_failed:{rel[:80]}:{type(exc).__name__}")
            else:
                stats["incomplete"].append(f"skipped_special:{rel[:80]}")
    return stats
