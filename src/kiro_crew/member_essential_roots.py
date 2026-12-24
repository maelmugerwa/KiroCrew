"""The open workspace roots of one member context root table."""

from __future__ import annotations

from pathlib import Path

_RootTable = tuple[list[Path], list[Path], dict[Path, Path]]

#: The last root table :func:`_open_workspaces` read, and its answer.
_open_workspaces_memo: tuple[_RootTable | None, list[Path]] = (None, [])


def _open_workspaces(table: _RootTable) -> list[Path]:
    """The resolved workspace roots of *table* that overlap no managed admin root.

    Worked out once per table: a document read checks many candidates against one.
    """
    global _open_workspaces_memo
    held, answer = _open_workspaces_memo
    if held is table:
        return answer
    roots, workspaces, resolved_roots = table
    answer = []
    for workspace in workspaces:
        workspace = resolved_roots[workspace]
        admin_overlap = False
        for admin in roots:
            admin = resolved_roots[admin]
            if admin.is_relative_to(workspace):
                admin_overlap = True
            elif workspace.is_relative_to(admin):
                top = workspace.relative_to(admin).parts[0].casefold()
                if top in {
                    "members",
                    "member-rules",
                    "member-records",
                    "backups",
                    "trust",
                } or top.startswith(("memory", "lessons")):
                    admin_overlap = True
        if not admin_overlap:
            answer.append(workspace)
    _open_workspaces_memo = (table, answer)
    return answer
