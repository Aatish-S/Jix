"""Searches over a call graph that is given as a neighbour function.

Pure Python (no Ghidra), so the logic is testable on its own; ghidra_analysis.py supplies the neighbour functions.
A node is any hashable value. ``neighbors(node)`` returns the nodes one step away, in a stable order.
"""

from __future__ import annotations

from typing import Callable, Hashable, Iterable

Node = Hashable
Neighbors = Callable[[Node], Iterable[Node]]
Stop = Callable[[], bool]


def _never() -> bool:
    return False


def bfs_paths(start: Node, is_goal: Callable[[Node], bool], neighbors: Neighbors, max_depth: int = 8,
              max_paths: int = 3, max_nodes: int = 20000, stop: Stop = _never) -> dict:
    """Shortest paths from ``start`` to the nearest goal node(s).

    Returns {"paths": [[start, ..., goal], ...], "explored": int, "truncated": bool, "reason": str | None}. All returned
    paths have the same (shortest) length. ``reason`` says why the search stopped early, if it did.
    """
    if is_goal(start):
        return {"paths": [[start]], "explored": 1, "truncated": False, "reason": None}
    dist = {start: 0}
    parents: dict = {start: []}
    frontier = [start]
    goals: list = []
    reason = None
    for depth in range(1, max_depth + 1):
        nxt: list = []
        for node in frontier:
            if stop():
                reason = "time limit"
                break
            if len(dist) >= max_nodes:
                reason = "node limit"
                break
            for m in neighbors(node):
                if m not in dist:
                    dist[m] = depth
                    parents[m] = [node]
                    nxt.append(m)
                elif dist[m] == depth and node not in parents[m]:
                    parents[m].append(node)
        goals = [m for m in nxt if is_goal(m)]
        if goals or reason or not nxt:
            break
        frontier = nxt
    else:
        reason = reason or "depth limit"
    paths: list = []

    def walk(node: Node, tail: list) -> None:
        if len(paths) >= max_paths:
            return
        if not parents[node]:
            paths.append([node] + tail)
            return
        for p in parents[node]:
            walk(p, [node] + tail)
            if len(paths) >= max_paths:
                return

    for g in goals:
        walk(g, [])
        if len(paths) >= max_paths:
            break
    return {"paths": paths, "explored": len(dist), "truncated": bool(reason), "reason": reason}


def call_tree(root: Node, neighbors: Neighbors, depth: int = 3, max_nodes: int = 80, stop: Stop = _never) -> dict:
    """Depth-first tree of everything reachable from ``root`` within ``depth`` steps.

    Returns {"lines": [(level, node, flag, hidden)], "truncated": bool, "reason": str | None}. ``flag`` is "" for a node
    whose children are shown, "seen" for one already expanded elsewhere, "cycle" for one that is its own ancestor.
    ``hidden`` is how many children were cut off by the depth limit.
    """
    lines: list = []
    expanded: set = set()
    ancestors: list = []
    state = {"reason": None}

    def visit(node: Node, level: int) -> bool:
        if stop():
            state["reason"] = "time limit"
            return False
        if len(lines) >= max_nodes:
            state["reason"] = "node limit"
            return False
        if node in ancestors:
            lines.append((level, node, "cycle", 0))
            return True
        if node in expanded:
            lines.append((level, node, "seen", 0))
            return True
        expanded.add(node)
        kids = list(neighbors(node))
        if level >= depth:
            lines.append((level, node, "", len(kids)))
            return True
        lines.append((level, node, "", 0))
        ancestors.append(node)
        try:
            for k in kids:
                if not visit(k, level + 1):
                    return False
        finally:
            ancestors.pop()
        return True

    visit(root, 0)
    return {"lines": lines, "truncated": state["reason"] is not None, "reason": state["reason"]}


def reachable(root: Node, neighbors: Neighbors, max_depth: int = 6, max_nodes: int = 5000, stop: Stop = _never) -> dict:
    """Breadth-first set of everything reachable from ``root``: {"order", "depth", "parent", "truncated", "reason"}.

    ``parent`` gives the shortest-path tree; follow it with :func:`path_to`.
    """
    depth = {root: 0}
    parent: dict = {root: None}
    order = [root]
    frontier = [root]
    reason = None
    for d in range(1, max_depth + 1):
        nxt: list = []
        for node in frontier:
            if stop():
                reason = "time limit"
                break
            if len(depth) >= max_nodes:
                reason = "node limit"
                break
            for m in neighbors(node):
                if m not in depth:
                    depth[m] = d
                    parent[m] = node
                    order.append(m)
                    nxt.append(m)
        if reason or not nxt:
            break
        frontier = nxt
    else:
        if frontier and any(m not in depth for n in frontier for m in neighbors(n)):  # something really was left unexplored
            reason = "depth limit"
    return {"order": order, "depth": depth, "parent": parent, "truncated": bool(reason), "reason": reason}


def path_to(parent: dict, node: Node) -> list:
    """The root-to-``node`` path in a ``parent`` map from :func:`reachable`."""
    out = []
    while node is not None:
        out.append(node)
        node = parent[node]
    return out[::-1]
