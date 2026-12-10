from __future__ import annotations

import uuid

from app.services.graph_updater import DesiredGraph


def test_node_flags_merge_independently_of_row_order() -> None:
    rg = uuid.uuid4()
    for rows in ([True, False], [False, True]):
        g = DesiredGraph()
        for flag in rows:
            g.node("resource:manual:r:vm", "resource", "vm", [rg], internet_facing=flag, sku=None)
        assert g.nodes["resource:manual:r:vm"].props == {"internet_facing": True}
