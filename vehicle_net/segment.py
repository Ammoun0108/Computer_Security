from typing import TYPE_CHECKING
from shared.can_frame import CanFrame

if TYPE_CHECKING:
    from .node import CanNode


class CanSegment:
    def __init__(self, name: str) -> None:
        self.name = name
        self._nodes: list["CanNode"] = []
        self._history: list[CanFrame] = []

    def attach(self, node: "CanNode") -> None:
        if node in self._nodes:
            raise ValueError(f"Node {node.name} is already attached to segment {self.name}")
        self._nodes.append(node)
        if node.segment is not self:
            node.segment = self

    def broadcast(self, frame: CanFrame, sender: "CanNode | None") -> None:
        """Record in history, deliver to every node except the sender.
        Synchronous: returns after delivery finishes."""
        self._history.append(frame)
        for node in self._nodes:
            if sender is None or node is not sender:
                node.on_frame(frame)

    def history(self) -> list[CanFrame]:
        return list(self._history)
