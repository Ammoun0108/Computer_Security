from typing import TYPE_CHECKING
from shared.can_frame import CanFrame

if TYPE_CHECKING:
    from .node import CanNode


class CanSegment:
    def __init__(self, name: str) -> None:
        self.name = name
        self._nodes: list["CanNode"] = []
        self._history: list[CanFrame] = []
        # Bus guardians (e.g. the gateway in tamper-guard mode) may destroy a frame
        # while it is being transmitted, as a real node does with a CAN error frame.
        self._guards: list = []
        self.vetoed: list[CanFrame] = []
        self.max_history: int | None = None

    def attach(self, node: "CanNode") -> None:
        if node in self._nodes:
            raise ValueError(f"Node {node.name} is already attached to segment {self.name}")
        self._nodes.append(node)
        if node.segment is not self:
            node.segment = self

    def detach(self, node: "CanNode") -> None:
        """Unplug a node (e.g. a thief disconnecting the headlight module)."""
        if node in self._nodes:
            self._nodes.remove(node)
        if node.segment is self:
            node.segment = None

    def add_guard(self, guard) -> None:
        """guard.veto(frame, sender, segment) -> bool; True destroys the frame."""
        self._guards.append(guard)

    def nodes(self) -> list["CanNode"]:
        return list(self._nodes)

    def broadcast(self, frame: CanFrame, sender: "CanNode | None") -> None:
        """Record in history, deliver to every node except the sender.
        Synchronous: returns after delivery finishes."""
        for guard in self._guards:
            if guard.veto(frame, sender, self):
                self.vetoed.append(frame)
                return
        self._history.append(frame)
        if self.max_history is not None and len(self._history) > self.max_history:
            del self._history[: len(self._history) - self.max_history]
        for node in self._nodes:
            if sender is None or node is not sender:
                node.on_frame(frame)

    def history(self) -> list[CanFrame]:
        return list(self._history)
