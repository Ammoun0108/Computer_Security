from shared.can_frame import CanFrame


class CanSegment:
    def __init__(self, name: str) -> None:
        self.name = name
        self._nodes: list["CanNode"] = []
        self._history: list[CanFrame] = []

    def attach(self, node: "CanNode") -> None: ...

    def broadcast(self, frame: CanFrame, sender: "CanNode") -> None:
        """Record in history, deliver to every node except the sender.
        Synchronous: returns after delivery finishes."""
        ...

    def history(self) -> list[CanFrame]: ...

    # Stretch goal (flood attack)
    # def enqueue(self, frame, sender): ...
    # def arbitrate(self): """Deliver lowest arb_id first.""" ...