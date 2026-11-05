from shared.can_frame import CanFrame
from vehicle_net.node import CanNode


class RogueNode(CanNode):
    def __init__(self, name: str = "rogue") -> None:
        super().__init__(name)
        self.captured: list[CanFrame] = []

    def on_frame(self, frame: CanFrame) -> None:
        """Sniff: store frames it can see."""
        ...

    def inject_unlock(self) -> None: ...
    def replay(self, frame: CanFrame) -> None: ...

    # Stretch goal
    # def flood(self, arb_id: int = 0x000, count: int = 1000) -> None: ...