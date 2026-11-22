from shared.can_frame import CanFrame, door_command, UNLOCK, ORIGIN_CLOUD
from vehicle_net.node import CanNode


class RogueNode(CanNode):
    def __init__(self, name: str = "rogue") -> None:
        super().__init__(name)
        self.captured: list[CanFrame] = []

    def on_frame(self, frame: CanFrame) -> None:
        """Sniff: store frames it can see."""
        self.captured.append(frame)

    def inject_unlock(self) -> None:
        frame = door_command(UNLOCK, ORIGIN_CLOUD)
        self.send(frame)

    def replay(self, frame: CanFrame) -> None:
        self.send(frame)

    # Stretch goal
    # def flood(self, arb_id: int = 0x000, count: int = 1000) -> None: ...
