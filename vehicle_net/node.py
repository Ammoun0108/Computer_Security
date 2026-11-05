from abc import ABC, abstractmethod
from shared.can_frame import CanFrame


class CanNode(ABC):
    def __init__(self, name: str) -> None:
        self.name = name
        self.segment: "CanSegment | None" = None

    def attach(self, segment: "CanSegment") -> None: ...

    def send(self, frame: CanFrame) -> None:
        """Stamp self.name as sender, then segment.broadcast(...)."""
        ...

    @abstractmethod
    def on_frame(self, frame: CanFrame) -> None: ...