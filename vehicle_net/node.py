from abc import ABC, abstractmethod
from typing import TYPE_CHECKING
from shared.can_frame import CanFrame

if TYPE_CHECKING:
    from .segment import CanSegment


class CanNode(ABC):
    def __init__(self, name: str) -> None:
        self.name = name
        self.segment: "CanSegment | None" = None

    def attach(self, segment: "CanSegment") -> None:
        self.segment = segment
        segment.attach(self)

    def send(self, frame: CanFrame) -> None:
        """Stamp self.name as sender, then segment.broadcast(...)."""
        if self.segment is None:
            raise RuntimeError(f"Node {self.name} is not attached to any segment")
        stamped_frame = frame.with_sender(self.name)
        self.segment.broadcast(stamped_frame, sender=self)

    @abstractmethod
    def on_frame(self, frame: CanFrame) -> None: ...
