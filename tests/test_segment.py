import pytest
from shared.can_frame import CanFrame
from vehicle_net.node import CanNode
from vehicle_net.segment import CanSegment


class _TestNode(CanNode):
    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.received: list[CanFrame] = []

    def on_frame(self, frame: CanFrame) -> None:
        self.received.append(frame)


def test_broadcast_delivers_to_all_except_sender():
    segment = CanSegment("test_seg")
    n1 = _TestNode("node1")
    n2 = _TestNode("node2")
    n3 = _TestNode("node3")

    n1.attach(segment)
    n2.attach(segment)
    n3.attach(segment)

    frame = CanFrame(arb_id=0x100, data=bytes([1, 2, 3]))
    n1.send(frame)

    assert len(n1.received) == 0
    assert len(n2.received) == 1
    assert len(n3.received) == 1
    assert n2.received[0].arb_id == 0x100
    assert n3.received[0].arb_id == 0x100


def test_broadcast_records_history():
    segment = CanSegment("test_seg")
    n1 = _TestNode("node1")
    n1.attach(segment)

    frame = CanFrame(arb_id=0x200, data=bytes([4, 5]))
    n1.send(frame)

    history = segment.history()
    assert len(history) == 1
    assert history[0].arb_id == 0x200
    assert history[0].sender == "node1"


def test_sender_field_set():
    segment = CanSegment("test_seg")
    n1 = _TestNode("node1")
    n2 = _TestNode("node2")
    n1.attach(segment)
    n2.attach(segment)

    frame = CanFrame(arb_id=0x300, data=bytes([9]))
    n1.send(frame)

    assert n2.received[0].sender == "node1"


def test_no_duplicate_attach():
    segment = CanSegment("test_seg")
    n1 = _TestNode("node1")
    n1.attach(segment)
    with pytest.raises(ValueError):
        n1.attach(segment)


def test_send_without_segment_raises():
    n1 = _TestNode("node1")
    frame = CanFrame(arb_id=0x100, data=bytes([]))
    with pytest.raises(RuntimeError):
        n1.send(frame)


def test_two_segments_isolated():
    seg1 = CanSegment("seg1")
    seg2 = CanSegment("seg2")
    n1 = _TestNode("node1")
    n2 = _TestNode("node2")

    n1.attach(seg1)
    n2.attach(seg2)

    frame = CanFrame(arb_id=0x100, data=bytes([1]))
    n1.send(frame)

    assert len(n1.received) == 0
    assert len(n2.received) == 0
    assert len(seg1.history()) == 1
    assert len(seg2.history()) == 0


def test_broadcast_sender_none_delivers_to_all():
    segment = CanSegment("test_seg")
    n1 = _TestNode("node1")
    n2 = _TestNode("node2")
    n1.attach(segment)
    n2.attach(segment)

    frame = CanFrame(arb_id=0x100, data=bytes([1]))
    segment.broadcast(frame, sender=None)

    assert len(n1.received) == 1
    assert len(n2.received) == 1
    assert len(segment.history()) == 1
