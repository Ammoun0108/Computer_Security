import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from vehicle_net.network import VehicleNetwork
from vehicle_net.modes import SecurityMode
from vehicle_net.sim_clock import SimClock
from shared.security_events import ListSink
from shared.can_frame import door_command, UNLOCK, ORIGIN_CLOUD


def main() -> None:
    clock = SimClock(0.0)
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink)

    net.speed_sender.set_speed(0)
    net.speed_sender.broadcast()

    clock.advance(0.05)
    net.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))

    print("GATEWAY_STATS:", net.gateway.stats())
    print("BODY_SEGMENT_HISTORY:", [(hex(f.arb_id), f.data.hex(), f.sender) for f in net.segment("body").history()])
    print("EMITTED_EVENTS:")
    for e in sink.events:
        print(f"time={e.time}, comp={e.component}, action={e.action}, outcome={e.outcome}, reason={e.reason}")


if __name__ == "__main__":
    main()
