"""Clock utilities reusing Member 5's SimClock."""
from typing import Callable

from vehicle_net.sim_clock import SimClock


def epoch_sim_clock(start: float = 1_700_000_000.0) -> tuple[SimClock, Callable[[], int]]:
    """Return a deterministic SimClock initialized at a realistic epoch plus an int adapter."""
    sim_clock = SimClock(start=start)
    return sim_clock, (lambda: int(sim_clock.now()))
