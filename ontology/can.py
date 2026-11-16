"""CAN bus ruleset.

The same shape as the ICS domains, pushed to its limit: CAN has not only no
authentication but no sender identity at all. A frame is an arbitration id and
some bytes, and any node can put any id on the wire. So the only evidence of a
source is the id itself, and the finding is that an id which has never appeared
on this bus just did — frame injection, or a fuzzer walking the id space.

Everything here gates on `rarity.novel`, exactly as Modbus does, and for the
same reason: on a vehicle bus every legitimate id is 100%-prevalent by design,
so the blended rarity score cannot separate a known id from an injected one.
Only novelty can, and it is binary.

Nothing is CRITICAL. Reading the bus cannot confirm that an injected id
actuates anything — that would mean transmitting — so the most an honest
passive finding can say is HIGH, and it says what would confirm it.
"""

from __future__ import annotations

from core.model import Severity
from core.score import Condition, Ontology, Rule

__all__ = ["CAN"]


CAN = Ontology(
    domain="can",
    rules=(
        Rule(
            id="can.injection.novel_id",
            title="Arbitration id never before seen on this bus",
            severity=Severity.HIGH,
            require=(
                Condition("rf.can_frame.data", ">=", 0.45),
                # The load-bearing gate. A bus has a fixed set of ids on fixed
                # cycles; a new one is injection or fuzzing. Gated on `novel`,
                # not the blended score, for the Modbus reason — every real id
                # is fully prevalent.
                Condition("rarity", ">=", 1.0, feature="novel"),
            ),
            weigh={"rf.can_frame.data": 1.0},
            # Missing authentication (any node may emit any id) plus the fact
            # that nothing verifies the frame came from a legitimate source.
            refs=("cwe:306", "cwe:345"),
            supersedes=("can.inventory.id_observed",),
            min_confidence=0.45,
        ),
        Rule(
            id="can.inventory.id_observed",
            title="CAN arbitration id observed",
            severity=Severity.INFO,
            require=(
                Condition("rf.can_frame.data", ">=", 0.45),
            ),
            weigh={"rf.can_frame.data": 1.0},
            # On a bus the ids ARE the point; an operator wants them
            # inventoried, not alerted. Recorded so the novel-id rule has a
            # baseline to be novel against.
            min_confidence=0.45,
        ),
        Rule(
            id="can.error.bus_fault_volume",
            title="High volume of CAN error frames",
            severity=Severity.MEDIUM,
            require=(
                Condition("rf.can_frame.error", ">=", 0.55),
                Condition("rf.can_frame.error", ">=", 10.0,
                          feature="occurrences"),
            ),
            weigh={"rf.can_frame.error": 1.0},
            # A storm of error frames is what a bus-off / babbling-idiot
            # condition looks like from the wire — whether a fault or a
            # flooding attack. MEDIUM because a failing transceiver produces
            # the same shape.
            refs=("cwe:400",),
            min_confidence=0.55,
        ),
    ),
)
