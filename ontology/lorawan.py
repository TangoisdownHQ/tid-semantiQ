"""LoRaWAN ruleset.

Two kinds of finding. The replay rule is a true integrity rule like the
MAVLink position jump — the frame counter went backwards, which is wrong on
its own terms and needs no rarity to be a finding. The device rules are the
ICS shape again: a join or an uplink from an address the network has never
seen, gated on `rarity.novel`.

The replay rule is the headline, because the frame counter is the one piece of
LoRaWAN's security that is readable with no key, and its monotonicity is the
entire defence against a captured frame being resent.
"""

from __future__ import annotations

from core.model import Severity
from core.score import Condition, Ontology, Rule

__all__ = ["LORAWAN"]


LORAWAN = Ontology(
    domain="lorawan",
    rules=(
        Rule(
            id="lorawan.replay.counter_regression",
            title="Frame counter did not increase — a replayed or rolled-back frame",
            severity=Severity.HIGH,
            require=(
                Condition("rf.lorawan_replay", ">=", 0.70),
            ),
            weigh={"rf.lorawan_replay": 1.0},
            # HIGH, not CRITICAL: a genuine device reset resets the counter and
            # produces the same regression. The finding says so and names the
            # corroboration — whether the device rejoined.
            refs=("cwe:294",),
            min_confidence=0.70,
        ),
        Rule(
            id="lorawan.device.novel_join",
            title="Join request from a device EUI never seen on this network",
            severity=Severity.MEDIUM,
            require=(
                Condition("rf.lorawan_device.join", ">=", 0.50),
                Condition("rarity", ">=", 1.0, feature="novel"),
            ),
            weigh={"rf.lorawan_device.join": 1.0},
            # A new device EUI joining is either a legitimate provisioning or a
            # rogue device / join-replay. MEDIUM, gated on novelty so the
            # fleet's own devices rejoining do not fire it.
            refs=("cwe:306",),
            min_confidence=0.50,
        ),
        Rule(
            id="lorawan.device.novel_devaddr",
            title="Uplink from a device address never seen on this network",
            severity=Severity.LOW,
            require=(
                Condition("rf.lorawan_device.data", ">=", 0.45),
                Condition("rarity", ">=", 1.0, feature="novel"),
            ),
            weigh={"rf.lorawan_device.data": 1.0},
            # LOW: a device address is assigned at join and a capture that did
            # not see the join sees every address as new. Earns its place as
            # inventory and as corroboration for the join rule above.
            refs=("cwe:306",),
            min_confidence=0.45,
        ),
    ),
)
