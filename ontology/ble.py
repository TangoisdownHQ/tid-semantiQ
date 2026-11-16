"""BLE advertising ruleset.

Behavioural, mostly: a passive advertising capture is an inventory of the
devices broadcasting nearby, and the point of the report is to name them, not
to alert. The one rule that presses gates on `rarity.novel` AND a public
address, because BLE address privacy means novelty alone is meaningless — a
new random address appears every few minutes as the protocol intends, while a
new PUBLIC address is a device that was not here before.

There is deliberately no rule on a novel random address. It would fire
constantly on correct, privacy-preserving behaviour, which is the fastest way
to make an operator stop reading the tool.
"""

from __future__ import annotations

from core.model import Severity
from core.score import Condition, Ontology, Rule

__all__ = ["BLE"]


BLE = Ontology(
    domain="ble",
    rules=(
        Rule(
            id="ble.rogue.novel_public_advertiser",
            title="New device with a stable (public) address advertising",
            severity=Severity.MEDIUM,
            require=(
                Condition("rf.ble_advertiser.public", ">=", 0.50),
                Condition("rarity", ">=", 1.0, feature="novel"),
            ),
            weigh={"rf.ble_advertiser.public": 1.0},
            # A public address is burned in and never rotates, so a novel one
            # is a genuinely new device in range — worth a human glance in an
            # environment that is supposed to be known. MEDIUM, not higher:
            # a visitor's device is the benign explanation.
            refs=("cwe:290",),
            supersedes=("ble.inventory.advertiser_observed",),
            min_confidence=0.50,
        ),
        Rule(
            id="ble.inventory.advertiser_observed",
            title="BLE advertiser observed",
            severity=Severity.INFO,
            require=(
                Condition("rf.ble_advertiser.public", ">=", 0.50),
            ),
            weigh={"rf.ble_advertiser.public": 1.0},
            # The inventory line. Recorded, never pressed — the report names
            # who is advertising, which is most of a passive BLE survey's
            # value.
            min_confidence=0.50,
        ),
    ),
)
