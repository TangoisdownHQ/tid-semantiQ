"""DTN / Bundle Protocol v7 ruleset.

The provenance shape once more: a BPv7 bundle's header is cleartext and, unless
BPSec is applied, authenticates nothing — so a bundle from a source endpoint id
the network has never carried is the finding, gated on `rarity.novel`. A
bundle that DOES carry a BPSec block is authenticated end to end, so the
novel-source rule is written to fire on the unsecured case; the secured one is
inventory.

Nothing is CRITICAL. A new endpoint id on a store-and-forward network is often
a legitimately intermittent node that has simply not been seen this capture —
the honest ceiling for a passive read is MEDIUM, and the finding says what
BPSec would have settled.
"""

from __future__ import annotations

from core.model import Severity
from core.score import Boost, Condition, Ontology, Rule

__all__ = ["DTN"]


DTN = Ontology(
    domain="dtn",
    rules=(
        Rule(
            id="dtn.provenance.novel_source",
            title="Bundle from an endpoint id never seen on this network",
            severity=Severity.MEDIUM,
            require=(
                Condition("rf.dtn_bundle.data", ">=", 0.45),
                Condition("rarity", ">=", 1.0, feature="novel"),
            ),
            weigh={"rf.dtn_bundle.data": 1.0},
            boosts=(
                Boost(
                    when=Condition("rf.dtn_bundle.data", ">=", 0.5,
                                   feature="bpsec"),
                    add=-0.20,
                    because="the bundle carries a BPSec block, so its source "
                            "is authenticated and a new id is far less "
                            "suspicious",
                ),
            ),
            refs=("cwe:306",),
            supersedes=("dtn.inventory.bundle_observed",),
            min_confidence=0.45,
        ),
        Rule(
            id="dtn.provenance.novel_admin_source",
            title="Administrative record from an endpoint id never seen before",
            severity=Severity.MEDIUM,
            require=(
                Condition("rf.dtn_bundle.admin", ">=", 0.50),
                Condition("rarity", ">=", 1.0, feature="novel"),
            ),
            weigh={"rf.dtn_bundle.admin": 1.0},
            # Administrative records (status reports, custody signals) steer
            # the network's own forwarding; a spoofed one can misdirect or
            # delete traffic, so a novel source for one is worth separating
            # from a data bundle.
            refs=("cwe:306",),
            min_confidence=0.50,
        ),
        Rule(
            id="dtn.inventory.bundle_observed",
            title="DTN bundle observed",
            severity=Severity.INFO,
            require=(
                Condition("rf.dtn_bundle.data", ">=", 0.45),
            ),
            weigh={"rf.dtn_bundle.data": 1.0},
            # The inventory line — who is bundling to whom. Recorded so the
            # novel-source rule has a baseline to be novel against.
            min_confidence=0.45,
        ),
    ),
)
