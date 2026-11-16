"""Inspectors for the broadcast RF domains — CAN, BLE, LoRaWAN.

These share the shape of the ICS and MAVLink inspectors: the protocols have no
authentication, so nothing about one message is anomalous by itself, and the
finding is that the SOURCE is one the baseline has never seen. The inspector is
a classifier; the ontology rule combines its output with `rarity.novel`.

The one exception is `LoraReplay`, which is a judge rather than a classifier:
a frame counter that went backwards is wrong on its own terms, the way a
MAVLink position discontinuity is, and needs no rarity to be a finding.

ADDRESS PRIVACY IS BUILT IN. `BleAdvertiser` scores a novel PUBLIC advertiser
as interesting and a novel RANDOM one as context, because modern BLE rotates
random addresses every few minutes by design — treating every new random
address as a finding would bury the report in noise that is the protocol
working as intended.
"""

from __future__ import annotations

from typing import Dict, Optional

from core.inspect import Inspector
from core.model import Context, InspectionResult, Observation

__all__ = ["CanFrame", "BleAdvertiser", "LoraReplay", "LoraDevice",
           "DtnBundle"]


class CanFrame(Inspector):
    """A CAN frame, classified by what it is rather than by who sent it.

    CATEGORY-SCOPED, for the reason the MAVLink and DNP3 inspectors are: an
    attack capture carries injected data frames AND an error-frame storm, and
    folding them under one name would keep only the highest-scoring and
    silently disable the rules gating on the others. Data / remote-request /
    error each fold separately.
    """

    name = "rf.can_frame"
    kinds = ("can_frame",)
    requires_attrs = ("can_id",)

    def inspect(self, obs: Observation, ctx: Context) -> Optional[InspectionResult]:
        if str(obs.attrs.get("error_frame", "0")) == "1":
            category, score, effect = "error", 0.60, "a bus error frame"
        elif str(obs.attrs.get("rtr", "0")) == "1":
            category, score, effect = "remote", 0.50, "a remote-request frame"
        else:
            category, score, effect = "data", 0.50, "a data frame"

        facts: Dict[str, str] = {
            "can_id": str(obs.attrs.get("can_id", "?")),
            "id_format": f"{obs.attrs.get('id_bits', '?')}-bit",
            "dlc": str(obs.attrs.get("dlc", "?")),
            "data": str(obs.attrs.get("data", "")),
            "effect": effect,
        }
        return InspectionResult(
            name=f"{self.name}.{category}",
            score=score,
            facts=facts,
            occurrences=1,
            loci=(obs.locus,) if obs.locus else (),
            notes=(
                "CAN has no sender authentication, so an id appearing is the "
                "only evidence of its source",
                "not probed: reading the bus cannot confirm what an injected "
                "frame actuates",
            ),
        )


class BleAdvertiser(Inspector):
    """A BLE advertiser, scored by whether its address is a stable identity.

    A public address is burned into the device and never changes, so a public
    address the baseline has not seen is a genuinely new device. A random
    address usually rotates every few minutes as a privacy feature, so a new
    one is the expected case and is scored as context, below any rule
    threshold — the ontology's novel-advertiser rule gates on the public
    category alone.
    """

    name = "rf.ble_advertiser"
    kinds = ("ble_adv",)
    requires_attrs = ("adv_addr", "addr_type")

    def inspect(self, obs: Observation, ctx: Context) -> Optional[InspectionResult]:
        addr_type = str(obs.attrs.get("addr_type", "public"))
        connectable = str(obs.attrs.get("connectable", "0")) == "1"

        if addr_type == "public":
            # A stable identity; connectable raises interest because it offers
            # an attack surface a pure beacon does not.
            score = 0.65 if connectable else 0.55
        else:
            score = 0.20                           # rotates by design — context

        facts: Dict[str, str] = {
            "adv_addr": str(obs.attrs.get("adv_addr", "?")),
            "addr_type": addr_type,
            "adv_type": str(obs.attrs.get("adv_type_name", "?")),
            "connectable": "yes" if connectable else "no",
        }
        for key in ("local_name", "company_name", "service_uuids",
                    "tx_power_dbm"):
            if obs.attrs.get(key):
                facts[key] = str(obs.attrs[key])

        return InspectionResult(
            name=f"{self.name}.{addr_type}",
            score=score,
            facts=facts,
            features={"connectable": 1.0 if connectable else 0.0},
            occurrences=1,
            loci=(obs.locus,) if obs.locus else (),
            notes=(
                "a public address is a stable device identity; a random one "
                "usually rotates every few minutes by design",
                "not probed: observed passively, no connection attempted",
            ),
        )


class LoraReplay(Inspector):
    """A LoRaWAN frame counter that did not increase — a replay signature.

    This is a judge, not a classifier. LoRaWAN's replay defence is that the
    frame counter only ever rises; a counter equal to or below the last one
    seen for the same device is either a replayed frame or a counter
    rollback, and the capture layer has already stamped the regression. As
    with the MAVLink position jump, the finding names what would confirm it —
    the honest caveat being that a genuine device reset also resets the
    counter.
    """

    name = "rf.lorawan_replay"
    kinds = ("lorawan_message",)
    requires_attrs = ("fcnt_regressed",)

    def inspect(self, obs: Observation, ctx: Context) -> Optional[InspectionResult]:
        if str(obs.attrs.get("fcnt_regressed", "0")) != "1":
            return None
        fcnt = str(obs.attrs.get("fcnt", "?"))
        prev = str(obs.attrs.get("prev_fcnt", "?"))
        return self._finding(
            score=0.80,
            facts={
                "dev_addr": str(obs.attrs.get("dev_addr", "?")),
                "frame_counter": fcnt,
                "previous_counter": prev,
                "message": str(obs.attrs.get("mtype_name", "?")),
            },
            obs=obs,
            features={"regressed": 1.0},
            notes=(
                "the counter LoRaWAN replay protection relies on did not "
                "increase — a replayed or rolled-back frame",
                "a genuine device reset also resets the counter; corroborate "
                "against whether the device rejoined",
            ),
        )


class LoraDevice(Inspector):
    """A LoRaWAN data or join message, classified for the novel-device rule.

    Like the ICS classifiers, this says only what the message is; the rule
    pairs it with `rarity.novel` to ask whether the device address or join EUI
    has ever been seen on this network before.
    """

    name = "rf.lorawan_device"
    kinds = ("lorawan_message",)
    requires_attrs = ("mtype",)

    def inspect(self, obs: Observation, ctx: Context) -> Optional[InspectionResult]:
        if str(obs.attrs.get("mtype")) == "0":
            category, score = "join", 0.55
            identity = str(obs.attrs.get("dev_eui", "?"))
            id_label = "dev_eui"
        else:
            category, score = "data", 0.50
            identity = str(obs.attrs.get("dev_addr", "?"))
            id_label = "dev_addr"

        return InspectionResult(
            name=f"{self.name}.{category}",
            score=score,
            facts={
                id_label: identity,
                "message": str(obs.attrs.get("mtype_name", "?")),
                "direction": str(obs.attrs.get("direction_label", "?")),
            },
            occurrences=1,
            loci=(obs.locus,) if obs.locus else (),
            notes=(
                "LoRaWAN authenticates with a MIC this tool cannot verify "
                "without keys; identity here is the cleartext address",
            ),
        )


class DtnBundle(Inspector):
    """A DTN (BPv7) bundle, classified for the novel-source rule.

    The same provenance shape as the other unauthenticated broadcast domains:
    the bundle header is cleartext and, without BPSec, nothing proves the
    source endpoint id. The rule pairs this with `rarity.novel` to ask whether
    the network has ever carried a bundle from this source before. Whether a
    BPSec integrity/confidentiality block is present is recorded as context —
    a bundle that carries one is authenticated end to end and far less
    interesting than one that does not.
    """

    name = "rf.dtn_bundle"
    kinds = ("dtn_bundle",)
    requires_attrs = ("source_eid",)

    def inspect(self, obs: Observation, ctx: Context) -> Optional[InspectionResult]:
        category = "admin" if str(obs.attrs.get("admin_record")) == "1" else "data"
        secured = str(obs.attrs.get("bpsec", "0")) == "1"
        facts: Dict[str, str] = {
            "source_eid": str(obs.attrs.get("source_eid", "?")),
            "dest_eid": str(obs.attrs.get("dest_eid", "?")),
            "blocks": str(obs.attrs.get("blocks", "")),
            "bpsec": "present" if secured else "absent",
            "lifetime_s": str(obs.attrs.get("lifetime_s", "?")),
        }
        return InspectionResult(
            name=f"{self.name}.{category}",
            score=0.55 if category == "admin" else 0.50,
            facts=facts,
            features={"bpsec": 1.0 if secured else 0.0},
            occurrences=1,
            loci=(obs.locus,) if obs.locus else (),
            notes=(
                "without BPSec the bundle header is unauthenticated, so the "
                "source endpoint id is a claim, not a proof",
                "not probed: bundles are read passively, none forwarded",
            ),
        )
