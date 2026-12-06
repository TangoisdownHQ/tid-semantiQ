"""Wi-Fi management-frame intelligence — readable even on a WPA network.

A capture of a WPA/WPA3 network hands over almost no readable payload: the
data frames are encrypted. But the MANAGEMENT frames — the ones that set a
link up and tear it down — are sent in the clear, and they are where the
meaning is on a protected network:

  BEACONS / PROBE RESPONSES name the access points present and the SSIDs
  they serve — the networks in the air, and which are hidden.

  PROBE REQUESTS are clients asking "is network X here?" — a device leaks the
  names of networks it has joined before, which fingerprints the device and
  its history. A broadcast probe (empty SSID) is a client asking for any.

  DEAUTHENTICATIONS / DISASSOCIATIONS kick a client off. A few are normal
  (a roam, a shutdown); a FLOOD of them is the classic Wi-Fi denial-of-
  service and the first move of an evil-twin or handshake-capture attack.

This reads only those unencrypted management frames; it decrypts nothing.
The honesty rule is the usual one: a deauth count is reported with the note
that normal disconnects deauth too, so a high count is a lead to confirm,
not a verdict. Kept a capture-level fact (like the neighbour table), not a
scored channel — an access point in the air is not a conversation with a
cadence.
"""

from __future__ import annotations

import struct
from collections import Counter
from typing import Any, Dict, Optional, Tuple

from capture.decode import radiotap_info

__all__ = ["WifiMonitor"]

# 802.11 management-frame subtypes (type 0).
_ASSOC_REQ, _REASSOC_REQ, _PROBE_REQ, _BEACON = 0x0, 0x2, 0x4, 0x8
_PROBE_RESP, _DISASSOC, _AUTH, _DEAUTH = 0x5, 0xA, 0xB, 0xC

# When a count of deauth/disassoc frames stops being a plausible roam or
# shutdown and starts looking like a flood. A normal disconnect emits a
# handful; aireplay-style floods emit tens to hundreds per second at one
# target. Kept as named constants because they are a judgement call, and the
# reported signal stays a LEAD ("consistent with a flood"), never a verdict.
_FLOOD_MIN_COUNT = 20       # below this, within normal disconnect territory
_FLOOD_MIN_RATE = 2.0       # frames/sec to ONE pair, sustained
_FLOOD_ABS_COUNT = 200      # this many to one pair is a flood whatever the timing
# A rate above this is not a real emitter — it is a collapsed span from a
# skewed capture clock (this tool flags a non-monotonic clock loudly). One
# radio cannot put this many management frames on a channel in a second, so
# such a rate is discarded rather than shown: the count still carries the pair.
_MAX_PLAUSIBLE_RATE = 2000.0


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _channel_number(mhz: Optional[int]) -> Optional[int]:
    """The Wi-Fi channel number for a centre frequency in MHz, or None."""
    if not mhz:
        return None
    if mhz == 2484:
        return 14
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5
    if 5000 <= mhz < 5900:
        return (mhz - 5000) // 5
    if 5955 <= mhz <= 7115:                 # 6 GHz (Wi-Fi 6E)
        return (mhz - 5950) // 5
    return None


def _band(mhz: Optional[int]) -> Optional[str]:
    if not mhz:
        return None
    if mhz < 2500:
        return "2.4 GHz"
    if mhz < 5925:
        return "5 GHz"
    return "6 GHz"


def _is_group(mac: str) -> bool:
    """True for a multicast/broadcast MAC — the low bit of the first octet.

    Such an address is never a real transmitter: it cannot be the SOURCE of a
    deauthentication (only its destination, a 'kick everyone' broadcast). A
    group address appearing as a source is a malformed or mis-sliced frame, and
    counting it as an attacking station would invent attackers out of mDNS and
    STP noise.
    """
    try:
        return bool(int(mac.split(":", 1)[0], 16) & 0x01)
    except (ValueError, IndexError):
        return True


def _is_randomized(mac: str) -> bool:
    """True for a locally-administered unicast MAC — a randomised address.

    Modern phones rotate a random MAC in probe requests so they cannot be
    tracked between networks; the giveaway is the locally-administered bit
    (0x02) set in the first octet of a unicast (0x01 clear) address. A high
    share of these among probing clients is the fingerprint of a crowd of
    up-to-date devices, and it caps how far the probe-request history can
    actually identify any one of them.
    """
    try:
        first = int(mac.split(":", 1)[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first & 0x02) and not (first & 0x01)


def _parse_eapol_key(body: bytes):
    """(message 1-4 or None, has_pmkid) from an EAPOL-Key frame body.

    The 4-way handshake is told apart by the Key Information field:
      M1 = ACK, no MIC        (AP -> STA, carries the ANonce)
      M2 = MIC, no ACK        (STA -> AP, carries the SNonce and the MIC)
      M3 = MIC + ACK + Install + Secure
      M4 = MIC, Secure, no ACK
    Capturing a nonce-bearing message (M1/M3) and a MIC-bearing one (M2/M4)
    for a pair is the material an offline cracker needs. PMKID, when present,
    rides M1's key-data as an RSN KDE and is crackable with no client at all.

    Bounds-checked throughout: this is fed hostile bytes by the fuzz suite.
    """
    # EAPOL header: version(1) type(1) length(2); type 3 = Key.
    if len(body) < 4 or body[1] != 3:
        return None, False
    key = body[4:]
    if len(key) < 3:
        return None, False
    info = (key[1] << 8) | key[2]          # Key Information, big-endian
    install = bool(info & 0x0040)
    ack = bool(info & 0x0080)
    mic = bool(info & 0x0100)
    secure = bool(info & 0x0200)
    if ack and not mic:
        msg = 1
    elif mic and ack and install and secure:
        msg = 3
    elif mic and not ack and secure:
        msg = 4
    elif mic and not ack:
        msg = 2
    else:
        return None, False

    has_pmkid = False
    if msg == 1:
        # Fixed EAPOL-Key fields before Key Data: descriptor(1) info(2)
        # keylen(2) replay(8) nonce(32) iv(16) rsc(8) reserved(8) mic(16)
        # datalen(2) = 95 bytes; Key Data follows.
        if len(key) >= 95:
            data_len = (key[93] << 8) | key[94]
            data = key[95:95 + data_len]
            has_pmkid = _has_pmkid(data)
    return msg, has_pmkid


def _has_pmkid(key_data: bytes) -> bool:
    """A non-zero PMKID KDE (tag 0xDD, OUI 00-0F-AC, type 4) in Key Data."""
    i = 0
    n = len(key_data)
    while i + 2 <= n:
        if key_data[i] != 0xDD:
            i += 1
            continue
        length = key_data[i + 1]
        kde = key_data[i + 2:i + 2 + length]
        if (len(kde) >= 20 and kde[:3] == b"\x00\x0f\xac" and kde[3] == 4
                and kde[4:20] != b"\x00" * 16):
            return True
        i += 2 + length
    return False


def _ssid_from_tags(body: bytes) -> Optional[str]:
    """The SSID (tag 0) from a tagged-parameter block, or None.

    Returns "" for a present-but-empty SSID — a hidden network in a beacon,
    a wildcard in a probe request — which is itself information, distinct
    from no SSID tag at all.
    """
    i = 0
    n = len(body)
    while i + 2 <= n:
        tag, length = body[i], body[i + 1]
        if i + 2 + length > n:
            break
        if tag == 0:   # SSID
            raw = body[i + 2:i + 2 + length]
            return raw.decode("utf-8", "replace")
        i += 2 + length
    return None


def _parse_rsn(d: bytes) -> Dict[str, str]:
    """Security and PMF from the body of an RSN information element (tag 48).

    Walks the fixed RSN layout — version, group cipher, the pairwise-cipher
    list, the AKM (authentication) list, then the RSN capabilities — to name
    the real posture from the AKM suites (00-0F-AC): SAE is WPA3, PSK is WPA2
    personal, 802.1X is WPA2-Enterprise. The RSN-capabilities MFPC/MFPR bits
    say whether management-frame protection (PMF) is on — the control that
    makes a network immune to the deauthentication flood. Bounds-checked: the
    fuzz suite feeds this hostile bytes and it must never raise.
    """
    if len(d) < 8:
        return {"security": "WPA2", "pmf": "off"}
    pos = 2 + 4                                     # version(2) + group cipher(4)
    if pos + 2 > len(d):
        return {"security": "WPA2", "pmf": "off"}
    pcount = d[pos] | (d[pos + 1] << 8)
    pos += 2 + 4 * pcount                           # skip pairwise-cipher suites
    if pos + 2 > len(d):
        return {"security": "WPA2", "pmf": "off"}
    akm_count = d[pos] | (d[pos + 1] << 8)
    pos += 2
    akms = []
    for _ in range(akm_count):
        if pos + 4 > len(d):
            break
        if d[pos:pos + 3] == b"\x00\x0f\xac":
            akms.append(d[pos + 3])
        pos += 4
    pmf = "off"
    if pos + 2 <= len(d):
        caps = d[pos] | (d[pos + 1] << 8)
        if caps & 0x0040:                           # MFPR: PMF required
            pmf = "required"
        elif caps & 0x0080:                         # MFPC: PMF capable
            pmf = "capable"
    sae = 8 in akms or 9 in akms
    psk = 2 in akms or 6 in akms                    # 6 = PSK-SHA256
    ent = 1 in akms or 5 in akms or 11 in akms or 12 in akms
    if sae and psk:
        security = "WPA3/WPA2"                       # transition mode
    elif sae:
        security = "WPA3-SAE"
    elif ent:
        security = "WPA2-Enterprise"
    elif psk:
        security = "WPA2-PSK"
    else:
        security = "WPA2"
    return {"security": security, "pmf": pmf}


def _parse_beacon_ies(ies: bytes, privacy: bool) -> Dict[str, Any]:
    """Security, PMF, WPS and Wi-Fi generation from a beacon's IE block.

    Reads only the clear-text information elements a beacon always carries.
    The security posture comes from the RSN element (or the older WPA vendor
    element, or the bare Privacy bit for WEP, or nothing for an open network);
    the generation from the presence of the HT/VHT/HE capability elements.
    Bounds-checked end to end; a truncated or hostile element block yields the
    open/legacy defaults rather than raising.
    """
    rsn = None
    wpa = wps = False
    has_ht = has_vht = has_he = False
    i, n = 0, len(ies)
    while i + 2 <= n:
        tag, length = ies[i], ies[i + 1]
        if i + 2 + length > n:
            break
        data = ies[i + 2:i + 2 + length]
        if tag == 48:                               # RSN
            rsn = _parse_rsn(data)
        elif tag == 45:                             # HT capabilities
            has_ht = True
        elif tag == 191:                            # VHT capabilities
            has_vht = True
        elif tag == 255 and data and data[0] == 35:  # ext tag 35 = HE
            has_he = True
        elif tag == 221:                            # vendor-specific
            if data[:4] == b"\x00\x50\xf2\x01":
                wpa = True                          # WPA v1
            elif data[:4] == b"\x00\x50\xf2\x04":
                wps = True                          # WPS
        i += 2 + length

    if rsn:
        security, pmf = rsn["security"], rsn["pmf"]
    elif wpa:
        security, pmf = "WPA", "off"
    elif privacy:
        security, pmf = "WEP", "off"
    else:
        security, pmf = "open", "off"

    if has_he:
        generation = "Wi-Fi 6"
    elif has_vht:
        generation = "Wi-Fi 5"
    elif has_ht:
        generation = "Wi-Fi 4"
    else:
        generation = "legacy"
    return {"security": security, "pmf": pmf, "wps": wps,
            "generation": generation, "open": security == "open"}


class WifiMonitor:
    def __init__(self) -> None:
        self.aps: Dict[str, Dict[str, Any]] = {}      # bssid -> {ssid, beacons…}
        self.probes: Dict[str, Counter] = {}          # client -> Counter(ssid)
        self.deauths: Counter = Counter()             # (src, dst) -> count
        # (src, dst) -> [first_ts, last_ts] for the deauth rate, when frames
        # carried timestamps. A rate is what separates a flood from a roam.
        self.deauth_span: Dict[Tuple[str, str], list] = {}
        # client MAC -> running signal accumulator, so a probing device can be
        # placed near or far the same way an access point can.
        self.client_sig: Dict[str, Dict[str, Any]] = {}
        # (bssid, client) -> set of 4-way-handshake messages seen (1..4).
        self.handshakes: Dict[Tuple[str, str], set] = {}
        # (bssid, client) -> True once a non-zero PMKID was seen in M1.
        self.pmkids: Dict[Tuple[str, str], bool] = {}
        # bssid -> set of station MACs seen associated to it, read from the
        # cleartext ADDRESSING of (even encrypted) data frames. This is the
        # network's real topology — who is actually on which AP — without
        # decrypting a byte.
        self.assoc: Dict[str, set] = {}
        # station MAC -> bytes of data frames to/from it: an activity level
        # (who is actually moving traffic), again from headers alone.
        self.sta_bytes: Counter = Counter()
        # explicit (re)association requests: station -> set of BSSIDs it asked
        # to join. The management-frame "I want to connect", distinct from the
        # data-frame association above and from a probe (which is only history).
        self.assoc_requests: Dict[str, set] = {}
        self.auth_frames = 0
        # bssid -> [first_ts, last_ts] a beacon was seen; a late first-seen is
        # how a newly-stood-up AP (or an evil twin) shows itself.
        self.ap_seen: Dict[str, list] = {}
        self.first_ts: Optional[float] = None
        self.last_ts: Optional[float] = None
        self.frames = 0

    @staticmethod
    def _add_signal(acc: Dict[str, Any], sig: Optional[int]) -> None:
        """Fold one dBm sample into a running accumulator (mean + strongest).

        A running sum/count and a max is all the memory a signal needs — no
        per-frame sample is kept, so a three-day capture of one access point
        costs the same handful of bytes as one beacon. 'Strongest' (closest
        to zero) is the useful number: it is the closest the emitter ever was.

        Physically-impossible samples are dropped. A received Wi-Fi signal is
        always negative in dBm; a zero or positive reading is a stray/garbage
        radiotap value, and without this guard a single bad frame would set an
        access point's 'strongest' to a nonsense near-field number its mean
        flatly contradicts. The accepted floor (-110) sits just below a real
        noise floor, so no genuine weak signal is lost.
        """
        if sig is None or not (-110 <= sig < 0):
            return
        acc["sig_n"] = acc.get("sig_n", 0) + 1
        acc["sig_sum"] = acc.get("sig_sum", 0) + sig
        if acc.get("sig_max") is None or sig > acc["sig_max"]:
            acc["sig_max"] = sig

    def _associate(self, fc1: int, dot11: bytes) -> None:
        """Record which station is on which AP, from a data frame's addresses.

        The ToDS/FromDS bits name the roles of the three addresses, and they
        are cleartext even on a WPA frame whose payload is not. An infra data
        frame to the AP (ToDS, not FromDS) has addr1=BSSID, addr2=station; one
        from the AP (FromDS, not ToDS) has addr1=station, addr2=BSSID. The
        4-address WDS/mesh case (both bits) and the ad-hoc case (neither) name
        no single client, so they are skipped. A broadcast/multicast station
        address is the AP talking to everyone, not a client, so it is dropped.
        """
        to_ds, from_ds = bool(fc1 & 0x01), bool(fc1 & 0x02)
        if to_ds == from_ds:                 # 4-address or ad-hoc: no 1 client
            return
        if len(dot11) < 22:
            return
        if to_ds:
            bssid, sta = _mac(dot11[4:10]), _mac(dot11[10:16])
        else:                                 # from_ds
            sta, bssid = _mac(dot11[4:10]), _mac(dot11[10:16])
        first = sta.split(":", 1)[0]
        try:
            if int(first, 16) & 0x01:         # multicast/broadcast: not a STA
                return
        except ValueError:
            return
        self.assoc.setdefault(bssid, set()).add(sta)
        self.sta_bytes[sta] += len(dot11)

    def observe(self, dot11: bytes, radiotap=b"", ts: Optional[float] = None) -> None:
        """Feed one raw 802.11 frame. Management frames and the EAPOL data
        frames of a WPA handshake are read; everything else is ignored.

        ``radiotap`` is the (optional) radiotap header that preceded the frame
        — a zero-copy view is fine. It is parsed only for the frames actually
        kept, so the control-frame bulk of a monitor capture pays nothing for
        it. ``ts`` is the capture timestamp, used only to turn a deauth count
        into a rate.
        """
        if len(dot11) < 2:
            return
        fc0, fc1 = dot11[0], dot11[1]
        ftype = (fc0 >> 2) & 0x03
        subtype = (fc0 >> 4) & 0x0F
        if ts is not None:
            if self.first_ts is None or ts < self.first_ts:
                self.first_ts = ts
            if self.last_ts is None or ts > self.last_ts:
                self.last_ts = ts

        if ftype == 2:                    # data
            # A data frame's ADDRESSING is cleartext even when its payload is
            # encrypted: map which station is on which AP and tally its traffic
            # (the real topology, no key needed), then read any EAPOL handshake.
            self._associate(fc1, dot11)
            self._data_frame(fc0, fc1, subtype, dot11)
            return
        if ftype != 0:                    # 0 = management
            return
        self.frames += 1
        if len(dot11) < 24:               # management header: FC..SeqCtl
            return
        da = _mac(dot11[4:10])            # addr1 destination
        sa = _mac(dot11[10:16])           # addr2 source
        bssid = _mac(dot11[16:22])        # addr3
        body = dot11[24:]
        # Radio metadata is read lazily, here — past the control-frame gate so
        # only the ~1% of frames that are management ever parse radiotap.
        meta = radiotap_info(radiotap) if radiotap else {}

        if subtype in (_BEACON, _PROBE_RESP):
            # body: timestamp(8) interval(2) capability(2) then tagged params
            ssid = _ssid_from_tags(body[12:]) if len(body) > 12 else None
            ap = self.aps.setdefault(bssid, {
                "ssid": None, "beacons": 0, "channel_mhz": None,
                "open": None, "security": None, "pmf": None, "wps": None,
                "generation": None, "sig_n": 0, "sig_sum": 0, "sig_max": None})
            ap["beacons"] += 1
            if ssid:                      # non-empty wins over hidden/None
                ap["ssid"] = ssid
            elif ssid == "" and ap["ssid"] is None:
                ap["ssid"] = "<hidden>"
            if meta.get("channel_mhz"):
                ap["channel_mhz"] = meta["channel_mhz"]
            self._add_signal(ap, meta.get("signal_dbm"))
            # The capability field (body[10:11], little-endian) carries the
            # Privacy bit; the information elements after it carry the real
            # security (RSN/WPA/WEP/open), PMF status, WPS and generation. Read
            # them once, when not yet known, from a beacon that has a body.
            if len(body) >= 12 and ap["security"] is None:
                privacy = bool((body[10] | (body[11] << 8)) & 0x0010)
                ies = _parse_beacon_ies(body[12:], privacy)
                ap["security"] = ies["security"]
                ap["open"] = ies["open"]
                ap["pmf"] = ies["pmf"]
                ap["wps"] = ies["wps"]
                ap["generation"] = ies["generation"]
            if ts is not None:
                seen = self.ap_seen.setdefault(bssid, [ts, ts])
                if ts < seen[0]:
                    seen[0] = ts
                if ts > seen[1]:
                    seen[1] = ts
        elif subtype in (_ASSOC_REQ, _REASSOC_REQ):
            # An explicit request to JOIN this BSSID — a real connection, not
            # the join history a probe leaks. addr2 (sa) is the station.
            self.assoc_requests.setdefault(sa, set()).add(bssid)
            self._add_signal(self.client_sig.setdefault(sa, {}),
                             meta.get("signal_dbm"))
        elif subtype == _AUTH:
            self.auth_frames += 1
        elif subtype == _PROBE_REQ:
            ssid = _ssid_from_tags(body)
            label = ssid if ssid else "<broadcast>"
            self.probes.setdefault(sa, Counter())[label] += 1
            self._add_signal(self.client_sig.setdefault(sa, {}),
                             meta.get("signal_dbm"))
        elif subtype in (_DEAUTH, _DISASSOC):
            # The source (transmitter) must be a real unicast station; a group
            # address here is a malformed frame, not an attacker. The target
            # (da) may be broadcast — that IS a real "kick everyone" deauth.
            if _is_group(sa):
                return
            self.deauths[(sa, da)] += 1
            if ts is not None:
                span = self.deauth_span.setdefault((sa, da), [ts, ts])
                if ts < span[0]:
                    span[0] = ts
                if ts > span[1]:
                    span[1] = ts

    def _data_frame(self, fc0, fc1, subtype, dot11) -> None:
        """A WPA 4-way-handshake message rides an (unencrypted) EAPOL data
        frame. Pull out which message it is, and any PMKID, for offline-crack
        exposure reporting."""
        if fc1 & 0x40:                    # Protected: not a handshake frame
            return
        header = 24
        if (fc1 & 0x01) and (fc1 & 0x02):  # 4-address
            header += 6
        if subtype & 0x08:                 # QoS data
            header += 2
            if fc1 & 0x80:                 # HT control
                header += 4
        # LLC/SNAP: AA AA 03 00 00 00 <ethertype>. EAPOL is 0x888E.
        if len(dot11) < header + 8 + 4:
            return
        if dot11[header:header + 6] != b"\xaa\xaa\x03\x00\x00\x00":
            return
        if dot11[header + 6:header + 8] != b"\x88\x8e":
            return
        addr1 = _mac(dot11[4:10])
        addr2 = _mac(dot11[10:16])
        bssid = _mac(dot11[16:22])
        client = addr1 if addr2 == bssid else addr2
        key = (bssid, client)

        msg, has_pmkid = _parse_eapol_key(dot11[header + 8:])
        if msg is None:
            return
        self.frames += 1
        self.handshakes.setdefault(key, set()).add(msg)
        if has_pmkid:
            self.pmkids[key] = True

    @staticmethod
    def _signal_fields(acc: Dict[str, Any]) -> Dict[str, Any]:
        """The reported signal numbers from a running accumulator."""
        n = acc.get("sig_n") or 0
        if not n:
            return {"signal_dbm": None, "signal_mean": None}
        return {"signal_dbm": acc.get("sig_max"),            # strongest/closest
                "signal_mean": round(acc["sig_sum"] / n)}

    def _pair_rate(self, src: str, dst: str, count: int) -> Optional[float]:
        """A trustworthy average deauth rate for a pair, or None.

        Computed only past the roam-count floor, and discarded when a collapsed
        span — the skewed-clock artifact these Kismet captures are full of —
        pushes it past what one radio could physically emit in a second.
        """
        span = self.deauth_span.get((src, dst))
        if count >= _FLOOD_MIN_COUNT and span and span[1] > span[0]:
            candidate = count / (span[1] - span[0])
            if 1.0 <= candidate <= _MAX_PLAUSIBLE_RATE:
                return candidate
        return None

    def _pair_is_flood(self, src: str, dst: str, count: int) -> bool:
        """Two independent flood signals, because each covers the other's blind
        spot. The ABSOLUTE COUNT catches a pair so large no roam explains it,
        and needs no clock. The RATE catches a fast mid-size burst, where the
        clock is trustworthy enough to give one."""
        if count >= _FLOOD_ABS_COUNT:
            return True
        rate = self._pair_rate(src, dst, count)
        return rate is not None and rate >= _FLOOD_MIN_RATE

    def _deauth_pairs(self):
        """Deauth pairs, ranked, each with a rate and a flood lead."""
        pairs = []
        # Carry a generous slice of the ranking so `--top N` can widen the
        # printed list; the narrator decides how many to actually show.
        for (src, dst), count in self.deauths.most_common(64):
            pairs.append({"src": src, "dst": dst, "count": count,
                          "rate_per_s": self._pair_rate(src, dst, count),
                          "flood": self._pair_is_flood(src, dst, count)})
        return pairs

    def _deauth_sources(self):
        """Deauth frames aggregated by the station SENDING them.

        One attacker hitting many clients is a single actor the per-pair list
        scatters across rows; summed by source it is one line. A source is a
        flooder when its total crosses the absolute threshold OR any one of its
        target pairs is itself a flood — so the source view never disagrees
        with the pair view beneath it.
        """
        tally: Dict[str, Dict[str, Any]] = {}
        for (src, dst), count in self.deauths.items():
            t = tally.setdefault(src, {"count": 0, "targets": set(),
                                       "flood": False})
            t["count"] += count
            t["targets"].add(dst)
            if self._pair_is_flood(src, dst, count):
                t["flood"] = True
        sources = [{"src": s, "count": v["count"], "targets": len(v["targets"]),
                    "flood": v["flood"] or v["count"] >= _FLOOD_ABS_COUNT}
                   for s, v in tally.items()]
        sources.sort(key=lambda d: (-int(d["flood"]), -d["count"]))
        return sources

    def report(self) -> Dict[str, Any]:
        """Capture-level wireless summary; empty when no management frames
        were seen, so a non-Wi-Fi capture adds no section."""
        if not (self.aps or self.probes or self.deauths or self.handshakes
                or self.pmkids or self.assoc or self.assoc_requests
                or self.auth_frames):
            return {}
        # A pair is "crackable" once both a nonce-bearing message (M1 or M3)
        # and a MIC-bearing one (M2 or M4) have been captured.
        handshakes = []
        for (bssid, client), msgs in self.handshakes.items():
            crackable = bool(msgs & {1, 3}) and bool(msgs & {2, 4})
            handshakes.append({
                "bssid": bssid, "client": client,
                "messages": sorted(msgs),
                "crackable": crackable,
                "pmkid": self.pmkids.get((bssid, client), False),
            })

        aps = {}
        for bssid, v in self.aps.items():
            mhz = v.get("channel_mhz")
            seen = self.ap_seen.get(bssid)
            ap = {"ssid": v.get("ssid"), "beacons": v.get("beacons", 0),
                  "channel": _channel_number(mhz), "band": _band(mhz),
                  "open": v.get("open"), "security": v.get("security"),
                  "pmf": v.get("pmf"), "wps": v.get("wps"),
                  "generation": v.get("generation"),
                  "clients": len(self.assoc.get(bssid, ())),
                  "first_seen": seen[0] if seen else None,
                  "last_seen": seen[1] if seen else None}
            ap.update(self._signal_fields(v))
            aps[bssid] = ap

        client_signal = {c: self._signal_fields(acc)
                         for c, acc in self.client_sig.items()
                         if acc.get("sig_n")}
        open_networks = sorted(
            (b for b, ap in aps.items() if ap["open"]),
            key=lambda b: -aps[b]["beacons"])
        pairs = self._deauth_pairs()
        deauth_sources = self._deauth_sources()
        # Derived from the sources, which cover every pair, so the headline
        # flag never contradicts a flooder listed below it.
        flood_any = any(src["flood"] for src in deauth_sources)

        # --- capture-wide rollups, so the section opens with the shape of the
        # air and not just the top of each list ---
        bands = Counter(ap["band"] for ap in aps.values() if ap["band"])
        hidden = sum(1 for ap in aps.values() if ap["ssid"] == "<hidden>")
        unplaced = sum(1 for ap in aps.values() if not ap["band"])
        randomized = sum(1 for c in self.probes if _is_randomized(c))
        crackable = sum(1 for h in handshakes if h["crackable"] or h["pmkid"])
        security_mix = Counter(ap["security"] for ap in aps.values()
                               if ap["security"])
        wps_count = sum(1 for ap in aps.values() if ap["wps"])
        # Protected networks with PMF off — the ones the deauth flood can
        # actually knock offline; WPA3/PMF-required networks shrug it off.
        no_pmf = sum(1 for ap in aps.values()
                     if ap["security"] not in (None, "open", "WEP")
                     and ap["pmf"] == "off")

        # Networks most looked for: distinct clients probing each named SSID.
        sought: Counter = Counter()
        for ssids in self.probes.values():
            for name in ssids:
                if name != "<broadcast>":
                    sought[name] += 1

        # One SSID from several BSSIDs: mesh/band-steering, or an evil twin.
        # SUSPICIOUS when the copies disagree on security (one open, one not;
        # or different schemes) — mesh keeps one posture, a twin rarely does.
        by_ssid: Dict[str, list] = {}
        for bssid, ap in aps.items():
            name = ap["ssid"]
            if name and name != "<hidden>":
                by_ssid.setdefault(name, []).append(bssid)
        multi_bssid = []
        for name, bs in by_ssid.items():
            if len(bs) <= 1:
                continue
            secs = sorted({aps[b]["security"] for b in bs if aps[b]["security"]})
            opens = {bool(aps[b]["open"]) for b in bs}
            multi_bssid.append({
                "ssid": name, "bssids": len(bs),
                "open": any(aps[b]["open"] for b in bs),
                "securities": secs,
                "suspicious": len(secs) > 1 or len(opens) > 1})
        multi_bssid.sort(key=lambda d: (-int(d["suspicious"]), -d["bssids"]))

        # Who is actually ON which AP, and who is moving traffic — from the
        # cleartext addressing of (even encrypted) data frames.
        associations = {
            "stations": len(self.sta_bytes),
            "aps_with_clients": sum(1 for v in self.assoc.values() if v),
            "top_aps": sorted(
                ({"bssid": b, "ssid": (aps.get(b) or {}).get("ssid"),
                  "clients": len(stas)} for b, stas in self.assoc.items()),
                key=lambda d: -d["clients"])[:64],
            "top_talkers": [{"sta": s, "bytes": n}
                            for s, n in self.sta_bytes.most_common(64)],
        }

        # Channel occupancy, by beacon volume — where the air is busy.
        chan: Dict[tuple, dict] = {}
        for ap in aps.values():
            ch = ap["channel"]
            if ch:
                c = chan.setdefault((ap["band"], ch),
                                    {"band": ap["band"], "channel": ch,
                                     "aps": 0, "beacons": 0})
                c["aps"] += 1
                c["beacons"] += ap["beacons"]
        channels = sorted(chan.values(), key=lambda d: -d["beacons"])

        # Access points that first appeared late in the capture — a lead for a
        # newly-stood-up AP or an evil twin. Unreliable on a skewed clock, so
        # it is data, caveated where shown, never a verdict.
        late_aps = []
        if (self.first_ts is not None and self.last_ts is not None
                and self.last_ts > self.first_ts):
            threshold = self.first_ts + 0.9 * (self.last_ts - self.first_ts)
            late_aps = sorted(
                ({"bssid": b, "ssid": ap["ssid"], "first_seen": ap["first_seen"]}
                 for b, ap in aps.items()
                 if ap["first_seen"] and ap["first_seen"] >= threshold),
                key=lambda d: d["first_seen"])

        return {
            "aps": aps,
            "probes": {c: dict(ctr) for c, ctr in self.probes.items()},
            "client_signal": client_signal,
            "open_networks": open_networks,
            "deauths": {"total": sum(self.deauths.values()),
                        "pairs": pairs, "flood": flood_any,
                        "sources": deauth_sources},
            "handshakes": handshakes,
            "most_probed": sought.most_common(64),
            "multi_bssid": multi_bssid,
            "associations": associations,
            "channels": channels,
            "late_aps": late_aps,
            "assoc_requests": {sta: sorted(bs)
                               for sta, bs in self.assoc_requests.items()},
            "summary": {
                "aps": len(aps), "clients": len(self.probes),
                "handshakes": len(handshakes), "crackable": crackable,
                "deauths": sum(self.deauths.values()),
                "open": len(open_networks), "hidden": hidden,
                "randomized": randomized,
                "bands": dict(bands), "unplaced": unplaced,
                "security": dict(security_mix), "wps": wps_count,
                "no_pmf": no_pmf,
                "associated_stations": associations["stations"],
                "aps_with_clients": associations["aps_with_clients"],
                "assoc_request_stations": len(self.assoc_requests),
                "auth_frames": self.auth_frames,
            },
            "frames": self.frames,
        }
