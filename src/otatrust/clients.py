"""Four update-client designs, from a bare checksum to TUF/Uptane-style verification.

Each client keeps what it trusted last (installed firmware version, last metadata versions, trusted keys) and
decides whether to install what the server offers. ``check`` returns a :class:`Decision`.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .crypto import canonical, sha256, verify
from .repository import Release

DESIGNS = ("hash_only", "single_signature", "signed_versioned", "tuf_threshold")

DESCRIPTIONS = {
    "hash_only": "download the image and compare it with the SHA-256 listed in the (unsigned) manifest",
    "single_signature": "manifest signed by one pinned release key; no version or expiry checks",
    "signed_versioned": "pinned release key, plus firmware version must increase and the manifest must not be expired",
    "tuf_threshold": "separate roles with thresholds, root rotation, snapshot/timestamp consistency, expiry of every "
                     "role, monotonic versions, declared length and hardware binding (TUF/Uptane style)",
}


@dataclass
class Decision:
    install: bool
    reason: str
    bytes_read: int = 0


class UpdateError(Exception):
    pass


@dataclass
class Client:
    design: str
    hardware: str
    root: dict                      # trusted root metadata (signed part)
    installed_version: int = 0
    seen: dict = field(default_factory=lambda: {"targets": 0, "snapshot": 0, "timestamp": 0})
    pinned_keyid: str | None = None  # release key for the single-key designs
    up_to_date_reason: str = ""

    @classmethod
    def bootstrap(cls, design: str, hardware: str, first: Release) -> "Client":
        root = first.root["signed"]
        pinned = sorted(root["roles"]["targets"]["keyids"])[0]
        return cls(design=design, hardware=hardware, root=root, pinned_keyid=pinned)

    # ---- helpers -------------------------------------------------------------
    def _valid_sigs(self, env: dict, role: str, root: dict | None = None) -> int:
        root = root or self.root
        allowed = set(root["roles"][role]["keyids"])
        good = set()
        for s in env["signatures"]:
            pub = root["keys"].get(s["keyid"])
            if s["keyid"] in allowed and pub and verify(bytes.fromhex(pub), env["signed"], s["sig"]):
                good.add(s["keyid"])
        return len(good)

    def _pinned_ok(self, env: dict) -> bool:
        pub = self.root["keys"].get(self.pinned_keyid)
        return any(s["keyid"] == self.pinned_keyid and verify(bytes.fromhex(pub), env["signed"], s["sig"])
                   for s in env["signatures"])

    def _pick(self, rel: Release, signed_targets: dict):
        """The newest image listed; designs without hardware binding take it whatever its hardware field says."""
        items = signed_targets["targets"].items()
        if self.design == "tuf_threshold":
            items = [(n, t) for n, t in items if t["hardware"] == self.hardware]
        if not items:
            raise UpdateError("no image for this hardware")
        return max(items, key=lambda x: x[1]["version"])

    def _download(self, rel: Release, name: str, meta: dict, limit: bool) -> tuple[bytes, int]:
        data = rel.images.get(name, b"")
        if limit and len(data) > meta["length"]:
            return data[: meta["length"]], meta["length"]  # stop reading at the declared length
        return data, len(data)

    # ---- main entry ------------------------------------------------------------
    def check(self, rel: Release, now: int) -> Decision:
        try:
            return getattr(self, f"_check_{self.design}")(rel, now)
        except UpdateError as e:
            return Decision(False, str(e))

    def _finish(self, rel, name, meta, limit=False) -> Decision:
        data, read = self._download(rel, name, meta, limit)
        if sha256(data) != meta["sha256"]:
            return Decision(False, "image hash mismatch", read)
        if meta["version"] <= self.installed_version:
            return Decision(False, "already up to date", read)
        return Decision(True, f"install {name} v{meta['version']}", read)

    def _check_hash_only(self, rel, now):
        name, meta = self._pick(rel, rel.targets["signed"])
        data, read = self._download(rel, name, meta, False)
        if sha256(data) != meta["sha256"]:
            return Decision(False, "image hash mismatch", read)
        if meta["version"] == self.installed_version:
            return Decision(False, "already up to date", read)
        return Decision(True, f"install {name} v{meta['version']}", read)

    def _check_single_signature(self, rel, now):
        if not self._pinned_ok(rel.targets):
            raise UpdateError("manifest not signed by the pinned key")
        name, meta = self._pick(rel, rel.targets["signed"])
        data, read = self._download(rel, name, meta, False)
        if sha256(data) != meta["sha256"]:
            return Decision(False, "image hash mismatch", read)
        if meta["version"] == self.installed_version:
            return Decision(False, "already up to date", read)
        return Decision(True, f"install {name} v{meta['version']}", read)

    def _check_signed_versioned(self, rel, now):
        t = rel.targets["signed"]
        if not self._pinned_ok(rel.targets):
            raise UpdateError("manifest not signed by the pinned key")
        if t["expires"] < now:
            raise UpdateError("manifest expired")
        if t["version"] < self.seen["targets"]:
            raise UpdateError("manifest version went backwards")
        name, meta = self._pick(rel, t)
        return self._finish(rel, name, meta)

    def _check_tuf_threshold(self, rel, now):
        # 1. root: accept a newer root only if signed by the threshold of the old AND the new root keys
        new_root = rel.root["signed"]
        if new_root["version"] < self.root["version"]:
            raise UpdateError("root version went backwards")
        if new_root["version"] > self.root["version"]:
            if new_root["version"] != self.root["version"] + 1:
                raise UpdateError("root versions must be applied one at a time")
            if self._valid_sigs(rel.root, "root") < self.root["roles"]["root"]["threshold"]:
                raise UpdateError("new root not signed by the old root threshold")
            if self._valid_sigs(rel.root, "root", new_root) < new_root["roles"]["root"]["threshold"]:
                raise UpdateError("new root not signed by its own threshold")
            self.root = new_root
        if self.root["expires"] < now:
            raise UpdateError("root expired")
        # 2. timestamp
        ts = rel.timestamp["signed"]
        if self._valid_sigs(rel.timestamp, "timestamp") < self.root["roles"]["timestamp"]["threshold"]:
            raise UpdateError("timestamp signature invalid")
        if ts["version"] < self.seen["timestamp"]:
            raise UpdateError("timestamp version went backwards")
        if ts["expires"] < now:
            raise UpdateError("timestamp expired (possible freeze attack)")
        # 3. snapshot, bound to the timestamp by hash and version
        sn = rel.snapshot["signed"]
        if sha256(canonical(rel.snapshot)) != ts["meta"]["snapshot"]["sha256"] or \
                sn["version"] != ts["meta"]["snapshot"]["version"]:
            raise UpdateError("snapshot does not match timestamp")
        if self._valid_sigs(rel.snapshot, "snapshot") < self.root["roles"]["snapshot"]["threshold"]:
            raise UpdateError("snapshot signature invalid")
        if sn["version"] < self.seen["snapshot"]:
            raise UpdateError("snapshot version went backwards")
        if sn["expires"] < now:
            raise UpdateError("snapshot expired")
        # 4. targets, bound to the snapshot
        t = rel.targets["signed"]
        if t["version"] != sn["meta"]["targets"]:
            raise UpdateError("targets version does not match snapshot (mix-and-match)")
        if self._valid_sigs(rel.targets, "targets") < self.root["roles"]["targets"]["threshold"]:
            raise UpdateError("targets below signature threshold")
        if t["version"] < self.seen["targets"]:
            raise UpdateError("targets version went backwards")
        if t["expires"] < now:
            raise UpdateError("targets expired")
        name, meta = self._pick(rel, t)
        d = self._finish(rel, name, meta, limit=True)
        if d.install or d.reason == "already up to date":
            self.seen = {"targets": t["version"], "snapshot": sn["version"], "timestamp": ts["version"]}
        return d

    def accept(self, rel: Release, decision: Decision) -> None:
        """Record a successful install."""
        if decision.install:
            t = rel.targets["signed"]
            name, meta = self._pick(rel, t)
            self.installed_version = meta["version"]
            self.seen["targets"] = max(self.seen["targets"], t["version"])
