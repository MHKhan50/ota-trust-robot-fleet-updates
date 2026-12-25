"""An update repository with separate signing roles (root, targets, snapshot, timestamp), as in TUF and Uptane.

Every release produces four signed metadata files plus the firmware images. The weaker client designs in
:mod:`otatrust.clients` read only part of this metadata, so all designs are tested against the same server.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field

from .crypto import Key, sha256

DAY = 86_400

ROLE_EXPIRY = {"root": 365 * DAY, "targets": 90 * DAY, "snapshot": 7 * DAY, "timestamp": 1 * DAY}


def envelope(signed: dict, keys: list[Key]) -> dict:
    return {"signed": signed, "signatures": [k.sign(signed) for k in keys]}


@dataclass
class Release:
    """What the server hands to a robot: metadata and firmware images."""
    root: dict
    targets: dict
    snapshot: dict
    timestamp: dict
    images: dict[str, bytes]

    def copy(self) -> "Release":
        return copy.deepcopy(self)


@dataclass
class Repository:
    root_keys: list[Key]
    targets_keys: list[Key]
    snapshot_key: Key
    timestamp_key: Key
    root_threshold: int = 2
    targets_threshold: int = 2
    now: int = 0
    root_version: int = 1
    targets_version: int = 0
    snapshot_version: int = 0
    timestamp_version: int = 0
    history: list[Release] = field(default_factory=list)

    @classmethod
    def create(cls, seed: str = "fleet", now: int = 0) -> "Repository":
        k = lambda name: Key.from_seed(f"{seed}/{name}".encode())
        return cls(root_keys=[k(f"root{i}") for i in range(3)], targets_keys=[k(f"targets{i}") for i in range(3)],
                   snapshot_key=k("snapshot"), timestamp_key=k("timestamp"), now=now)

    # ---- metadata builders -------------------------------------------------
    def root_signed(self) -> dict:
        keys = {}
        for key in self.root_keys + self.targets_keys + [self.snapshot_key, self.timestamp_key]:
            keys[key.keyid] = key.public_bytes.hex()
        role = lambda ks, t: {"keyids": sorted(x.keyid for x in ks), "threshold": t}
        return {"type": "root", "version": self.root_version, "expires": self.now + ROLE_EXPIRY["root"], "keys": keys,
                "roles": {"root": role(self.root_keys, self.root_threshold),
                          "targets": role(self.targets_keys, self.targets_threshold),
                          "snapshot": role([self.snapshot_key], 1), "timestamp": role([self.timestamp_key], 1)}}

    def publish(self, images: dict[str, tuple[bytes, str, int]], *, root_signers: list[Key] | None = None) -> Release:
        """Publish firmware. ``images`` maps a target name to (bytes, hardware id, firmware version)."""
        self.targets_version += 1
        self.snapshot_version += 1
        self.timestamp_version += 1
        root = envelope(self.root_signed(), root_signers or self.root_keys)
        targets_signed = {"type": "targets", "version": self.targets_version,
                          "expires": self.now + ROLE_EXPIRY["targets"],
                          "targets": {n: {"sha256": sha256(b), "length": len(b), "hardware": hw, "version": v}
                                      for n, (b, hw, v) in images.items()}}
        targets = envelope(targets_signed, self.targets_keys)
        snapshot = envelope({"type": "snapshot", "version": self.snapshot_version,
                             "expires": self.now + ROLE_EXPIRY["snapshot"],
                             "meta": {"targets": self.targets_version}}, [self.snapshot_key])
        from .crypto import canonical
        timestamp = envelope({"type": "timestamp", "version": self.timestamp_version,
                              "expires": self.now + ROLE_EXPIRY["timestamp"],
                              "meta": {"snapshot": {"version": self.snapshot_version,
                                                    "sha256": sha256(canonical(snapshot))}}}, [self.timestamp_key])
        rel = Release(root, targets, snapshot, timestamp, {n: b for n, (b, _, _) in images.items()})
        self.history.append(rel.copy())
        return rel

    def refresh_timestamp(self, release: Release, key: Key | None = None) -> Release:
        """Re-sign only the timestamp (what an online timestamp service does every few hours)."""
        rel = release.copy()
        self.timestamp_version += 1
        signed = copy.deepcopy(rel.timestamp["signed"])
        signed.update(version=self.timestamp_version, expires=self.now + ROLE_EXPIRY["timestamp"])
        rel.timestamp = envelope(signed, [key or self.timestamp_key])
        return rel

    def rotate_targets_keys(self, seed: str) -> None:
        """Replace the targets keys; the next root is signed by the root keys (threshold), so clients can follow."""
        self.targets_keys = [Key.from_seed(f"{seed}/targets{i}".encode()) for i in range(3)]
        self.root_version += 1
