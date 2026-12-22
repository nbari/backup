"""Bounded resource budget shared by the launcher and the guest."""

from dataclasses import dataclass

MIB = 1 << 20
MAX_MIB = 2048


@dataclass(frozen=True)
class Scale:
    mib: int = 1

    def __post_init__(self):
        if type(self.mib) is not int or not 1 <= self.mib <= MAX_MIB:
            raise ValueError(f"payload must be 1 to {MAX_MIB} MiB")

    @property
    def small(self):
        return min(3000, 1 + 2 * (self.mib - 1))

    @property
    def file_bytes(self):
        return max(64, self.mib // 2 + 2) * MIB

    @property
    def memory(self):
        return 256 + self.mib // 2

    @property
    def scratch(self):
        return 48 + self.mib // 64

    @property
    def seconds(self):
        return 120 + self.mib // 16

    def free_bytes(self, *, resume=False):
        # Retained trees, restore/placement overlap, store and scratch.
        # At the pause roughly ten payloads can already be allocated.
        return (512 + self.mib * (8 if resume else 18)) * MIB
