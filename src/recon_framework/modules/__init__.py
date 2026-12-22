"""Module registry."""

from __future__ import annotations

from recon_framework.modules.base import Level, Module, ModuleResult, RunContext, Status, Step, ToolModule
from recon_framework.modules.builtin import CrtShModule, DnsResolveModule, LeakScannerModule
from recon_framework.modules.tools import (
    AmassPassiveModule,
    DnsRecordsModule,
    FullPortScanModule,
    GitleaksModule,
    HttpEnumModule,
    LiveHostsModule,
    MasscanModule,
    NmapServicesModule,
    OsFingerprintModule,
    ProtocolEnumModule,
    ShodanHostModule,
    SubfinderModule,
    TheHarvesterModule,
    TrufflehogModule,
    WebFingerprintModule,
    WhoisModule,
)

__all__ = [
    "Level",
    "Module",
    "ModuleResult",
    "RunContext",
    "Status",
    "Step",
    "ToolModule",
    "default_modules",
]


def default_modules() -> list[Module]:
    """Every shipped module, passive first, in the order they run."""
    return [
        DnsResolveModule(),
        CrtShModule(),
        DnsRecordsModule(),
        WhoisModule(),
        SubfinderModule(),
        AmassPassiveModule(),
        TheHarvesterModule(),
        ShodanHostModule(),
        LeakScannerModule(),
        GitleaksModule(),
        TrufflehogModule(),
        LiveHostsModule(),
        NmapServicesModule(),
        WebFingerprintModule(),
        FullPortScanModule(),
        MasscanModule(),
        OsFingerprintModule(),
        HttpEnumModule(),
        ProtocolEnumModule(),
    ]
