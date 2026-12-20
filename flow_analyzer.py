from dataclasses import dataclass
from enum import Enum
from typing import List, Dict


class RiskLevel(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class ICSFlowPacket:
    source_ip: str
    dest_ip: str
    protocol: str
    function_code: int
    register_address: int
    is_write_operation: bool


class InformationFlowAnalyzer:
    """Evaluates security risks of information flows in industrial protocols."""

    CRITICAL_MODBUS_FUNCTIONS = {5, 6, 15, 16}  # Single/Multiple Coil & Register Writes

    def __init__(self, authorized_masters: List[str]):
        self.authorized_masters = set(authorized_masters)

    def assess_packet_risk(self, packet: ICSFlowPacket) -> Dict[str, str]:
        if packet.protocol.upper() != "MODBUS":
            return {"status": "UNSUPPORTED_PROTOCOL", "risk": RiskLevel.LOW.name}

        unauthorized_source = packet.source_ip not in self.authorized_masters
        critical_write = packet.function_code in self.CRITICAL_MODBUS_FUNCTIONS

        if unauthorized_source and critical_write:
            risk = RiskLevel.CRITICAL
            reason = "Unauthorized write command to PLC register detected"
        elif unauthorized_source:
            risk = RiskLevel.HIGH
            reason = "Unauthorized read telemetry request from unknown host"
        elif critical_write:
            risk = RiskLevel.MEDIUM
            reason = "Authorized state-modifying command; verify operational window"
        else:
            risk = RiskLevel.LOW
            reason = "Normal polling flow"

        return {
            "source": packet.source_ip,
            "target": packet.dest_ip,
            "function_code": str(packet.function_code),
            "risk_level": risk.name,
            "details": reason,
        }


if __name__ == "__main__":
    analyzer = InformationFlowAnalyzer(authorized_masters=["192.168.10.5"])
    sample_flow = ICSFlowPacket(
        source_ip="192.168.10.99",
        dest_ip="192.168.10.20",
        protocol="MODBUS",
        function_code=6,
        register_address=40001,
        is_write_operation=True,
    )
    print(analyzer.assess_packet_risk(sample_flow))
