"""Guardian Antivirus - motor local de análise estática e por assinaturas."""
from .engine import GuardianAntivirus, scan_file
from .config import AntivirusConfig

__all__ = ["GuardianAntivirus", "AntivirusConfig", "scan_file"]
