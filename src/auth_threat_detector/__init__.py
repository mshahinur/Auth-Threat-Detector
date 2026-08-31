"""Authentication threat detection and reporting package."""

from .detector import detect_threats
from .models import Alert, AuthEvent, DetectionResult, Severity

__all__ = ["Alert", "AuthEvent", "DetectionResult", "Severity", "detect_threats"]
__version__ = "1.0.0"
