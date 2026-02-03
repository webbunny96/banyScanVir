"""
BanyScanVir - Forensic-сканер для виявлення прихованих криптомайнерів
"""

__version__ = "1.0.0"
__author__ = "BanyScanVir Team"
__description__ = "Forensic-сканер для виявлення прихованих криптомайнерів у Windows"

# Основні експорти
from .core.models import ThreatFinding, Severity, ObjectType
from .core.config import *
from .core.logger import get_logger, setup_logger

__all__ = [
    'ThreatFinding',
    'Severity',
    'ObjectType',
    'get_logger',
    'setup_logger',
]

