"""
Legacy модулі для сумісності зі старим кодом
"""

# Імпорт старого сканера для сумісності
try:
    from .scanner import SystemScanner, MinerThreat
    __all__ = ['SystemScanner', 'MinerThreat']
except ImportError:
    __all__ = []

