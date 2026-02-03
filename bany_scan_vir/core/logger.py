"""
Структуроване логування для forensic-сканера
"""

import logging
import sys
import os
from typing import Optional
from datetime import datetime


class ColoredFormatter(logging.Formatter):
    """Formatter з кольоровим виводом для консолі"""
    
    COLORS = {
        'DEBUG': '\033[36m',      # Cyan
        'INFO': '\033[32m',       # Green
        'WARNING': '\033[33m',    # Yellow
        'ERROR': '\033[31m',      # Red
        'CRITICAL': '\033[35m',   # Magenta
        'ALERT': '\033[91m',      # Bright Red
        'RESET': '\033[0m'
    }
    
    def format(self, record):
        log_color = self.COLORS.get(record.levelname, self.COLORS['RESET'])
        record.levelname = f"{log_color}{record.levelname}{self.COLORS['RESET']}"
        return super().format(record)


def setup_logger(
    name: str = "AutoDelMiner",
    level: int = logging.INFO,
    log_file: Optional[str] = None,
    use_colors: bool = True
) -> logging.Logger:
    """
    Налаштовує логер з підтримкою консолі та файлу
    
    Args:
        name: Ім'я логера
        level: Рівень логування
        log_file: Шлях до файлу логів (опціонально)
        use_colors: Використовувати кольори в консолі
    
    Returns:
        Налаштований логер
    """
    logger = logging.getLogger(name)
    logger.setLevel(level)
    
    # Видаляємо існуючі handlers
    logger.handlers.clear()
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    
    if use_colors:
        console_formatter = ColoredFormatter(
            '%(asctime)s | %(levelname)s | %(message)s',
            datefmt='%H:%M:%S'
        )
    else:
        console_formatter = logging.Formatter(
            '%(asctime)s | %(levelname)s | %(message)s',
            datefmt='%H:%M:%S'
        )
    
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)
    
    # File handler (якщо вказано)
    if log_file:
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)
        file_formatter = logging.Formatter(
            '%(asctime)s | %(levelname)s | %(name)s | %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)
    
    return logger


# Глобальний логер
_logger: Optional[logging.Logger] = None


def get_logger() -> logging.Logger:
    """Повертає глобальний логер"""
    global _logger
    if _logger is None:
        _logger = setup_logger()
    return _logger


def log_finding(finding_type: str, severity: str, message: str, **kwargs):
    """
    Логує знахідку загрози
    
    Args:
        finding_type: Тип знахідки (PROCESS, FILE, NETWORK, etc.)
        severity: Рівень серйозності
        message: Повідомлення
        **kwargs: Додаткові параметри для логування
    """
    logger = get_logger()
    
    if severity == "CRITICAL":
        logger.critical(f"[{finding_type}] {message}", extra=kwargs)
    elif severity == "HIGH":
        logger.error(f"[{finding_type}] {message}", extra=kwargs)
    elif severity == "MEDIUM":
        logger.warning(f"[{finding_type}] {message}", extra=kwargs)
    else:
        logger.info(f"[{finding_type}] {message}", extra=kwargs)

