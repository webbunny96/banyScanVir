"""
Допоміжні функції та утиліти
"""

import os
import sys
import platform
from typing import List
# Legacy import - використовується для сумісності зі старим кодом
try:
    from ...legacy.scanner import MinerThreat
except ImportError:
    # Якщо legacy модуль недоступний, використовуємо нові моделі
    MinerThreat = None


def check_admin_rights() -> bool:
    """Перевіряє чи запущено програму з правами адміністратора"""
    if platform.system() == 'Windows':
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except:
            return False
    else:
        return os.geteuid() == 0


def print_banner():
    """Виводить банер програми"""
    banner = """
    ╔═══════════════════════════════════════════════════════════╗
    ║         AutoDelMiner - Автоматичний пошук та              ║
    ║              видалення майнерів                            ║
    ╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)


def print_threats_report(threats: List[MinerThreat]):
    """Виводить звіт про знайдені загрози"""
    if not threats:
        print("\n[+] Загроз не знайдено! Система чиста.")
        return
    
    print(f"\n{'='*70}")
    print(f"ЗВІТ ПРО ЗНАЙДЕНІ ЗАГРОЗИ")
    print(f"{'='*70}")
    print(f"Всього знайдено загроз: {len(threats)}\n")
    
    # Групування за типом
    by_type = {}
    for threat in threats:
        if threat.threat_type not in by_type:
            by_type[threat.threat_type] = []
        by_type[threat.threat_type].append(threat)
    
    # Групування за серйозністю
    high_severity = [t for t in threats if t.severity == 'high']
    medium_severity = [t for t in threats if t.severity == 'medium']
    low_severity = [t for t in threats if t.severity == 'low']
    
    print(f"За серйозністю:")
    print(f"  Високі: {len(high_severity)}")
    print(f"  Середні: {len(medium_severity)}")
    print(f"  Низькі: {len(low_severity)}\n")
    
    print(f"За типом:")
    for threat_type, type_threats in by_type.items():
        print(f"  {threat_type}: {len(type_threats)}")
    
    print(f"\n{'='*70}")
    print("ДЕТАЛЬНА ІНФОРМАЦІЯ:")
    print(f"{'='*70}\n")
    
    for i, threat in enumerate(threats, 1):
        print(f"[{i}] Тип: {threat.threat_type.upper()} | Серйозність: {threat.severity.upper()}")
        print(f"    Назва: {threat.name}")
        if threat.path:
            print(f"    Шлях: {threat.path}")
        if threat.pid:
            print(f"    PID: {threat.pid}")
        if threat.cpu_percent > 0:
            print(f"    CPU: {threat.cpu_percent:.1f}%")
        if threat.gpu_percent > 0:
            print(f"    GPU: {threat.gpu_percent:.1f}%")
        if threat.disk_percent > 0:
            print(f"    Disk активність: {threat.disk_percent:.2f} MB")
        if threat.network_bytes_per_sec > 0:
            print(f"    Мережева активність: {threat.network_bytes_per_sec:.2f} MB")
        if threat.memory_mb > 0:
            print(f"    Пам'ять: {threat.memory_mb:.1f} MB")
        if threat.port:
            print(f"    Порт: {threat.port}")
        if threat.remote_address:
            print(f"    Віддалена адреса: {threat.remote_address}")
        
        # Інформація про цифровий підпис
        if threat.digital_signature:
            sig_info = threat.digital_signature
            if sig_info.get('signed', False):
                signer = sig_info.get('signer', 'Unknown')
                status = sig_info.get('status', 'Unknown')
                print(f"    Цифровий підпис: ✅ Підписано ({signer}) | Статус: {status}")
            else:
                print(f"    Цифровий підпис: ❌ Не підписано | Статус: {sig_info.get('status', 'Unknown')}")
        
        # Інформація про хеш
        if threat.file_hash_sha256:
            print(f"    SHA256 хеш: {threat.file_hash_sha256}")
        
        # Попередження
        if threat.warnings:
            print(f"    ⚠️  Попередження:")
            for warning in threat.warnings:
                print(f"       - {warning}")
        
        print(f"    Опис: {threat.description}")
        print(f"    Час виявлення: {threat.timestamp}")
        print()


def save_report_to_file(threats: List[MinerThreat], filename: str = "miner_scan_report.txt"):
    """Зберігає звіт у файл"""
    try:
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("="*70 + "\n")
            f.write("ЗВІТ ПРО СКАНУВАННЯ СИСТЕМИ НА МАЙНЕРИ\n")
            f.write("="*70 + "\n\n")
            f.write(f"Всього знайдено загроз: {len(threats)}\n\n")
            
            if not threats:
                f.write("Загроз не знайдено! Система чиста.\n")
            else:
                for i, threat in enumerate(threats, 1):
                    f.write(f"[{i}] {threat.threat_type.upper()} | {threat.severity.upper()}\n")
                    f.write(f"    Назва: {threat.name}\n")
                    if threat.path:
                        f.write(f"    Шлях: {threat.path}\n")
                    if threat.pid:
                        f.write(f"    PID: {threat.pid}\n")
                    if threat.cpu_percent > 0:
                        f.write(f"    CPU: {threat.cpu_percent:.1f}%\n")
                    if threat.gpu_percent > 0:
                        f.write(f"    GPU: {threat.gpu_percent:.1f}%\n")
                    if threat.disk_percent > 0:
                        f.write(f"    Disk активність: {threat.disk_percent:.2f} MB\n")
                    if threat.network_bytes_per_sec > 0:
                        f.write(f"    Мережева активність: {threat.network_bytes_per_sec:.2f} MB\n")
                    if threat.memory_mb > 0:
                        f.write(f"    Пам'ять: {threat.memory_mb:.1f} MB\n")
                    if threat.port:
                        f.write(f"    Порт: {threat.port}\n")
                    if threat.remote_address:
                        f.write(f"    Віддалена адреса: {threat.remote_address}\n")
                    
                    # Інформація про цифровий підпис
                    if threat.digital_signature:
                        sig_info = threat.digital_signature
                        if sig_info.get('signed', False):
                            signer = sig_info.get('signer', 'Unknown')
                            status = sig_info.get('status', 'Unknown')
                            f.write(f"    Цифровий підпис: Підписано ({signer}) | Статус: {status}\n")
                        else:
                            f.write(f"    Цифровий підпис: Не підписано | Статус: {sig_info.get('status', 'Unknown')}\n")
                    
                    # Інформація про хеш
                    if threat.file_hash_sha256:
                        f.write(f"    SHA256 хеш: {threat.file_hash_sha256}\n")
                    
                    # Попередження
                    if threat.warnings:
                        f.write(f"    Попередження:\n")
                        for warning in threat.warnings:
                            f.write(f"       - {warning}\n")
                    
                    f.write(f"    Опис: {threat.description}\n")
                    f.write(f"    Час виявлення: {threat.timestamp}\n")
                    f.write("\n")
        
        print(f"[+] Звіт збережено у файл: {filename}")
        return True
    except Exception as e:
        print(f"[-] Помилка при збереженні звіту: {e}")
        return False


def get_user_confirmation(prompt: str) -> bool:
    """Отримує підтвердження від користувача"""
    try:
        response = input(f"{prompt} [y/n]: ").strip().lower()
        return response == 'y' or response == 'yes' or response == 'так'
    except KeyboardInterrupt:
        print("\n[!] Операцію перервано")
        return False


def format_size(size_bytes: int) -> str:
    """Форматує розмір у байтах у читабельний формат"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.2f} PB"

