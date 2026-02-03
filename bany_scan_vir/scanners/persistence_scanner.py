"""
Модуль сканування механізмів автозапуску (persistence)
"""

import os
import winreg
import subprocess
import platform
from typing import List, Optional, Dict
from pathlib import Path
from ..core.models import PersistenceEntry, ThreatFinding, ObjectType, Severity, FileInfo
from ..security.signature_checker import SignatureChecker
from .file_scanner import FileScanner
from ..core.logger import get_logger
from ..core import config

logger = get_logger()


class PersistenceScanner:
    """Клас для сканування механізмів автозапуску"""
    
    def __init__(self):
        self.signature_checker = SignatureChecker()
        self.file_scanner = FileScanner()
    
    def scan_registry(self) -> List[PersistenceEntry]:
        """
        Сканує реєстр Windows на записи автозапуску
        
        Returns:
            Список знайдених записів
        """
        entries = []
        
        if platform.system() != 'Windows':
            return entries
        
        registry_paths = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunServices"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunServices"),
        ]
        
        for hkey, subkey in registry_paths:
            try:
                key = winreg.OpenKey(hkey, subkey)
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        
                        # Витягуємо шлях до файлу зі значення
                        file_path = self._extract_path_from_value(value)
                        
                        entry = PersistenceEntry(
                            type="registry",
                            name=name,
                            path=file_path,
                            registry_key=subkey,
                            registry_value=value
                        )
                        
                        # Перевіряємо файл якщо він існує
                        if file_path and os.path.exists(file_path):
                            file_info = self.file_scanner.get_file_info(file_path)
                            if file_info:
                                entry.file_info = file_info
                                entry.signature_info = file_info.signature_info
                        
                        entries.append(entry)
                        i += 1
                    except WindowsError:
                        break
                winreg.CloseKey(key)
            except Exception as e:
                logger.debug(f"Помилка при скануванні реєстру {subkey}: {e}")
                continue
        
        return entries
    
    def scan_startup_folders(self) -> List[PersistenceEntry]:
        """
        Сканує папки автозавантаження
        
        Returns:
            Список знайдених записів
        """
        entries = []
        
        startup_folders = [
            os.path.expanduser(r'~\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'),
            r'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp',
            os.path.expanduser(r'~\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'),
        ]
        
        for folder in startup_folders:
            if not os.path.exists(folder):
                continue
            
            try:
                for file in os.listdir(folder):
                    file_path = os.path.join(folder, file)
                    if os.path.isfile(file_path):
                        file_info = self.file_scanner.get_file_info(file_path)
                        
                        entry = PersistenceEntry(
                            type="startup_folder",
                            name=file,
                            path=file_path
                        )
                        
                        if file_info:
                            entry.file_info = file_info
                            entry.signature_info = file_info.signature_info
                        
                        entries.append(entry)
            except Exception as e:
                logger.debug(f"Помилка при скануванні папки {folder}: {e}")
                continue
        
        return entries
    
    def scan_services(self) -> List[PersistenceEntry]:
        """
        Сканує служби Windows з автозапуском
        
        Returns:
            Список знайдених служб
        """
        entries = []
        
        if platform.system() != 'Windows':
            return entries
        
        try:
            # Використовуємо PowerShell для отримання служб
            ps_command = '''
            Get-WmiObject Win32_Service | Where-Object {$_.StartMode -eq "Auto"} | 
            Select-Object Name, PathName, DisplayName | ConvertTo-Json
            '''
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            
            if result.returncode == 0:
                import json
                try:
                    services_data = json.loads(result.stdout)
                    if not isinstance(services_data, list):
                        services_data = [services_data]
                    
                    for service in services_data:
                        name = service.get('Name', '')
                        path_name = service.get('PathName', '')
                        
                        # Витягуємо шлях до exe
                        exe_path = self._extract_path_from_value(path_name)
                        
                        if exe_path and os.path.exists(exe_path):
                            file_info = self.file_scanner.get_file_info(exe_path)
                            
                            entry = PersistenceEntry(
                                type="service",
                                name=name,
                                path=exe_path
                            )
                            
                            if file_info:
                                entry.file_info = file_info
                                entry.signature_info = file_info.signature_info
                            
                            entries.append(entry)
                except json.JSONDecodeError:
                    logger.debug("Помилка парсингу JSON для служб")
        except Exception as e:
            logger.debug(f"Помилка при скануванні служб: {e}")
        
        return entries
    
    def scan_scheduled_tasks(self) -> List[PersistenceEntry]:
        """
        Сканує заплановані задачі
        
        Returns:
            Список знайдених задач
        """
        entries = []
        
        if platform.system() != 'Windows':
            return entries
        
        try:
            # Використовуємо schtasks для отримання задач
            result = subprocess.run(
                ['schtasks', '/query', '/fo', 'csv', '/v'],
                capture_output=True,
                text=True,
                timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines[1:]:  # Пропускаємо заголовок
                    if not line.strip():
                        continue
                    
                    parts = line.split(',')
                    if len(parts) >= 8:
                        task_name = parts[0].strip('"')
                        task_path = parts[7].strip('"') if len(parts) > 7 else ""
                        
                        if task_path and os.path.exists(task_path):
                            file_info = self.file_scanner.get_file_info(task_path)
                            
                            entry = PersistenceEntry(
                                type="scheduled_task",
                                name=task_name,
                                path=task_path
                            )
                            
                            if file_info:
                                entry.file_info = file_info
                                entry.signature_info = file_info.signature_info
                            
                            entries.append(entry)
        except Exception as e:
            logger.debug(f"Помилка при скануванні запланованих задач: {e}")
        
        return entries
    
    def _extract_path_from_value(self, value: str) -> Optional[str]:
        """
        Витягує шлях до файлу зі значення реєстру або команди
        
        Args:
            value: Значення з реєстру або команда
        
        Returns:
            Шлях до файлу або None
        """
        if not value:
            return None
        
        # Прибираємо лапки
        value = value.strip('"')
        
        # Шукаємо .exe, .bat, .cmd, .ps1
        for ext in ['.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js']:
            idx = value.lower().find(ext.lower())
            if idx != -1:
                # Витягуємо шлях до цього моменту + розширення
                path = value[:idx + len(ext)]
                # Прибираємо параметри командного рядка
                if ' ' in path:
                    path = path.split(' ')[0]
                if os.path.exists(path):
                    return path
        
        # Якщо не знайдено, спробуємо перший шлях у значенні
        parts = value.split()
        if parts:
            potential_path = parts[0].strip('"')
            if os.path.exists(potential_path):
                return potential_path
        
        return None
    
    def scan_persistence(self) -> List[ThreatFinding]:
        """
        Сканує всі механізми автозапуску
        
        Returns:
            Список знайдених загроз
        """
        findings: List[ThreatFinding] = []
        logger.info("Початок сканування механізмів автозапуску...")
        
        # Збираємо всі записи
        all_entries = []
        all_entries.extend(self.scan_registry())
        all_entries.extend(self.scan_startup_folders())
        all_entries.extend(self.scan_services())
        all_entries.extend(self.scan_scheduled_tasks())
        
        logger.info(f"Знайдено {len(all_entries)} записів автозапуску")
        
        # Аналізуємо кожен запис
        for entry in all_entries:
            finding = self._analyze_persistence_entry(entry)
            if finding:
                findings.append(finding)
        
        logger.info(f"Сканування автозапуску завершено: {len(findings)} загроз знайдено")
        return findings
    
    def _analyze_persistence_entry(self, entry: PersistenceEntry) -> Optional[ThreatFinding]:
        """
        Аналізує запис автозапуску на підозрілу активність
        
        Args:
            entry: Запис автозапуску
        
        Returns:
            ThreatFinding якщо знайдено загрозу, інакше None
        """
        reasons = []
        score = config.SCORE_PERSISTENCE  # Базовий бал за автозапуск
        
        reasons.append(f"Запис автозапуску: {entry.type} - {entry.name}")
        
        # Перевірка файлу якщо він існує
        if entry.file_info:
            file_info = entry.file_info
            
            # Перевірка підпису
            if entry.signature_info:
                if not entry.signature_info.signed:
                    score += config.SCORE_UNSIGNED_EXE
                    reasons.append("Файл автозапуску без цифрового підпису")
                elif not self.signature_checker.is_trusted_signer(entry.signature_info):
                    score += config.SCORE_UNSIGNED_EXE // 2
                    reasons.append("Невідомий видавець підпису")
            
            # Перевірка розташування
            if file_info.in_temp:
                score += config.SCORE_TEMP_LOCATION
                reasons.append("Файл у Temp каталозі")
            
            if file_info.in_appdata:
                score += config.SCORE_APPDATA_LOCATION
                reasons.append("Файл у AppData")
            
            # Перевірка підозрілих імен
            name_lower = file_info.name.lower()
            if any(suspicious in name_lower for suspicious in config.SUSPICIOUS_PROCESS_NAMES):
                score += config.SCORE_SUSPICIOUS_NAME
                reasons.append(f"Підозріле ім'я файлу: {file_info.name}")
        
        # Зниження ризику для легітимних підписів
        if entry.signature_info:
            reduction = self.signature_checker.get_risk_reduction(
                entry.signature_info,
                entry.path or ""
            )
            score += reduction
        
        # Визначення severity
        if score >= config.SCORE_THRESHOLD_CRITICAL:
            severity = Severity.CRITICAL
        elif score >= config.SCORE_THRESHOLD_HIGH:
            severity = Severity.HIGH
        elif score >= config.SCORE_THRESHOLD_MEDIUM:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW
        
        # Confidence на основі кількості ознак
        confidence = min(100, score)
        
        finding = ThreatFinding(
            object_type=ObjectType.PERSISTENCE,
            object_id=f"{entry.type}:{entry.name}",
            severity=severity,
            confidence=confidence,
            reasons=reasons,
            persistence_info=entry,
            hash_sha256=entry.file_info.sha256 if entry.file_info else None
        )
        
        return finding

