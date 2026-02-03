"""
Модуль детального сканування процесів для виявлення майнерів
"""

import os
import psutil
import time
import platform
from typing import List, Optional, Dict
from datetime import datetime
from ..core.models import ProcessInfo, ThreatFinding, ObjectType, Severity
from ..security.signature_checker import SignatureChecker
from ..core.logger import get_logger
from ..core import config

logger = get_logger()


class ProcessScanner:
    """Клас для детального сканування процесів"""
    
    def __init__(self):
        self.signature_checker = SignatureChecker()
        self.trusted_processes = config.TRUSTED_PROCESSES
        self.trusted_paths = config.TRUSTED_PATHS
    
    def get_process_info(self, proc: psutil.Process) -> Optional[ProcessInfo]:
        """
        Збирає детальну інформацію про процес
        
        Args:
            proc: Об'єкт psutil.Process
        
        Returns:
            ProcessInfo або None якщо не вдалося зібрати інформацію
        """
        try:
            proc_info = proc.as_dict(['pid', 'name', 'exe', 'ppid', 'cmdline', 
                                     'username', 'create_time', 'memory_info'])
            
            # Отримуємо CPU usage (середнє за кілька зразків)
            cpu_samples = []
            for _ in range(config.CPU_SAMPLES_COUNT):
                try:
                    cpu_percent = proc.cpu_percent(interval=config.CPU_SAMPLING_INTERVAL / config.CPU_SAMPLES_COUNT)
                    if cpu_percent >= 0:
                        cpu_samples.append(cpu_percent)
                except:
                    pass
            
            cpu_percent = sum(cpu_samples) / len(cpu_samples) if cpu_samples else 0.0
            
            # Перевіряємо наявність GUI
            has_gui = False
            try:
                # Перевірка через наявність вікон
                if hasattr(proc, 'num_threads'):
                    # Спрощена перевірка - процеси з GUI зазвичай мають більше потоків
                    has_gui = proc.num_threads() > 5
            except:
                pass
            
            # Перевірка цифрового підпису
            signature_info = None
            exe_path = proc_info.get('exe')
            if exe_path and os.path.exists(exe_path):
                signature_info = self.signature_checker.check_signature(exe_path)
            
            # Створюємо ProcessInfo
            process_info = ProcessInfo(
                pid=proc_info['pid'],
                name=proc_info.get('name', 'Unknown'),
                executable_path=exe_path or 'Unknown',
                parent_pid=proc_info.get('ppid'),
                command_line=' '.join(proc_info.get('cmdline', [])) if proc_info.get('cmdline') else None,
                cpu_percent=cpu_percent,
                memory_mb=proc_info.get('memory_info', {}).get('rss', 0) / (1024 * 1024) if proc_info.get('memory_info') else 0.0,
                gpu_percent=0.0,  # Потребує додаткових бібліотек
                has_gui=has_gui,
                username=proc_info.get('username'),
                creation_time=datetime.fromtimestamp(proc_info.get('create_time', 0)) if proc_info.get('create_time') else None,
                signature_info=signature_info
            )
            
            return process_info
        
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None
        except Exception as e:
            logger.debug(f"Помилка при зборі інформації про процес {proc.pid}: {e}")
            return None
    
    def is_system_process(self, process_info: ProcessInfo) -> bool:
        """
        Перевіряє чи є процес системним
        
        Args:
            process_info: Інформація про процес
        
        Returns:
            True якщо системний процес
        """
        name_lower = process_info.name.lower()
        
        # Перевірка по імені
        if name_lower in [p.lower() for p in self.trusted_processes]:
            return True
        
        # Перевірка по шляху
        exe_path = process_info.executable_path.lower()
        for trusted_path in self.trusted_paths:
            if trusted_path.lower() in exe_path:
                return True
        
        return False
    
    def is_masquerading(self, process_info: ProcessInfo) -> bool:
        """
        Виявляє маскування під системні імена
        
        Args:
            process_info: Інформація про процес
        
        Returns:
            True якщо процес маскується під системний
        """
        name_lower = process_info.name.lower()
        exe_path_lower = process_info.executable_path.lower()
        
        # Системні імена процесів
        system_names = ['svchost', 'lsass', 'csrss', 'winlogon', 'services', 'smss']
        
        for sys_name in system_names:
            if sys_name in name_lower:
                # Перевіряємо чи файл НЕ в System32
                if 'system32' not in exe_path_lower and 'syswow64' not in exe_path_lower:
                    return True
        
        return False
    
    def scan_processes(self) -> List[ThreatFinding]:
        """
        Сканує всі процеси та виявляє підозрілі
        
        Returns:
            Список знайдених загроз
        """
        findings: List[ThreatFinding] = []
        logger.info("Початок сканування процесів...")
        
        processes_scanned = 0
        processes_analyzed = 0
        
        for proc in psutil.process_iter():
            try:
                processes_scanned += 1
                
                process_info = self.get_process_info(proc)
                if not process_info:
                    continue
                
                processes_analyzed += 1
                
                # Пропускаємо системні процеси з довіреними підписами
                if self.is_system_process(process_info):
                    if process_info.signature_info and self.signature_checker.is_trusted_signer(process_info.signature_info):
                        continue
                
                # Аналізуємо процес на підозрілу активність
                finding = self._analyze_process(process_info)
                if finding:
                    findings.append(finding)
            
            except Exception as e:
                logger.debug(f"Помилка при скануванні процесу: {e}")
                continue
        
        logger.info(f"Сканування завершено: {processes_scanned} процесів перевірено, {processes_analyzed} проаналізовано, {len(findings)} загроз знайдено")
        return findings
    
    def _analyze_process(self, process_info: ProcessInfo) -> Optional[ThreatFinding]:
        """
        Аналізує процес на підозрілу активність
        
        Args:
            process_info: Інформація про процес
        
        Returns:
            ThreatFinding якщо знайдено загрозу, інакше None
        """
        reasons = []
        score = 0
        
        # 1. Перевірка підозрілих імен
        name_lower = process_info.name.lower()
        is_suspicious_name = any(
            suspicious in name_lower 
            for suspicious in config.SUSPICIOUS_PROCESS_NAMES
        )
        
        if is_suspicious_name:
            score += config.SCORE_SUSPICIOUS_NAME
            reasons.append(f"Підозріле ім'я процесу: {process_info.name}")
        
        # 2. Перевірка маскування
        if self.is_masquerading(process_info):
            score += config.SCORE_MASQUERADING
            reasons.append(f"Маскування під системний процес: {process_info.name}")
        
        # 3. Перевірка цифрового підпису
        if process_info.signature_info:
            if not process_info.signature_info.signed:
                score += config.SCORE_UNSIGNED_EXE
                reasons.append("Процес без цифрового підпису")
            elif not self.signature_checker.is_trusted_signer(process_info.signature_info):
                score += config.SCORE_UNSIGNED_EXE // 2
                reasons.append(f"Невідомий видавець підпису: {process_info.signature_info.issuer}")
        else:
            score += config.SCORE_UNSIGNED_EXE
            reasons.append("Не вдалося перевірити цифровий підпис")
        
        # 4. Перевірка CPU usage
        if process_info.cpu_percent > config.CPU_THRESHOLD_HIGH:
            score += config.SCORE_HIGH_CPU
            reasons.append(f"Високе використання CPU: {process_info.cpu_percent:.1f}%")
        elif process_info.cpu_percent > config.CPU_THRESHOLD_MEDIUM:
            score += config.SCORE_HIGH_CPU // 2
            reasons.append(f"Середнє використання CPU: {process_info.cpu_percent:.1f}%")
        
        # 5. Перевірка розташування (системні процеси не з System32)
        exe_path_lower = process_info.executable_path.lower()
        if 'system32' not in exe_path_lower and 'syswow64' not in exe_path_lower:
            if 'temp' in exe_path_lower or 'appdata' in exe_path_lower:
                score += config.SCORE_TEMP_LOCATION
                reasons.append(f"Процес з підозрілого розташування: {process_info.executable_path}")
        
        # 6. Перевірка наявності GUI та мережі (процеси без GUI з мережею - підозра)
        # Це буде перевірено в network_scanner та корельовано в risk_engine
        
        # Зниження ризику для легітимних підписів
        if process_info.signature_info:
            reduction = self.signature_checker.get_risk_reduction(
                process_info.signature_info,
                process_info.executable_path
            )
            score += reduction
        
        # Якщо немає підозрілих ознак, не повертаємо знахідку
        if score < config.SCORE_THRESHOLD_LOW:
            return None
        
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
            object_type=ObjectType.PROCESS,
            object_id=str(process_info.pid),
            severity=severity,
            confidence=confidence,
            reasons=reasons,
            process_info=process_info
        )
        
        return finding

