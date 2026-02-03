"""
Модуль сканування файлів з аналізом entropy та static heuristics
"""

import os
import hashlib
import math
from typing import List, Optional, Dict
from datetime import datetime
from pathlib import Path
from ..core.models import FileInfo, ThreatFinding, ObjectType, Severity, VirusTotalInfo
from ..security.signature_checker import SignatureChecker
from ..external.virustotal_client import VirusTotalClient
from ..core.logger import get_logger
from ..core import config

logger = get_logger()


class FileScanner:
    """Клас для сканування файлів з детальним аналізом"""
    
    def __init__(self):
        self.signature_checker = SignatureChecker()
        self.scanned_files = set()  # Для уникнення дублікатів
        # Ініціалізуємо VT клієнт (може бути None якщо API key відсутній)
        self.vt_client = None
        if config.USE_VIRUSTOTAL:
            try:
                self.vt_client = VirusTotalClient()
            except Exception as e:
                logger.warning(f"Не вдалося ініціалізувати VirusTotal клієнт: {e}")
                self.vt_client = None
    
    def calculate_entropy(self, file_path: str, sample_size: int = 8192) -> Optional[float]:
        """
        Обчислює entropy файлу (ознака пакування)
        
        Args:
            file_path: Шлях до файлу
            sample_size: Розмір зразка для аналізу (байти)
        
        Returns:
            Entropy значення (0-8) або None
        """
        try:
            with open(file_path, 'rb') as f:
                data = f.read(sample_size)
            
            if len(data) == 0:
                return None
            
            # Обчислюємо частоту байтів
            byte_counts = [0] * 256
            for byte in data:
                byte_counts[byte] += 1
            
            # Обчислюємо entropy
            entropy = 0.0
            data_len = len(data)
            
            for count in byte_counts:
                if count > 0:
                    probability = count / data_len
                    entropy -= probability * math.log2(probability)
            
            return entropy
        
        except Exception as e:
            logger.debug(f"Помилка при обчисленні entropy для {file_path}: {e}")
            return None
    
    def calculate_hash(self, file_path: str, algorithm: str = 'sha256') -> Optional[str]:
        """
        Обчислює хеш файлу
        
        Args:
            file_path: Шлях до файлу
            algorithm: Алгоритм хешування (sha256, md5)
        
        Returns:
            Hex-рядок хешу або None
        """
        try:
            hash_obj = hashlib.new(algorithm)
            with open(file_path, 'rb') as f:
                # Читаємо файл частинами для великих файлів
                for chunk in iter(lambda: f.read(4096), b''):
                    hash_obj.update(chunk)
            return hash_obj.hexdigest().upper()
        except Exception as e:
            logger.debug(f"Помилка при обчисленні хешу для {file_path}: {e}")
            return None
    
    def get_file_info(self, file_path: str) -> Optional[FileInfo]:
        """
        Збирає детальну інформацію про файл
        
        Args:
            file_path: Шлях до файлу
        
        Returns:
            FileInfo або None
        """
        try:
            if not os.path.isfile(file_path):
                return None
            
            stat = os.stat(file_path)
            file_size = stat.st_size
            
            # Перевіряємо розмір
            if file_size < config.MIN_FILE_SIZE or file_size > config.MAX_FILE_SIZE:
                return None
            
            file_name = os.path.basename(file_path)
            _, ext = os.path.splitext(file_name)
            
            # Обчислюємо хеші
            sha256 = self.calculate_hash(file_path, 'sha256')
            md5 = self.calculate_hash(file_path, 'md5')
            
            # Обчислюємо entropy
            entropy = self.calculate_entropy(file_path)
            
            # Перевіряємо цифровий підпис
            signature_info = None
            if ext.lower() in ['.exe', '.dll', '.sys', '.ocx']:
                signature_info = self.signature_checker.check_signature(file_path)
            
            # Перевіряємо розташування
            path_lower = file_path.lower()
            in_temp = 'temp' in path_lower
            in_appdata = 'appdata' in path_lower
            
            # Перевіряємо чи файл виконувався (спрощена перевірка)
            was_executed = False
            if config.CHECK_PREFETCH and os.path.exists(config.PREFETCH_PATH):
                prefetch_name = file_name.split('.')[0].upper()[:8] + '.pf'
                prefetch_path = os.path.join(config.PREFETCH_PATH, prefetch_name)
                was_executed = os.path.exists(prefetch_path)
            
            # Створюємо FileInfo
            file_info = FileInfo(
                path=file_path,
                name=file_name,
                size_bytes=file_size,
                sha256=sha256,
                md5=md5,
                entropy=entropy,
                compile_timestamp=datetime.fromtimestamp(stat.st_mtime),
                signature_info=signature_info,
                extension=ext.lower() if ext else None,
                was_executed=was_executed,
                in_temp=in_temp,
                in_appdata=in_appdata
            )
            
            return file_info
        
        except Exception as e:
            logger.debug(f"Помилка при зборі інформації про файл {file_path}: {e}")
            return None
    
    def check_static_heuristics(self, file_path: str, file_info: FileInfo) -> List[str]:
        """
        Перевіряє static heuristics (ключові слова, сигнатури)
        
        Args:
            file_path: Шлях до файлу
            file_info: Інформація про файл
        
        Returns:
            Список знайдених ознак
        """
        findings = []
        
        try:
            # Читаємо файл для пошуку ключових слів
            with open(file_path, 'rb') as f:
                # Читаємо перші 64KB для аналізу
                data = f.read(64 * 1024)
                data_lower = data.lower()
                
                # Перевірка на ключові слова майнерів
                for keyword in config.MINER_KEYWORDS:
                    if keyword.encode('utf-8', errors='ignore').lower() in data_lower:
                        findings.append(f"Знайдено ключове слово майнера: {keyword}")
                
                # Перевірка на UPX signature
                if b'UPX' in data[:100]:
                    findings.append("Виявлено UPX packer signature")
        
        except Exception as e:
            logger.debug(f"Помилка при перевірці heuristics для {file_path}: {e}")
        
        return findings
    
    def scan_files(self, scan_paths: Optional[List[str]] = None) -> List[ThreatFinding]:
        """
        Сканує файли у вказаних каталогах
        
        Args:
            scan_paths: Список шляхів для сканування (за замовчуванням з config)
        
        Returns:
            Список знайдених загроз
        """
        if scan_paths is None:
            scan_paths = config.SCAN_PATHS
        
        findings: List[ThreatFinding] = []
        self.scanned_files.clear()
        
        logger.info(f"Початок сканування файлів у {len(scan_paths)} каталогах...")
        
        files_scanned = 0
        files_analyzed = 0
        
        for scan_path in scan_paths:
            if not os.path.exists(scan_path):
                continue
            
            # Пропускаємо довірені шляхи
            if any(trusted.lower() in scan_path.lower() for trusted in config.TRUSTED_PATHS):
                continue
            
            try:
                for root, dirs, files in os.walk(scan_path):
                    # Обмежуємо глибину сканування
                    depth = root.count(os.sep) - scan_path.count(os.sep)
                    if depth > config.SCAN_DEPTH_LIMIT:
                        dirs[:] = []
                        continue
                    
                    for file in files:
                        file_path = os.path.join(root, file)
                        
                        # Перевіряємо розширення
                        _, ext = os.path.splitext(file)
                        if ext.lower() not in ['.exe', '.dll', '.ps1', '.bat', '.js', '.vbs', '.scr', '.com']:
                            continue
                        
                        # Уникаємо дублікатів
                        if file_path in self.scanned_files:
                            continue
                        self.scanned_files.add(file_path)
                        
                        files_scanned += 1
                        
                        # Збираємо інформацію про файл
                        file_info = self.get_file_info(file_path)
                        if not file_info:
                            continue
                        
                        files_analyzed += 1
                        
                        # Аналізуємо файл
                        finding = self._analyze_file(file_path, file_info)
                        if finding:
                            findings.append(finding)
            
            except PermissionError:
                logger.warning(f"Немає доступу до {scan_path}")
                continue
            except Exception as e:
                logger.debug(f"Помилка при скануванні {scan_path}: {e}")
                continue
        
        logger.info(f"Сканування файлів завершено: {files_scanned} файлів перевірено, {files_analyzed} проаналізовано, {len(findings)} загроз знайдено")
        return findings
    
    def _analyze_file(self, file_path: str, file_info: FileInfo) -> Optional[ThreatFinding]:
        """
        Аналізує файл на підозрілу активність
        
        Args:
            file_path: Шлях до файлу
            file_info: Інформація про файл
        
        Returns:
            ThreatFinding якщо знайдено загрозу, інакше None
        """
        reasons = []
        score = 0
        
        # 1. Перевірка підозрілих розширень
        if file_info.extension in config.SUSPICIOUS_EXTENSIONS:
            score += config.SCORE_SUSPICIOUS_NAME
            reasons.append(f"Підозріле розширення: {file_info.extension}")
        
        # 2. Перевірка цифрового підпису
        if file_info.signature_info:
            if not file_info.signature_info.signed:
                score += config.SCORE_UNSIGNED_EXE
                reasons.append("Файл без цифрового підпису")
            elif not self.signature_checker.is_trusted_signer(file_info.signature_info):
                score += config.SCORE_UNSIGNED_EXE // 2
                reasons.append(f"Невідомий видавець підпису")
        else:
            # Для виконуваних файлів підпис обов'язковий
            if file_info.extension in ['.exe', '.dll', '.sys']:
                score += config.SCORE_UNSIGNED_EXE
                reasons.append("Не вдалося перевірити цифровий підпис")
        
        # 3. Перевірка entropy (висока = packer)
        if file_info.entropy:
            if file_info.entropy >= config.ENTROPY_THRESHOLD_HIGH:
                score += config.SCORE_HIGH_ENTROPY
                reasons.append(f"Висока entropy (packer?): {file_info.entropy:.2f}")
            elif file_info.entropy >= config.ENTROPY_THRESHOLD_MEDIUM:
                score += config.SCORE_HIGH_ENTROPY // 2
                reasons.append(f"Середня entropy: {file_info.entropy:.2f}")
        
        # 4. Перевірка розташування
        if file_info.in_temp:
            score += config.SCORE_TEMP_LOCATION
            reasons.append("Файл у Temp каталозі")
        
        if file_info.in_appdata:
            score += config.SCORE_APPDATA_LOCATION
            reasons.append("Файл у AppData")
        
        # 5. Перевірка static heuristics
        static_findings = self.check_static_heuristics(file_path, file_info)
        if static_findings:
            score += config.SCORE_CRYPTO_KEYWORDS
            reasons.extend(static_findings)
        
        # 6. Перевірка виконання
        if file_info.was_executed:
            score += 5  # Невеликий бонус
            reasons.append("Файл виконувався (Prefetch)")
        
        # 7. VirusTotal enrichment (якщо доступне)
        if file_info.virustotal_info and file_info.virustotal_info.checked:
            vt_info = file_info.virustotal_info
            if vt_info.status == 'malicious':
                if vt_info.malicious >= config.VT_MALICIOUS_THRESHOLD_HIGH:
                    score += 15  # VT підтверджує HIGH ризик
                    reasons.append(f"VirusTotal: {vt_info.malicious} malicious детекцій")
                else:
                    score += 10
                    reasons.append(f"VirusTotal: {vt_info.malicious} malicious детекцій")
            elif vt_info.status == 'suspicious':
                if vt_info.suspicious >= config.VT_SUSPICIOUS_THRESHOLD_MEDIUM:
                    score += 10
                    reasons.append(f"VirusTotal: {vt_info.suspicious} suspicious детекцій")
                else:
                    score += 5
                    reasons.append(f"VirusTotal: {vt_info.suspicious} suspicious детекцій")
            elif vt_info.status == 'clean' and score > config.SCORE_THRESHOLD_MEDIUM:
                # VT чистий, але локальні ознаки вказують на загрозу
                # Не знижуємо score, але додаємо примітку
                reasons.append("VirusTotal: чистий (але є локальні ознаки)")
        
        # Зниження ризику для легітимних підписів
        if file_info.signature_info:
            reduction = self.signature_checker.get_risk_reduction(
                file_info.signature_info,
                file_path
            )
            score += reduction
        
        # Перевірка crypto-бібліотек (не майнер без поведінкових ознак)
        if self.signature_checker.is_crypto_library(file_path):
            if score < config.SCORE_THRESHOLD_MEDIUM:
                # Якщо тільки crypto-бібліотека без інших ознак - не загроза
                return None
        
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
            object_type=ObjectType.FILE,
            object_id=file_path,
            severity=severity,
            confidence=confidence,
            reasons=reasons,
            file_info=file_info,
            hash_sha256=file_info.sha256,
            virustotal_info=file_info.virustotal_info
        )
        
        return finding

