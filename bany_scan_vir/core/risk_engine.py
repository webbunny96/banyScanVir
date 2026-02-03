"""
Модуль кореляції та фінальної оцінки ризиків
"""

from typing import List, Dict, Set
from collections import defaultdict
from .models import ThreatFinding, ObjectType, Severity
from .logger import get_logger
from . import config

logger = get_logger()


class RiskEngine:
    """Клас для кореляції знахідок та фінальної оцінки ризиків"""
    
    def __init__(self):
        self.findings_by_hash: Dict[str, List[ThreatFinding]] = defaultdict(list)
        self.findings_by_pid: Dict[str, List[ThreatFinding]] = defaultdict(list)
        self.findings_by_path: Dict[str, List[ThreatFinding]] = defaultdict(list)
    
    def correlate_findings(self, all_findings: List[ThreatFinding]) -> List[ThreatFinding]:
        """
        Корелює знахідки між собою та оновлює scoring
        
        Args:
            all_findings: Всі знайдені загрози
        
        Returns:
            Оновлений список загроз з кореляцією
        """
        logger.info("Початок кореляції знахідок...")
        
        # Групуємо знахідки за хешем, PID та шляхом
        self._group_findings(all_findings)
        
        # Корелюємо та оновлюємо scoring
        correlated_findings = []
        
        for finding in all_findings:
            # Знаходимо пов'язані знахідки
            related_findings = self._find_related_findings(finding)
            
            # Оновлюємо scoring на основі кореляції
            updated_finding = self._update_scoring_with_correlation(finding, related_findings)
            
            # Додаємо correlation_ids
            for related in related_findings:
                if related.object_id not in updated_finding.correlation_ids:
                    updated_finding.correlation_ids.append(related.object_id)
            
            correlated_findings.append(updated_finding)
        
        logger.info(f"Кореляція завершена: {len(correlated_findings)} знахідок оброблено")
        return correlated_findings
    
    def _group_findings(self, findings: List[ThreatFinding]):
        """Групує знахідки за різними критеріями"""
        self.findings_by_hash.clear()
        self.findings_by_pid.clear()
        self.findings_by_path.clear()
        
        for finding in findings:
            # За хешем
            if finding.hash_sha256:
                self.findings_by_hash[finding.hash_sha256].append(finding)
            
            # За PID (для процесів)
            if finding.process_info:
                pid_str = str(finding.process_info.pid)
                self.findings_by_pid[pid_str].append(finding)
            
            # За шляхом
            if finding.file_info:
                self.findings_by_path[finding.file_info.path].append(finding)
            elif finding.process_info:
                self.findings_by_path[finding.process_info.executable_path].append(finding)
            elif finding.persistence_info and finding.persistence_info.path:
                self.findings_by_path[finding.persistence_info.path].append(finding)
    
    def _find_related_findings(self, finding: ThreatFinding) -> List[ThreatFinding]:
        """
        Знаходить пов'язані знахідки
        
        Args:
            finding: Поточна знахідка
        
        Returns:
            Список пов'язаних знахідок
        """
        related = []
        
        # За хешем
        if finding.hash_sha256:
            related.extend([
                f for f in self.findings_by_hash[finding.hash_sha256]
                if f.object_id != finding.object_id
            ])
        
        # За PID
        if finding.process_info:
            pid_str = str(finding.process_info.pid)
            related.extend([
                f for f in self.findings_by_pid[pid_str]
                if f.object_id != finding.object_id
            ])
        
        # За шляхом
        path = None
        if finding.file_info:
            path = finding.file_info.path
        elif finding.process_info:
            path = finding.process_info.executable_path
        elif finding.persistence_info:
            path = finding.persistence_info.path
        
        if path:
            related.extend([
                f for f in self.findings_by_path[path]
                if f.object_id != finding.object_id
            ])
        
        # Прибираємо дублікати
        seen_ids = {finding.object_id}
        unique_related = []
        for f in related:
            if f.object_id not in seen_ids:
                seen_ids.add(f.object_id)
                unique_related.append(f)
        
        return unique_related
    
    def _update_scoring_with_correlation(
        self, 
        finding: ThreatFinding, 
        related_findings: List[ThreatFinding]
    ) -> ThreatFinding:
        """
        Оновлює scoring на основі кореляції з іншими знахідками
        
        Args:
            finding: Поточна знахідка
            related_findings: Пов'язані знахідки
        
        Returns:
            Оновлена знахідка
        """
        if not related_findings:
            return finding
        
        # Підраховуємо бонус за кореляцію
        correlation_bonus = 0
        
        # Перевіряємо комбінації ознак
        has_process = any(f.object_type == ObjectType.PROCESS for f in related_findings)
        has_file = any(f.object_type == ObjectType.FILE for f in related_findings)
        has_network = any(f.object_type == ObjectType.NETWORK for f in related_findings)
        has_persistence = any(f.object_type == ObjectType.PERSISTENCE for f in related_findings)
        
        # Критичні комбінації
        if has_process and has_network and has_persistence:
            correlation_bonus += config.CORRELATION_BONUS * 2
            finding.add_reason("КРИТИЧНА КОМБІНАЦІЯ: Процес + Мережа + Автозапуск")
        
        elif has_process and has_network:
            correlation_bonus += config.CORRELATION_BONUS
            finding.add_reason("КОРЕЛЯЦІЯ: Процес з мережевим з'єднанням")
        
        elif has_file and has_persistence:
            correlation_bonus += config.CORRELATION_BONUS
            finding.add_reason("КОРЕЛЯЦІЯ: Файл з автозапуском")
        
        elif has_process and has_persistence:
            correlation_bonus += config.CORRELATION_BONUS
            finding.add_reason("КОРЕЛЯЦІЯ: Процес з автозапуском")
        
        # VirusTotal enrichment для кореляції
        if finding.virustotal_info and finding.virustotal_info.checked:
            vt_info = finding.virustotal_info
            # Якщо локальні ознаки HIGH + VT підтверджує → CRITICAL
            if finding.severity == Severity.HIGH and vt_info.status == 'malicious':
                if vt_info.malicious >= config.VT_MALICIOUS_THRESHOLD_HIGH:
                    correlation_bonus += 10
                    finding.add_reason(f"VT підтвердження: {vt_info.malicious} malicious детекцій")
            # Якщо є поведінкові ознаки + VT підтверджує → підвищуємо
            elif finding.severity == Severity.MEDIUM and vt_info.status in ['malicious', 'suspicious']:
                correlation_bonus += 5
                finding.add_reason(f"VT enrichment: {vt_info.status}")
        
        # Оновлюємо confidence
        new_confidence = min(100, finding.confidence + correlation_bonus)
        
        # Оновлюємо severity якщо потрібно
        new_severity = finding.severity
        if new_confidence >= config.SCORE_THRESHOLD_CRITICAL and finding.severity != Severity.CRITICAL:
            new_severity = Severity.CRITICAL
        elif new_confidence >= config.SCORE_THRESHOLD_HIGH and finding.severity not in [Severity.CRITICAL, Severity.HIGH]:
            new_severity = Severity.HIGH
        
        # Створюємо оновлену знахідку
        finding.confidence = new_confidence
        finding.severity = new_severity
        
        return finding
    
    def reduce_false_positives(self, findings: List[ThreatFinding]) -> List[ThreatFinding]:
        """
        Зменшує false positives на основі контексту
        
        Args:
            findings: Список знахідок
        
        Returns:
            Відфільтрований список знахідок
        """
        filtered = []
        
        for finding in findings:
            # Перевірка crypto-бібліотек
            if finding.file_info:
                from signature_checker import SignatureChecker
                checker = SignatureChecker()
                if checker.is_crypto_library(finding.file_info.path):
                    # Якщо тільки crypto-бібліотека без інших ознак - пропускаємо
                    if finding.confidence < config.SCORE_THRESHOLD_MEDIUM:
                        logger.debug(f"Пропущено crypto-бібліотеку без поведінкових ознак: {finding.object_id}")
                        continue
            
            # Перевірка довірених підписів без інших ознак
            if finding.process_info and finding.process_info.signature_info:
                from signature_checker import SignatureChecker
                checker = SignatureChecker()
                if checker.is_trusted_signer(finding.process_info.signature_info):
                    if finding.confidence < config.SCORE_THRESHOLD_MEDIUM:
                        logger.debug(f"Пропущено процес з довіреним підписом без інших ознак: {finding.object_id}")
                        continue
            
            filtered.append(finding)
        
        logger.info(f"False positive reduction: {len(findings)} -> {len(filtered)} знахідок")
        return filtered
    
    def generate_summary(self, findings: List[ThreatFinding]) -> Dict:
        """
        Генерує підсумкову статистику
        
        Args:
            findings: Список знахідок
        
        Returns:
            Словник зі статистикою
        """
        summary = {
            'total_findings': len(findings),
            'by_severity': {
                'CRITICAL': 0,
                'HIGH': 0,
                'MEDIUM': 0,
                'LOW': 0
            },
            'by_type': {
                'process': 0,
                'file': 0,
                'network': 0,
                'persistence': 0
            },
            'correlated_groups': 0
        }
        
        for finding in findings:
            # За severity
            summary['by_severity'][finding.severity.value] += 1
            
            # За типом
            summary['by_type'][finding.object_type.value] += 1
        
        # Підраховуємо корельовані групи
        correlated_hashes = set()
        for finding in findings:
            if finding.hash_sha256 and len(finding.correlation_ids) > 0:
                correlated_hashes.add(finding.hash_sha256)
        
        summary['correlated_groups'] = len(correlated_hashes)
        
        return summary

