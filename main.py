"""
Головний файл програми AutoDelMiner
Forensic-сканер для виявлення криптомайнерів
"""

import sys
import argparse
import json
from datetime import datetime
from typing import List
import logging

from bany_scan_vir.core.models import ThreatFinding, Severity
from bany_scan_vir.scanners import (
    ProcessScanner, FileScanner, NetworkScanner, PersistenceScanner
)
from bany_scan_vir.core.risk_engine import RiskEngine
from bany_scan_vir.core.logger import setup_logger, get_logger
from bany_scan_vir.utils import check_admin_rights, print_banner
from bany_scan_vir.core import config


class AutoDelMiner:
    """Головний клас програми"""
    
    def __init__(self):
        self.process_scanner = ProcessScanner()
        self.file_scanner = FileScanner()
        self.network_scanner = NetworkScanner()
        self.persistence_scanner = PersistenceScanner()
        self.risk_engine = RiskEngine()
        self.logger = get_logger()
    
    def scan_all(self) -> List[ThreatFinding]:
        """
        Виконує повне сканування системи
        
        Returns:
            Список знайдених загроз
        """
        self.logger.info("="*70)
        self.logger.info("ПОЧАТОК FORENSIC-СКАНУВАННЯ СИСТЕМИ")
        self.logger.info("="*70)
        
        all_findings = []
        
        # 1. Сканування процесів
        self.logger.info("\n[1/4] Сканування процесів...")
        process_findings = self.process_scanner.scan_processes()
        all_findings.extend(process_findings)
        self.logger.info(f"Знайдено {len(process_findings)} загроз у процесах")
        
        # 2. Сканування файлів
        self.logger.info("\n[2/4] Сканування файлів...")
        file_findings = self.file_scanner.scan_files()
        all_findings.extend(file_findings)
        self.logger.info(f"Знайдено {len(file_findings)} загроз у файлах")
        
        # 3. Сканування мережі
        self.logger.info("\n[3/4] Сканування мережевих з'єднань...")
        network_findings = self.network_scanner.scan_network()
        all_findings.extend(network_findings)
        self.logger.info(f"Знайдено {len(network_findings)} загроз у мережі")
        
        # 4. Сканування автозапуску
        self.logger.info("\n[4/4] Сканування механізмів автозапуску...")
        persistence_findings = self.persistence_scanner.scan_persistence()
        all_findings.extend(persistence_findings)
        self.logger.info(f"Знайдено {len(persistence_findings)} загроз у автозапуску")
        
        # 5. Кореляція та оцінка ризиків
        self.logger.info("\n[5/5] Кореляція знахідок та оцінка ризиків...")
        correlated_findings = self.risk_engine.correlate_findings(all_findings)
        
        # 6. Зменшення false positives
        final_findings = self.risk_engine.reduce_false_positives(correlated_findings)
        
        self.logger.info(f"\nСканування завершено: {len(final_findings)} загроз після кореляції та фільтрації")
        
        return final_findings
    
    def print_summary(self, findings: List[ThreatFinding]):
        """
        Виводить підсумкову інформацію
        
        Args:
            findings: Список знайдених загроз
        """
        summary = self.risk_engine.generate_summary(findings)
        
        print("\n" + "="*70)
        print("ПІДСУМКОВА СТАТИСТИКА")
        print("="*70)
        print(f"\nВсього знайдено загроз: {summary['total_findings']}")
        
        print("\nЗа серйозністю:")
        for severity, count in summary['by_severity'].items():
            if count > 0:
                print(f"  {severity}: {count}")
        
        print("\nЗа типом:")
        for obj_type, count in summary['by_type'].items():
            if count > 0:
                print(f"  {obj_type}: {count}")
        
        if summary['correlated_groups'] > 0:
            print(f"\nКорельованих груп: {summary['correlated_groups']}")
        
        # Виводимо критичні знахідки
        critical_findings = [f for f in findings if f.severity == Severity.CRITICAL]
        if critical_findings:
            print(f"\n⚠️  КРИТИЧНІ ЗАГРОЗИ ({len(critical_findings)}):")
            for i, finding in enumerate(critical_findings[:10], 1):  # Перші 10
                print(f"  {i}. [{finding.object_type.value}] {finding.object_id}")
                print(f"     Confidence: {finding.confidence}% | Причин: {len(finding.reasons)}")
                
                # Виводимо VT інформацію якщо є
                if finding.virustotal_info and finding.virustotal_info.checked:
                    vt = finding.virustotal_info
                    vt_status = f"VT: {vt.malicious} malicious, {vt.suspicious} suspicious"
                    if vt.cached:
                        vt_status += " (cached)"
                    print(f"     {vt_status}")
                
                if finding.reasons:
                    print(f"     Причини: {', '.join(finding.reasons[:3])}")
    
    def save_json_report(self, findings: List[ThreatFinding], filename: str):
        """
        Зберігає звіт у JSON форматі
        
        Args:
            findings: Список знайдених загроз
            filename: Ім'я файлу (може бути відносним або абсолютним шляхом)
        """
        try:
            import os
            from pathlib import Path
            
            # Створюємо папку reports якщо її немає
            reports_dir = Path('reports')
            reports_dir.mkdir(exist_ok=True)
            
            # Якщо filename не містить шлях до reports, додаємо його
            if not filename.startswith('reports'):
                filepath = reports_dir / filename
            else:
                filepath = Path(filename)
            
            summary = self.risk_engine.generate_summary(findings)
            
            report = {
                'scan_info': {
                    'timestamp': datetime.now().isoformat(),
                    'total_findings': len(findings),
                    'summary': summary
                },
                'findings': [f.to_dict() for f in findings]
            }
            
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            
            self.logger.info(f"JSON звіт збережено: {filepath}")
        
        except Exception as e:
            self.logger.error(f"Помилка при збереженні JSON звіту: {e}")


def main():
    """Головна функція програми"""
    parser = argparse.ArgumentParser(
        description='AutoDelMiner - Forensic-сканер для виявлення криптомайнерів',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Приклади використання:
  python main.py                    # Повне сканування з JSON звітом
  python main.py --scan-only         # Тільки сканування без видалення
  python main.py --json report.json # Зберегти JSON звіт
  python main.py --severity CRITICAL # Фільтр за серйозністю
        """
    )
    
    parser.add_argument(
        '--scan-only',
        action='store_true',
        help='Тільки сканування без видалення'
    )
    
    parser.add_argument(
        '--json',
        type=str,
        metavar='FILE',
        help='Зберегти JSON звіт у файл'
    )
    
    parser.add_argument(
        '--log-file',
        type=str,
        metavar='FILE',
        help='Зберегти логи у файл'
    )
    
    parser.add_argument(
        '--severity',
        type=str,
        choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
        help='Фільтр за мінімальною серйозністю'
    )
    
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Детальний вивід'
    )
    
    args = parser.parse_args()
    
    # Налаштування логера
    # Читаємо LOG_LEVEL з .env або використовуємо аргументи
    env_log_level = os.getenv('LOG_LEVEL', 'INFO').upper()
    log_level_map = {
        'DEBUG': logging.DEBUG,
        'INFO': logging.INFO,
        'WARNING': logging.WARNING,
        'ERROR': logging.ERROR,
        'CRITICAL': logging.CRITICAL
    }
    default_log_level = log_level_map.get(env_log_level, logging.INFO)
    
    if args.verbose:
        log_level = logging.DEBUG
    else:
        log_level = default_log_level
    
    # Читаємо LOG_FILE з .env якщо не вказано в аргументах
    log_file = args.log_file or os.getenv('LOG_FILE') or None
    if log_file == '':
        log_file = None
    
    setup_logger(level=log_level, log_file=log_file)
    logger = get_logger()
    
    # Виведення банера
    print_banner()
    
    # Перевірка прав адміністратора
    if not check_admin_rights():
        logger.warning("Програма запущена без прав адміністратора.")
        logger.warning("Деякі операції можуть бути недоступні.")
        logger.warning("Для повної функціональності запустіть як адміністратор.\n")
    
    # Створення сканера
    scanner = AutoDelMiner()
    
    # Виконання сканування
    try:
        findings = scanner.scan_all()
        
        # Фільтрація за severity якщо вказано
        if args.severity:
            severity_map = {
                'LOW': Severity.LOW,
                'MEDIUM': Severity.MEDIUM,
                'HIGH': Severity.HIGH,
                'CRITICAL': Severity.CRITICAL
            }
            min_severity = severity_map[args.severity]
            findings = [f for f in findings if f.severity.value >= min_severity.value]
            logger.info(f"Відфільтровано за severity >= {args.severity}: {len(findings)} загроз")
        
        # Виведення підсумку
        scanner.print_summary(findings)
        
        # Збереження JSON звіту
        if args.json:
            scanner.save_json_report(findings, args.json)
        elif not args.scan_only:
            # За замовчуванням зберігаємо JSON у папку reports/
            default_json = f"miner_scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            scanner.save_json_report(findings, default_json)
        
        # Видалення (якщо не --scan-only)
        if not args.scan_only and findings:
            print("\n" + "="*70)
            print("ВИДАЛЕННЯ ЗАГРОЗ")
            print("="*70)
            print("\nДля видалення використовуйте модуль remover.py")
            print("або запустіть програму з параметрами видалення.")
        
        logger.info("\nРобота програми завершена.")
    
    except KeyboardInterrupt:
        logger.warning("\nПрограму перервано користувачем")
        sys.exit(1)
    except Exception as e:
        logger.error(f"\nКритична помилка: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
