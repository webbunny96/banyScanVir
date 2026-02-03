"""
Модуль сканування мережевих з'єднань для виявлення майнерів
"""

import psutil
import socket
from typing import List, Optional, Dict
from datetime import datetime, timedelta
from ..core.models import NetworkConnection, ThreatFinding, ObjectType, Severity
from ..core.logger import get_logger
from ..core import config

logger = get_logger()


class NetworkScanner:
    """Клас для сканування мережевих з'єднань"""
    
    def __init__(self):
        self.connection_start_times: Dict[tuple, datetime] = {}  # (pid, remote_addr, remote_port) -> start_time
    
    def is_external_ip(self, ip: str) -> bool:
        """
        Перевіряє чи є IP зовнішньою адресою
        
        Args:
            ip: IP адреса
        
        Returns:
            True якщо зовнішня адреса
        """
        if not ip:
            return False
        
        # Локальні адреси
        local_prefixes = ['127.', '192.168.', '10.', '172.16.', '172.17.', 
                         '172.18.', '172.19.', '172.20.', '172.21.', '172.22.',
                         '172.23.', '172.24.', '172.25.', '172.26.', '172.27.',
                         '172.28.', '172.29.', '172.30.', '172.31.', '169.254.']
        
        if ip.lower() in ['localhost', '::1']:
            return False
        
        for prefix in local_prefixes:
            if ip.startswith(prefix):
                return False
        
        return True
    
    def is_suspicious_domain(self, address: str) -> bool:
        """
        Перевіряє чи є домен підозрілим
        
        Args:
            address: IP або домен
        
        Returns:
            True якщо підозрілий
        """
        address_lower = address.lower()
        return any(domain in address_lower for domain in config.SUSPICIOUS_DOMAINS)
    
    def get_network_connections(self) -> List[NetworkConnection]:
        """
        Отримує список активних мережевих з'єднань
        
        Returns:
            Список NetworkConnection
        """
        connections = []
        
        try:
            net_conns = psutil.net_connections(kind='inet')
            
            for conn in net_conns:
                if conn.status != 'ESTABLISHED':
                    continue
                
                try:
                    local_addr = conn.laddr.ip if conn.laddr else ""
                    local_port = conn.laddr.port if conn.laddr else 0
                    remote_addr = conn.raddr.ip if conn.raddr else ""
                    remote_port = conn.raddr.port if conn.raddr else 0
                    
                    # Отримуємо ім'я процесу
                    process_name = None
                    try:
                        proc = psutil.Process(conn.pid)
                        process_name = proc.name()
                    except:
                        pass
                    
                    # Обчислюємо тривалість з'єднання
                    conn_key = (conn.pid, remote_addr, remote_port)
                    duration = None
                    
                    if conn_key in self.connection_start_times:
                        start_time = self.connection_start_times[conn_key]
                        duration = (datetime.now() - start_time).total_seconds()
                    else:
                        self.connection_start_times[conn_key] = datetime.now()
                    
                    net_conn = NetworkConnection(
                        pid=conn.pid,
                        local_address=local_addr,
                        local_port=local_port,
                        remote_address=remote_addr,
                        remote_port=remote_port,
                        protocol="TCP",  # psutil не завжди повертає UDP для ESTABLISHED
                        status=conn.status,
                        process_name=process_name,
                        duration_seconds=duration
                    )
                    
                    connections.append(net_conn)
                
                except Exception as e:
                    logger.debug(f"Помилка при обробці з'єднання: {e}")
                    continue
        
        except Exception as e:
            logger.error(f"Помилка при отриманні мережевих з'єднань: {e}")
        
        return connections
    
    def scan_network(self) -> List[ThreatFinding]:
        """
        Сканує мережеві з'єднання на підозрілу активність
        
        Returns:
            Список знайдених загроз
        """
        findings: List[ThreatFinding] = []
        logger.info("Початок сканування мережевих з'єднань...")
        
        connections = self.get_network_connections()
        logger.info(f"Знайдено {len(connections)} активних з'єднань")
        
        for conn in connections:
            finding = self._analyze_connection(conn)
            if finding:
                findings.append(finding)
        
        logger.info(f"Сканування мережі завершено: {len(findings)} загроз знайдено")
        return findings
    
    def _analyze_connection(self, conn: NetworkConnection) -> Optional[ThreatFinding]:
        """
        Аналізує мережеве з'єднання на підозрілу активність
        
        Args:
            conn: Інформація про з'єднання
        
        Returns:
            ThreatFinding якщо знайдено загрозу, інакше None
        """
        reasons = []
        score = 0
        
        # 1. Перевірка підозрілих портів
        is_suspicious_port = (
            conn.local_port in config.SUSPICIOUS_PORTS or
            conn.remote_port in config.SUSPICIOUS_PORTS
        )
        
        if is_suspicious_port:
            score += config.SCORE_SUSPICIOUS_PORT
            reasons.append(f"Підозрілий порт майнінгу: {conn.remote_port}")
        
        # 2. Перевірка зовнішніх IP
        if self.is_external_ip(conn.remote_address):
            score += config.SCORE_EXTERNAL_IP
            reasons.append(f"Зовнішнє з'єднання: {conn.remote_address}")
        
        # 3. Перевірка підозрілих доменів
        if self.is_suspicious_domain(conn.remote_address):
            score += config.SCORE_SUSPICIOUS_PORT
            reasons.append(f"Підозрілий домен: {conn.remote_address}")
        
        # 4. Перевірка тривалості з'єднання (довгі persistent connections)
        if conn.duration_seconds and conn.duration_seconds > 3600:  # Більше 1 години
            score += 5
            reasons.append(f"Довге з'єднання: {conn.duration_seconds/3600:.1f} годин")
        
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
            object_type=ObjectType.NETWORK,
            object_id=f"{conn.pid}:{conn.remote_address}:{conn.remote_port}",
            severity=severity,
            confidence=confidence,
            reasons=reasons,
            network_info=conn
        )
        
        return finding

