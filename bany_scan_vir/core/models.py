"""
Моделі даних для forensic-сканера майнерів
"""

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Any
from datetime import datetime
from enum import Enum


class Severity(str, Enum):
    """Рівні серйозності загрози"""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ObjectType(str, Enum):
    """Типи об'єктів для аналізу"""
    PROCESS = "process"
    FILE = "file"
    NETWORK = "network"
    PERSISTENCE = "persistence"
    SERVICE = "service"
    SCHEDULED_TASK = "scheduled_task"


@dataclass
class SignatureInfo:
    """Інформація про цифровий підпис"""
    signed: bool
    valid: bool
    issuer: Optional[str] = None
    subject: Optional[str] = None
    status: Optional[str] = None  # Valid, Invalid, Expired, NotSigned
    timestamp: Optional[str] = None
    error: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProcessInfo:
    """Детальна інформація про процес"""
    pid: int
    name: str
    executable_path: str
    parent_pid: Optional[int] = None
    command_line: Optional[str] = None
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    gpu_percent: float = 0.0
    has_gui: bool = False
    username: Optional[str] = None
    creation_time: Optional[datetime] = None
    signature_info: Optional[SignatureInfo] = None
    
    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        if self.creation_time:
            result['creation_time'] = self.creation_time.isoformat()
        if self.signature_info:
            result['signature_info'] = self.signature_info.to_dict()
        return result


@dataclass
class VirusTotalInfo:
    """Інформація про перевірку VirusTotal"""
    checked: bool = False
    cached: bool = False
    status: Optional[str] = None  # malicious, suspicious, clean, unknown
    malicious: int = 0
    suspicious: int = 0
    total_engines: int = 0
    engines: List[str] = field(default_factory=list)
    confidence: int = 0
    last_analysis_date: Optional[str] = None
    error: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FileInfo:
    """Детальна інформація про файл"""
    path: str
    name: str
    size_bytes: int
    sha256: Optional[str] = None
    md5: Optional[str] = None
    entropy: Optional[float] = None  # 0-8, висока = packer
    compile_timestamp: Optional[datetime] = None
    signature_info: Optional[SignatureInfo] = None
    extension: Optional[str] = None
    was_executed: bool = False  # Prefetch / Recent
    in_temp: bool = False
    in_appdata: bool = False
    virustotal_info: Optional[VirusTotalInfo] = None
    
    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        if self.compile_timestamp:
            result['compile_timestamp'] = self.compile_timestamp.isoformat()
        if self.signature_info:
            result['signature_info'] = self.signature_info.to_dict()
        if self.virustotal_info:
            result['virustotal_info'] = self.virustotal_info.to_dict()
        return result


@dataclass
class NetworkConnection:
    """Інформація про мережеве з'єднання"""
    pid: int
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    protocol: str  # TCP/UDP
    status: str
    process_name: Optional[str] = None
    duration_seconds: Optional[float] = None
    bytes_sent: Optional[int] = None
    bytes_recv: Optional[int] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PersistenceEntry:
    """Запис автозапуску"""
    type: str  # registry, startup_folder, service, scheduled_task, wmi
    name: str
    path: Optional[str] = None
    registry_key: Optional[str] = None
    registry_value: Optional[str] = None
    file_info: Optional[FileInfo] = None
    signature_info: Optional[SignatureInfo] = None
    
    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        if self.file_info:
            result['file_info'] = self.file_info.to_dict()
        if self.signature_info:
            result['signature_info'] = self.signature_info.to_dict()
        return result


@dataclass
class ThreatFinding:
    """Знайдена загроза з детальною інформацією"""
    object_type: ObjectType
    object_id: str  # PID для процесу, path для файлу
    severity: Severity
    confidence: int  # 0-100
    reasons: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    
    # Контекстна інформація
    process_info: Optional[ProcessInfo] = None
    file_info: Optional[FileInfo] = None
    network_info: Optional[NetworkConnection] = None
    persistence_info: Optional[PersistenceEntry] = None
    
    # Додаткові метадані
    hash_sha256: Optional[str] = None
    correlation_ids: List[str] = field(default_factory=list)  # Зв'язки з іншими знахідками
    virustotal_info: Optional[VirusTotalInfo] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Конвертує в словник для JSON"""
        result = {
            'object': self.object_type.value,
            'object_id': self.object_id,
            'severity': self.severity.value,
            'confidence': self.confidence,
            'reasons': self.reasons,
            'timestamp': self.timestamp,
            'hash': self.hash_sha256,
            'correlation_ids': self.correlation_ids
        }
        
        if self.process_info:
            result['process'] = self.process_info.to_dict()
        if self.file_info:
            result['file'] = self.file_info.to_dict()
        if self.network_info:
            result['network'] = self.network_info.to_dict()
        if self.persistence_info:
            result['persistence'] = self.persistence_info.to_dict()
        
        if self.virustotal_info:
            result['virustotal'] = self.virustotal_info.to_dict()
        
        return result
    
    def add_reason(self, reason: str):
        """Додає причину до списку"""
        if reason not in self.reasons:
            self.reasons.append(reason)

