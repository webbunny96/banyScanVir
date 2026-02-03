"""
Модуль для сканування системи на наявність майнерів
"""

import os
import psutil
import socket
import platform
import winreg
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass, field
from datetime import datetime
# Legacy imports - для сумісності зі старим кодом
try:
    from bany_scan_vir.core import config
    from bany_scan_vir.security.security_checks import SecurityChecker
except ImportError:
    # Fallback для старих імпортів
    import config
    try:
        from security_checks import SecurityChecker
    except ImportError:
        SecurityChecker = None


@dataclass
class MinerThreat:
    """Клас для зберігання інформації про знайдений майнер"""
    threat_type: str  # 'process', 'file', 'network', 'autostart'
    name: str
    path: str = ""
    pid: int = None
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    gpu_percent: float = 0.0
    disk_percent: float = 0.0
    network_bytes_per_sec: float = 0.0
    port: int = None
    remote_address: str = ""
    digital_signature: Optional[Dict] = None
    file_hash_sha256: Optional[str] = None
    description: str = ""
    severity: str = "medium"  # 'low', 'medium', 'high'
    timestamp: str = ""
    warnings: List[str] = field(default_factory=list)


class SystemScanner:
    """Клас для сканування системи на майнери"""
    
    def __init__(self):
        self.threats: List[MinerThreat] = []
        self.username = os.getenv('USERNAME', 'Unknown')
    
    def scan_all(self) -> List[MinerThreat]:
        """Виконує повне сканування системи"""
        print("[*] Початок сканування системи...")
        
        self.threats.clear()
        
        # Сканування процесів
        print("[*] Сканування запущених процесів...")
        self._scan_processes()
        
        # Сканування мережевих з'єднань
        print("[*] Сканування мережевих з'єднань...")
        self._scan_network_connections()
        
        # Сканування автозавантаження
        print("[*] Сканування автозавантаження...")
        self._scan_autostart()
        
        # Сканування файлів
        print("[*] Сканування файлів...")
        self._scan_files()
        
        print(f"[+] Сканування завершено. Знайдено загроз: {len(self.threats)}")
        return self.threats
    
    def _scan_processes(self):
        """Сканує запущені процеси на підозрілі майнери з розширеними перевірками"""
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'memory_info']):
            try:
                proc_info = proc.info
                proc_name = proc_info['name'].lower()
                exe_path = proc_info.get('exe', '')
                
                # Отримуємо використання ресурсів
                try:
                    cpu_percent = proc.cpu_percent(interval=0.1)
                except:
                    cpu_percent = 0.0
                
                memory_info = proc_info.get('memory_info')
                memory_mb = memory_info.rss / (1024 * 1024) if memory_info else 0.0
                
                # Отримуємо використання диска
                try:
                    io_counters = proc.io_counters()
                    disk_read = io_counters.read_bytes if io_counters else 0
                    disk_write = io_counters.write_bytes if io_counters else 0
                    # Наближена оцінка використання диска (байт/сек)
                    disk_activity = (disk_read + disk_write) / 1024 / 1024  # MB
                except:
                    disk_activity = 0.0
                
                # Перевірка мережевої активності через наявність з'єднань до підозрілих портів
                network_bytes = 0.0
                try:
                    connections = proc.connections()
                    if connections:
                        # Перевіряємо чи є з'єднання до підозрілих портів
                        for conn in connections:
                            if conn.status == 'ESTABLISHED':
                                remote_port = conn.raddr.port if conn.raddr else None
                                if remote_port in config.SUSPICIOUS_PORTS:
                                    network_bytes = 1.0  # Позначаємо як підозрілу активність
                                    break
                except:
                    pass
                
                # Перевірка на підозрілі імена
                is_suspicious_name = any(
                    suspicious in proc_name 
                    for suspicious in config.SUSPICIOUS_PROCESS_NAMES
                )
                
                # Перевірка на високе навантаження
                high_cpu = cpu_percent > config.CPU_THRESHOLD_MEDIUM
                high_network = network_bytes > (config.NETWORK_THRESHOLD_BYTES / 1024 / 1024)
                
                # Перевірка цифрового підпису та хешу для підозрілих процесів
                digital_signature = None
                file_hash = None
                warnings = []
                
                if exe_path and os.path.exists(exe_path):
                    # Перевірка цифрового підпису
                    sig_info = SecurityChecker.check_digital_signature(exe_path)
                    digital_signature = sig_info
                    
                    if SecurityChecker.is_suspicious_signature(sig_info):
                        if not sig_info.get('signed', False):
                            warnings.append("Файл не має цифрового підпису")
                        else:
                            signer = sig_info.get('signer', 'Unknown')
                            warnings.append(f"Підозрілий видавець підпису: {signer}")
                    
                    # Обчислення хешу
                    file_hash = SecurityChecker.calculate_file_hash(exe_path, 'sha256')
                    if not file_hash:
                        file_hash = SecurityChecker.check_file_hash_via_certutil(exe_path)
                
                # Створення загрози якщо знайдено підозрілу активність
                if is_suspicious_name or (high_cpu and not self._is_system_process(proc_name)) or high_network:
                    # Визначення серйозності
                    if is_suspicious_name:
                        if cpu_percent > config.CPU_THRESHOLD_HIGH or high_network:
                            severity = "high"
                        else:
                            severity = "medium"
                    elif high_cpu:
                        severity = "high" if cpu_percent > config.CPU_THRESHOLD_HIGH else "medium"
                    else:
                        severity = "medium"
                    
                    # Формування опису
                    desc_parts = []
                    if is_suspicious_name:
                        desc_parts.append(f"Підозрілий процес майнера: {proc_info['name']}")
                    if high_cpu:
                        desc_parts.append(f"Високе використання CPU: {cpu_percent:.1f}%")
                    if high_network:
                        desc_parts.append(f"Висока мережева активність: {network_bytes:.2f} MB")
                    
                    threat = MinerThreat(
                        threat_type='process',
                        name=proc_info['name'],
                        path=exe_path or 'Unknown',
                        pid=proc_info['pid'],
                        cpu_percent=cpu_percent,
                        memory_mb=memory_mb,
                        gpu_percent=0.0,  # GPU перевірка вимагає додаткових бібліотек
                        disk_percent=disk_activity,
                        network_bytes_per_sec=network_bytes,
                        digital_signature=digital_signature,
                        file_hash_sha256=file_hash,
                        description=" | ".join(desc_parts) if desc_parts else f"Підозрілий процес: {proc_info['name']}",
                        severity=severity,
                        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        warnings=warnings
                    )
                    self.threats.append(threat)
                    
                    # Виведення інформації
                    info_parts = [f"{proc_info['name']} (PID: {proc_info['pid']})"]
                    if cpu_percent > config.CPU_THRESHOLD_MEDIUM:
                        info_parts.append(f"CPU: {cpu_percent:.1f}%")
                    if high_network:
                        info_parts.append(f"Network: {network_bytes:.2f} MB")
                    if warnings:
                        info_parts.append(f"Warnings: {len(warnings)}")
                    print(f"  [!] Знайдено підозрілий процес: {' | '.join(info_parts)}")
            
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception as e:
                # Ігноруємо інші помилки для продовження сканування
                continue
    
    def _scan_network_connections(self):
        """Сканує мережеві з'єднання на підозрілі підключення з детальною перевіркою"""
        try:
            connections = psutil.net_connections(kind='inet')
            
            for conn in connections:
                if conn.status == 'ESTABLISHED':
                    local_port = conn.laddr.port if conn.laddr else None
                    remote_addr = conn.raddr.ip if conn.raddr else ""
                    remote_port = conn.raddr.port if conn.raddr else None
                    
                    # Перевірка на підозрілі порти (ключові порти майнерів)
                    is_suspicious_port = (
                        local_port in config.SUSPICIOUS_PORTS or 
                        remote_port in config.SUSPICIOUS_PORTS
                    )
                    
                    # Перевірка на підозрілі домени
                    is_suspicious_domain = any(
                        suspicious in remote_addr.lower() 
                        for suspicious in config.SUSPICIOUS_DOMAINS
                    )
                    
                    # Перевірка на зовнішні IP адреси (майнери зазвичай підключаються до зовнішніх пулів)
                    is_external_ip = False
                    if remote_addr:
                        try:
                            # Перевіряємо чи це не локальна адреса
                            is_external_ip = not (
                                remote_addr.startswith('127.') or
                                remote_addr.startswith('192.168.') or
                                remote_addr.startswith('10.') or
                                remote_addr.startswith('172.16.') or
                                remote_addr == 'localhost' or
                                remote_addr == '::1'
                            )
                        except:
                            pass
                    
                    if is_suspicious_port or is_suspicious_domain or (is_external_ip and remote_port in config.SUSPICIOUS_PORTS):
                        try:
                            proc = psutil.Process(conn.pid)
                            proc_name = proc.name()
                            proc_exe = proc.exe() if hasattr(proc, 'exe') else ''
                        except:
                            proc_name = "Unknown"
                            proc_exe = ''
                        
                        # Перевірка цифрового підпису процесу, що використовує з'єднання
                        digital_signature = None
                        file_hash = None
                        warnings = []
                        
                        if proc_exe and os.path.exists(proc_exe):
                            sig_info = SecurityChecker.check_digital_signature(proc_exe)
                            digital_signature = sig_info
                            
                            if SecurityChecker.is_suspicious_signature(sig_info):
                                warnings.append("Процес з підозрілим підписом")
                            
                            file_hash = SecurityChecker.calculate_file_hash(proc_exe, 'sha256')
                        
                        # Формування опису
                        desc_parts = [f"Підозріле мережеве з'єднання до {remote_addr}:{remote_port}"]
                        if is_suspicious_port:
                            desc_parts.append(f"Підозрілий порт: {remote_port}")
                        if is_external_ip:
                            desc_parts.append("Зовнішнє з'єднання")
                        
                        threat = MinerThreat(
                            threat_type='network',
                            name=f"Connection from {proc_name}",
                            path=proc_exe,
                            pid=conn.pid,
                            port=remote_port or local_port,
                            remote_address=f"{remote_addr}:{remote_port}",
                            digital_signature=digital_signature,
                            file_hash_sha256=file_hash,
                            description=" | ".join(desc_parts),
                            severity="high" if (is_suspicious_port or is_suspicious_domain) else "medium",
                            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            warnings=warnings
                        )
                        self.threats.append(threat)
                        
                        info_parts = [f"{remote_addr}:{remote_port}", f"PID: {conn.pid}", f"Process: {proc_name}"]
                        if warnings:
                            info_parts.append(f"Warnings: {len(warnings)}")
                        print(f"  [!] Підозріле з'єднання: {' | '.join(info_parts)}")
        
        except Exception as e:
            print(f"  [!] Помилка при скануванні мережі: {e}")
    
    def _scan_autostart(self):
        """Сканує автозавантаження на підозрілі записи"""
        if platform.system() != 'Windows':
            return
        
        # Сканування реєстру Windows
        registry_paths = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ]
        
        for hkey, subkey in registry_paths:
            try:
                key = winreg.OpenKey(hkey, subkey)
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        value_lower = value.lower()
                        
                        # Перевірка на підозрілі значення
                        is_suspicious = any(
                            suspicious in value_lower 
                            for suspicious in config.SUSPICIOUS_PROCESS_NAMES
                        )
                        
                        if is_suspicious:
                            threat = MinerThreat(
                                threat_type='autostart',
                                name=name,
                                path=value,
                                description=f"Підозрілий запис автозавантаження: {name}",
                                severity="high",
                                timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                            )
                            self.threats.append(threat)
                            print(f"  [!] Підозрілий запис автозавантаження: {name}")
                        i += 1
                    except WindowsError:
                        break
                winreg.CloseKey(key)
            except Exception as e:
                continue
        
        # Сканування папок автозавантаження
        autostart_dirs = [
            os.path.expanduser(r'~\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'),
            r'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'
        ]
        
        for autostart_dir in autostart_dirs:
            if os.path.exists(autostart_dir):
                try:
                    for file in os.listdir(autostart_dir):
                        file_path = os.path.join(autostart_dir, file)
                        file_lower = file.lower()
                        
                        is_suspicious = any(
                            suspicious in file_lower 
                            for suspicious in config.SUSPICIOUS_PROCESS_NAMES
                        )
                        
                        if is_suspicious:
                            threat = MinerThreat(
                                threat_type='autostart',
                                name=file,
                                path=file_path,
                                description=f"Підозрілий файл автозавантаження: {file}",
                                severity="high",
                                timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                            )
                            self.threats.append(threat)
                            print(f"  [!] Підозрілий файл автозавантаження: {file}")
                except Exception as e:
                    continue
    
    def _scan_files(self):
        """Сканує файли на диску на підозрілі майнери"""
        scan_paths = [
            path.replace('{username}', self.username) 
            for path in config.SCAN_PATHS
        ]
        
        for scan_path in scan_paths:
            if not os.path.exists(scan_path):
                continue
            
            try:
                for root, dirs, files in os.walk(scan_path):
                    # Обмежуємо глибину пошуку для продуктивності
                    if root.count(os.sep) - scan_path.count(os.sep) > 3:
                        dirs[:] = []
                        continue
                    
                    for file in files:
                        file_lower = file.lower()
                        file_path = os.path.join(root, file)
                        
                        # Перевірка на підозрілі імена та розширення
                        is_suspicious_name = any(
                            suspicious in file_lower 
                            for suspicious in config.SUSPICIOUS_PROCESS_NAMES
                        )
                        
                        is_suspicious_ext = any(
                            file_lower.endswith(ext) 
                            for ext in config.SUSPICIOUS_EXTENSIONS
                        )
                        
                        if is_suspicious_name or is_suspicious_ext:
                            # Перевірка цифрового підпису та хешу
                            digital_signature = None
                            file_hash = None
                            warnings = []
                            
                            if os.path.isfile(file_path):
                                # Перевірка цифрового підпису
                                sig_info = SecurityChecker.check_digital_signature(file_path)
                                digital_signature = sig_info
                                
                                if SecurityChecker.is_suspicious_signature(sig_info):
                                    if not sig_info.get('signed', False):
                                        warnings.append("Файл не має цифрового підпису")
                                    else:
                                        signer = sig_info.get('signer', 'Unknown')
                                        warnings.append(f"Підозрілий видавець підпису: {signer}")
                                
                                # Обчислення хешу
                                file_hash = SecurityChecker.calculate_file_hash(file_path, 'sha256')
                                if not file_hash:
                                    file_hash = SecurityChecker.check_file_hash_via_certutil(file_path)
                            
                            threat = MinerThreat(
                                threat_type='file',
                                name=file,
                                path=file_path,
                                digital_signature=digital_signature,
                                file_hash_sha256=file_hash,
                                description=f"Підозрілий файл майнера: {file}",
                                severity="high" if is_suspicious_ext else "medium",
                                timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                warnings=warnings
                            )
                            self.threats.append(threat)
                            
                            info_parts = [file_path]
                            if warnings:
                                info_parts.append(f"Warnings: {len(warnings)}")
                            if file_hash:
                                info_parts.append(f"Hash: {file_hash[:16]}...")
                            print(f"  [!] Підозрілий файл: {' | '.join(info_parts)}")
            
            except PermissionError:
                continue
            except Exception as e:
                continue
    
    def _is_system_process(self, proc_name: str) -> bool:
        """Перевіряє чи є процес системним"""
        system_processes = [
            'system', 'svchost', 'explorer', 'winlogon', 'csrss',
            'services', 'lsass', 'dwm', 'chrome', 'firefox',
            'edge', 'opera', 'steam', 'discord'
        ]
        return any(sys_proc in proc_name for sys_proc in system_processes)
    
    def get_threats_by_type(self, threat_type: str) -> List[MinerThreat]:
        """Повертає загрози за типом"""
        return [t for t in self.threats if t.threat_type == threat_type]
    
    def get_threats_by_severity(self, severity: str) -> List[MinerThreat]:
        """Повертає загрози за серйозністю"""
        return [t for t in self.threats if t.severity == severity]

