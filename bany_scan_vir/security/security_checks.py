"""
Модуль для перевірки цифрових підписів та хешів файлів
"""

import subprocess
import hashlib
import os
import platform
from typing import Optional, Tuple, Dict


class SecurityChecker:
    """Клас для перевірки безпеки файлів"""
    
    @staticmethod
    def check_digital_signature(file_path: str) -> Dict[str, any]:
        """
        Перевіряє цифровий підпис файлу
        Повертає словник з інформацією про підпис
        """
        if platform.system() != 'Windows':
            return {
                'signed': False,
                'signer': None,
                'status': 'NotSupported',
                'error': 'Перевірка підпису підтримується тільки на Windows'
            }
        
        if not os.path.exists(file_path):
            return {
                'signed': False,
                'signer': None,
                'status': 'FileNotFound',
                'error': 'Файл не знайдено'
            }
        
        try:
            # Використовуємо PowerShell для перевірки підпису
            ps_command = f'Get-AuthenticodeSignature "{file_path}" | ConvertTo-Json'
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode != 0:
                return {
                    'signed': False,
                    'signer': None,
                    'status': 'Error',
                    'error': result.stderr or 'Помилка виконання команди'
                }
            
            # Парсимо JSON результат
            import json
            try:
                sig_info = json.loads(result.stdout)
                status = sig_info.get('Status', 'Unknown')
                signer = sig_info.get('SignerCertificate', {}).get('Subject', '')
                
                is_signed = status == 'Valid'
                signer_name = signer if signer else None
                
                return {
                    'signed': is_signed,
                    'signer': signer_name,
                    'status': status,
                    'error': None
                }
            except json.JSONDecodeError:
                # Якщо не вдалося розпарсити JSON, спробуємо текстовий вивід
                output = result.stdout.lower()
                if 'valid' in output and 'microsoft' in output:
                    return {
                        'signed': True,
                        'signer': 'Microsoft',
                        'status': 'Valid',
                        'error': None
                    }
                elif 'notsigned' in output or 'not signed' in output:
                    return {
                        'signed': False,
                        'signer': None,
                        'status': 'NotSigned',
                        'error': None
                    }
                else:
                    return {
                        'signed': False,
                        'signer': None,
                        'status': 'Unknown',
                        'error': 'Не вдалося розпізнати результат'
                    }
        
        except subprocess.TimeoutExpired:
            return {
                'signed': False,
                'signer': None,
                'status': 'Timeout',
                'error': 'Перевищено час очікування'
            }
        except Exception as e:
            return {
                'signed': False,
                'signer': None,
                'status': 'Error',
                'error': str(e)
            }
    
    @staticmethod
    def calculate_file_hash(file_path: str, algorithm: str = 'sha256') -> Optional[str]:
        """
        Обчислює хеш файлу
        algorithm: 'sha256', 'md5', 'sha1'
        """
        if not os.path.exists(file_path):
            return None
        
        try:
            hash_obj = hashlib.new(algorithm)
            with open(file_path, 'rb') as f:
                # Читаємо файл частинами для великих файлів
                for chunk in iter(lambda: f.read(4096), b''):
                    hash_obj.update(chunk)
            return hash_obj.hexdigest().upper()
        except Exception as e:
            return None
    
    @staticmethod
    def check_file_hash_via_certutil(file_path: str) -> Optional[str]:
        """
        Обчислює SHA256 хеш файлу через certutil (Windows)
        Альтернативний метод для Windows
        """
        if platform.system() != 'Windows':
            return None
        
        if not os.path.exists(file_path):
            return None
        
        try:
            result = subprocess.run(
                ['certutil', '-hashfile', file_path, 'SHA256'],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                # certutil виводить хеш у другому рядку
                lines = result.stdout.strip().split('\n')
                for line in lines:
                    line = line.strip()
                    # Хеш SHA256 зазвичай 64 символи (hex)
                    if len(line) == 64 and all(c in '0123456789ABCDEFabcdef' for c in line):
                        return line.upper()
            
            return None
        except Exception as e:
            return None
    
    @staticmethod
    def is_suspicious_signature(signature_info: Dict) -> bool:
        """
        Перевіряє чи підозрілий цифровий підпис
        Повертає True якщо файл не підписаний або підписаний не Microsoft
        """
        if not signature_info.get('signed', False):
            return True  # Непідписаний файл - підозра
        
        signer = signature_info.get('signer', '')
        if not signer:
            return True
        
        signer_lower = signer.lower()
        # Перевіряємо чи це Microsoft
        is_microsoft = 'microsoft' in signer_lower or 'windows' in signer_lower
        
        return not is_microsoft
    
    @staticmethod
    def check_system_file_security(file_path: str) -> Dict[str, any]:
        """
        Комплексна перевірка безпеки системного файлу
        Повертає повний звіт про безпеку файлу
        """
        result = {
            'file_path': file_path,
            'exists': os.path.exists(file_path),
            'signature': None,
            'hash_sha256': None,
            'is_suspicious': False,
            'warnings': []
        }
        
        if not result['exists']:
            result['warnings'].append('Файл не існує')
            return result
        
        # Перевірка цифрового підпису
        sig_info = SecurityChecker.check_digital_signature(file_path)
        result['signature'] = sig_info
        
        if SecurityChecker.is_suspicious_signature(sig_info):
            result['is_suspicious'] = True
            if not sig_info.get('signed', False):
                result['warnings'].append('Файл не має цифрового підпису')
            else:
                result['warnings'].append(f'Підозрілий видавець підпису: {sig_info.get("signer", "Unknown")}')
        
        # Обчислення хешу
        hash_sha256 = SecurityChecker.calculate_file_hash(file_path, 'sha256')
        if not hash_sha256:
            # Спробуємо через certutil
            hash_sha256 = SecurityChecker.check_file_hash_via_certutil(file_path)
        
        result['hash_sha256'] = hash_sha256
        
        if not hash_sha256:
            result['warnings'].append('Не вдалося обчислити хеш файлу')
        
        return result

