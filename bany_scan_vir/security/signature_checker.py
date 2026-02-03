"""
Модуль перевірки цифрових підписів та визначення легітимності файлів
"""

import subprocess
import json
import platform
import os
from typing import Dict, Optional, Tuple
from ..core.models import SignatureInfo
from ..core.logger import get_logger
from ..core import config

logger = get_logger()


class SignatureChecker:
    """Клас для перевірки цифрових підписів файлів"""
    
    def __init__(self):
        self.trusted_signers = config.TRUSTED_SIGNERS
        self.crypto_libraries = config.CRYPTO_LIBRARIES
    
    def check_signature(self, file_path: str) -> SignatureInfo:
        """
        Перевіряє цифровий підпис файлу
        
        Args:
            file_path: Шлях до файлу
        
        Returns:
            SignatureInfo з результатами перевірки
        """
        if platform.system() != 'Windows':
            return SignatureInfo(
                signed=False,
                valid=False,
                status="NotSupported",
                error="Перевірка підпису підтримується тільки на Windows"
            )
        
        if not os.path.exists(file_path):
            return SignatureInfo(
                signed=False,
                valid=False,
                status="FileNotFound",
                error="Файл не знайдено"
            )
        
        try:
            # Використовуємо PowerShell для перевірки підпису
            ps_command = f'''
            $sig = Get-AuthenticodeSignature "{file_path}"
            $result = @{{
                Status = $sig.Status.ToString()
                SignerCertificate = if ($sig.SignerCertificate) {{
                    @{{
                        Subject = $sig.SignerCertificate.Subject
                        Issuer = $sig.SignerCertificate.Issuer
                    }}
                }} else {{
                    $null
                }}
                TimeStamperCertificate = if ($sig.TimeStamperCertificate) {{
                    @{{
                        Subject = $sig.TimeStamperCertificate.Subject
                    }}
                }} else {{
                    $null
                }}
            }}
            $result | ConvertTo-Json -Depth 3
            '''
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            
            if result.returncode != 0:
                logger.debug(f"Помилка PowerShell для {file_path}: {result.stderr}")
                return SignatureInfo(
                    signed=False,
                    valid=False,
                    status="Error",
                    error=result.stderr or "Помилка виконання команди"
                )
            
            # Парсимо JSON результат
            try:
                sig_data = json.loads(result.stdout)
                status = sig_data.get('Status', 'Unknown')
                signer_cert = sig_data.get('SignerCertificate')
                
                is_signed = status == 'Valid'
                is_valid = status == 'Valid'
                
                issuer = None
                subject = None
                
                if signer_cert:
                    issuer = signer_cert.get('Issuer', '')
                    subject = signer_cert.get('Subject', '')
                
                return SignatureInfo(
                    signed=is_signed,
                    valid=is_valid,
                    issuer=issuer,
                    subject=subject,
                    status=status,
                    error=None
                )
            
            except json.JSONDecodeError:
                # Fallback: парсимо текстовий вивід
                output = result.stdout.lower()
                if 'valid' in output:
                    return SignatureInfo(
                        signed=True,
                        valid=True,
                        status="Valid",
                        error=None
                    )
                elif 'notsigned' in output or 'not signed' in output:
                    return SignatureInfo(
                        signed=False,
                        valid=False,
                        status="NotSigned",
                        error=None
                    )
                else:
                    return SignatureInfo(
                        signed=False,
                        valid=False,
                        status="Unknown",
                        error="Не вдалося розпізнати результат"
                    )
        
        except subprocess.TimeoutExpired:
            logger.warning(f"Timeout при перевірці підпису: {file_path}")
            return SignatureInfo(
                signed=False,
                valid=False,
                status="Timeout",
                error="Перевищено час очікування"
            )
        except Exception as e:
            logger.error(f"Помилка при перевірці підпису {file_path}: {e}")
            return SignatureInfo(
                signed=False,
                valid=False,
                status="Error",
                error=str(e)
            )
    
    def is_trusted_signer(self, signature_info: SignatureInfo) -> bool:
        """
        Перевіряє чи є видавець підпису довіреним
        
        Args:
            signature_info: Інформація про підпис
        
        Returns:
            True якщо видавець у whitelist
        """
        if not signature_info.signed or not signature_info.valid:
            return False
        
        issuer = signature_info.issuer or ""
        subject = signature_info.subject or ""
        
        issuer_lower = issuer.lower()
        subject_lower = subject.lower()
        
        # Перевіряємо чи містить будь-який довірений видавець
        for trusted in self.trusted_signers:
            trusted_lower = trusted.lower()
            if trusted_lower in issuer_lower or trusted_lower in subject_lower:
                return True
        
        return False
    
    def is_crypto_library(self, file_path: str) -> bool:
        """
        Перевіряє чи є файл crypto-бібліотекою (не майнером)
        
        Args:
            file_path: Шлях до файлу
        
        Returns:
            True якщо це crypto-бібліотека
        """
        file_name_lower = os.path.basename(file_path).lower()
        
        for crypto_lib in self.crypto_libraries:
            if crypto_lib.lower() in file_name_lower:
                return True
        
        return False
    
    def assess_file_legitimacy(
        self, 
        file_path: str, 
        signature_info: Optional[SignatureInfo] = None
    ) -> Tuple[bool, str]:
        """
        Оцінює легітимність файлу на основі підпису та whitelist
        
        Args:
            file_path: Шлях до файлу
            signature_info: Інформація про підпис (якщо вже перевірена)
        
        Returns:
            Tuple (is_legitimate, reason)
        """
        if signature_info is None:
            signature_info = self.check_signature(file_path)
        
        # Перевірка crypto-бібліотек
        if self.is_crypto_library(file_path):
            return True, "Crypto-бібліотека (не майнер без поведінкових ознак)"
        
        # Перевірка довірених підписів
        if self.is_trusted_signer(signature_info):
            return True, f"Довірений видавець: {signature_info.issuer or signature_info.subject}"
        
        # Непідписаний файл - підозра
        if not signature_info.signed:
            return False, "Файл не має цифрового підпису"
        
        # Підпис є, але не довірений
        if signature_info.signed and not signature_info.valid:
            return False, f"Невірний підпис: {signature_info.status}"
        
        # Підпис валідний, але видавець не у whitelist
        return False, f"Невідомий видавець підпису: {signature_info.issuer or signature_info.subject}"
    
    def get_risk_reduction(self, signature_info: SignatureInfo, file_path: str) -> int:
        """
        Повертає зниження ризику на основі підпису
        
        Args:
            signature_info: Інформація про підпис
            file_path: Шлях до файлу
        
        Returns:
            Зниження ризику (від'ємне число)
        """
        reduction = 0
        
        # Довірений видавець
        if self.is_trusted_signer(signature_info):
            reduction += config.TRUSTED_SIGNER_REDUCTION
        
        # Crypto-бібліотека
        if self.is_crypto_library(file_path):
            reduction += config.CRYPTO_LIB_ONLY_REDUCTION
        
        return reduction

