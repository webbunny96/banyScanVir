"""
VirusTotal Public API v3 Client
Інтеграція для перевірки хешів файлів
"""

import os
import json
import time
import requests
from typing import Optional, Dict, List, Tuple
from datetime import datetime, timedelta
from pathlib import Path
from ..core.logger import get_logger
from ..core import config

logger = get_logger()


class VirusTotalClient:
    """Клієнт для роботи з VirusTotal Public API v3"""
    
    API_BASE_URL = "https://www.virustotal.com/api/v3"
    
    # Конфігурація з .env або за замовчуванням
    CACHE_FILE = config.VT_CACHE_FILE
    CACHE_VALIDITY_DAYS = config.VT_CACHE_EXPIRATION_DAYS
    
    # Rate limiting з .env або за замовчуванням
    RATE_LIMIT_REQUESTS = config.VT_MAX_REQUESTS_PER_WINDOW
    RATE_LIMIT_WINDOW = config.VT_RATE_LIMIT_SECONDS * 4  # секунди (вікно = rate_limit_seconds * 4)
    
    def __init__(self, api_key: Optional[str] = None):
        """
        Ініціалізація клієнта
        
        Args:
            api_key: API ключ VirusTotal (якщо None, спробує отримати з env/config)
        """
        self.api_key = api_key or self._get_api_key()
        self.cache: Dict[str, Dict] = {}
        self.request_times: List[float] = []  # Для rate limiting
        self.enabled = bool(self.api_key)
        
        if not self.enabled:
            logger.warning("VirusTotal API ключ не знайдено. VT перевірки будуть пропущені.")
            logger.info("Встановіть VT_API_KEY environment variable або додайте в config")
        else:
            logger.info("VirusTotal API клієнт ініціалізовано")
        
        # Завантажуємо кеш
        self._load_cache()
    
    def _get_api_key(self) -> Optional[str]:
        """
        Отримує API ключ з environment variable або config
        
        Returns:
            API ключ або None
        """
        # Спочатку перевіряємо environment variable
        api_key = os.getenv('VT_API_KEY')
        if api_key:
            return api_key
        
        # Потім перевіряємо config (якщо буде додано)
        # Можна додати читання з config.yaml/json
        try:
            if hasattr(config, 'VT_API_KEY') and config.VT_API_KEY:
                return config.VT_API_KEY
        except:
            pass
        
        return None
    
    def _load_cache(self):
        """Завантажує кеш з файлу"""
        cache_file = self.CACHE_FILE
        if not os.path.exists(cache_file):
            return
        
        try:
            with open(cache_file, 'r', encoding='utf-8') as f:
                self.cache = json.load(f)
            logger.debug(f"Завантажено {len(self.cache)} записів з кешу VirusTotal")
        except Exception as e:
            logger.warning(f"Помилка при завантаженні кешу VT: {e}")
            self.cache = {}
    
    def _save_cache(self):
        """Зберігає кеш у файл"""
        try:
            with open(self.CACHE_FILE, 'w', encoding='utf-8') as f:
                json.dump(self.cache, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.warning(f"Помилка при збереженні кешу VT: {e}")
    
    def _is_cache_valid(self, cache_entry: Dict) -> bool:
        """
        Перевіряє чи кеш запис валідний
        
        Args:
            cache_entry: Запис з кешу
        
        Returns:
            True якщо кеш валідний
        """
        if 'last_check_timestamp' not in cache_entry:
            return False
        
        try:
            last_check = datetime.fromisoformat(cache_entry['last_check_timestamp'])
            age = datetime.now() - last_check
            return age.days < self.CACHE_VALIDITY_DAYS
        except:
            return False
    
    def _rate_limit(self):
        """
        Реалізує rate limiting (4 запити на хвилину)
        """
        if not self.enabled:
            return
        
        now = time.time()
        
        # Видаляємо старі запити (старіше за вікно)
        self.request_times = [t for t in self.request_times if now - t < self.RATE_LIMIT_WINDOW]
        
        # Якщо досягнуто ліміт - чекаємо
        if len(self.request_times) >= self.RATE_LIMIT_REQUESTS:
            sleep_time = self.RATE_LIMIT_WINDOW - (now - self.request_times[0]) + 1
            if sleep_time > 0:
                logger.info(f"Rate limit досягнуто. Очікування {sleep_time:.1f} секунд...")
                time.sleep(sleep_time)
                # Оновлюємо список після очікування
                now = time.time()
                self.request_times = [t for t in self.request_times if now - t < self.RATE_LIMIT_WINDOW]
        
        # Додаємо поточний запит
        self.request_times.append(now)
    
    def check_hash(self, sha256: str) -> Dict:
        """
        Перевіряє хеш файлу в VirusTotal
        
        Args:
            sha256: SHA256 хеш файлу
        
        Returns:
            Словник з результатами перевірки
        """
        if not self.enabled:
            return {
                'checked': False,
                'error': 'no_api_key',
                'status': 'unknown'
            }
        
        if not sha256 or len(sha256) != 64:
            return {
                'checked': False,
                'error': 'invalid_hash',
                'status': 'unknown'
            }
        
        # Перевіряємо кеш
        if sha256.upper() in self.cache:
            cache_entry = self.cache[sha256.upper()]
            if self._is_cache_valid(cache_entry):
                logger.debug(f"Cache hit для {sha256[:16]}...")
                return {
                    'checked': True,
                    'cached': True,
                    'status': cache_entry.get('status', 'unknown'),
                    'malicious': cache_entry.get('malicious_count', 0),
                    'suspicious': cache_entry.get('suspicious_count', 0),
                    'total_engines': cache_entry.get('total_engines', 0),
                    'engines': cache_entry.get('engines', []),
                    'last_analysis_date': cache_entry.get('last_analysis_date'),
                    'confidence': self._calculate_confidence(cache_entry)
                }
        
        # Rate limiting
        self._rate_limit()
        
        # API запит
        try:
            headers = {
                'x-apikey': self.api_key,
                'Accept': 'application/json'
            }
            
            url = f"{self.API_BASE_URL}/files/{sha256.upper()}"
            
            logger.debug(f"VirusTotal API запит для {sha256[:16]}...")
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                result = self._parse_response(data)
                
                # Зберігаємо в кеш
                self.cache[sha256.upper()] = {
                    'last_check_timestamp': datetime.now().isoformat(),
                    'status': result['status'],
                    'malicious_count': result['malicious'],
                    'suspicious_count': result['suspicious'],
                    'total_engines': result['total_engines'],
                    'engines': result.get('engines', []),
                    'last_analysis_date': result.get('last_analysis_date')
                }
                self._save_cache()
                
                logger.info(f"VT: {sha256[:16]}... | Malicious: {result['malicious']}, Suspicious: {result['suspicious']}")
                return result
            
            elif response.status_code == 404:
                # Файл не знайдений в VT
                result = {
                    'checked': True,
                    'status': 'unknown',
                    'malicious': 0,
                    'suspicious': 0,
                    'total_engines': 0,
                    'engines': [],
                    'confidence': 0
                }
                
                # Зберігаємо в кеш (щоб не перевіряти знову)
                self.cache[sha256.upper()] = {
                    'last_check_timestamp': datetime.now().isoformat(),
                    'status': 'unknown',
                    'malicious_count': 0,
                    'suspicious_count': 0,
                    'total_engines': 0,
                    'engines': []
                }
                self._save_cache()
                
                return result
            
            elif response.status_code == 429:
                logger.warning("VirusTotal rate limit досягнуто")
                return {
                    'checked': False,
                    'error': 'rate_limit',
                    'status': 'unknown'
                }
            
            else:
                logger.warning(f"VirusTotal API помилка: {response.status_code}")
                return {
                    'checked': False,
                    'error': f'api_error_{response.status_code}',
                    'status': 'unknown'
                }
        
        except requests.exceptions.Timeout:
            logger.warning("VirusTotal API timeout")
            return {
                'checked': False,
                'error': 'timeout',
                'status': 'unknown'
            }
        except Exception as e:
            logger.error(f"Помилка при перевірці VirusTotal: {e}")
            return {
                'checked': False,
                'error': str(e),
                'status': 'unknown'
            }
    
    def _parse_response(self, data: Dict) -> Dict:
        """
        Парсить відповідь VirusTotal API
        
        Args:
            data: JSON відповідь від API
        
        Returns:
            Словник з результатами
        """
        result = {
            'checked': True,
            'cached': False,
            'status': 'unknown',
            'malicious': 0,
            'suspicious': 0,
            'total_engines': 0,
            'engines': [],
            'confidence': 0
        }
        
        try:
            attributes = data.get('data', {}).get('attributes', {})
            
            # Статистика аналізу
            last_analysis_stats = attributes.get('last_analysis_stats', {})
            result['malicious'] = last_analysis_stats.get('malicious', 0)
            result['suspicious'] = last_analysis_stats.get('suspicious', 0)
            result['total_engines'] = last_analysis_stats.get('undetected', 0) + \
                                     last_analysis_stats.get('malicious', 0) + \
                                     last_analysis_stats.get('suspicious', 0)
            
            # Список engine'ів що виявили загрозу
            last_analysis_results = attributes.get('last_analysis_results', {})
            engines = []
            for engine_name, engine_result in last_analysis_results.items():
                category = engine_result.get('category', '')
                if category in ['malicious', 'suspicious']:
                    engines.append(engine_name)
            
            result['engines'] = engines[:10]  # Обмежуємо до 10 для компактності
            
            # Дата останнього аналізу
            last_analysis_date = attributes.get('last_analysis_date')
            if last_analysis_date:
                result['last_analysis_date'] = datetime.fromtimestamp(last_analysis_date).isoformat()
            
            # Визначаємо статус
            if result['malicious'] > 5:
                result['status'] = 'malicious'
            elif result['malicious'] > 0 or result['suspicious'] > 3:
                result['status'] = 'suspicious'
            elif result['suspicious'] > 0:
                result['status'] = 'suspicious_low'
            else:
                result['status'] = 'clean'
            
            # Обчислюємо confidence
            result['confidence'] = self._calculate_confidence(result)
        
        except Exception as e:
            logger.debug(f"Помилка парсингу VT відповіді: {e}")
        
        return result
    
    def _calculate_confidence(self, result: Dict) -> int:
        """
        Обчислює confidence на основі VT результатів
        
        Args:
            result: Результати VT перевірки
        
        Returns:
            Confidence (0-100)
        """
        malicious = result.get('malicious', 0)
        suspicious = result.get('suspicious', 0)
        total = result.get('total_engines', 0)
        
        if total == 0:
            return 0
        
        # Confidence на основі кількості детекцій
        if malicious > 10:
            return min(100, 80 + malicious)
        elif malicious > 5:
            return min(80, 60 + malicious * 3)
        elif malicious > 0:
            return min(60, 40 + malicious * 5)
        elif suspicious > 5:
            return min(40, 20 + suspicious * 3)
        elif suspicious > 0:
            return min(20, suspicious * 5)
        else:
            return 0
    
    def should_check_file(self, file_info, signature_info) -> bool:
        """
        Визначає чи варто перевіряти файл через VirusTotal
        
        Args:
            file_info: Інформація про файл
            signature_info: Інформація про підпис
        
        Returns:
            True якщо варто перевіряти
        """
        if not self.enabled:
            return False
        
        # Не перевіряємо файли з довіреними підписами
        if signature_info:
            from signature_checker import SignatureChecker
            checker = SignatureChecker()
            if checker.is_trusted_signer(signature_info):
                return False
        
        # Не перевіряємо crypto-бібліотеки без поведінкових ознак
        if file_info:
            from signature_checker import SignatureChecker
            checker = SignatureChecker()
            if checker.is_crypto_library(file_info.path):
                return False
        
        # Перевіряємо тільки підозрілі файли
        return True

