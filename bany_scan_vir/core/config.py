"""
Конфігураційний файл для forensic-сканера майнерів
"""

import os
from typing import List, Dict, Set
from pathlib import Path

# Завантажуємо змінні з .env файлу
try:
    from dotenv import load_dotenv
    # Завантажуємо .env з кореня проєкту
    env_path = Path(__file__).parent.parent.parent / '.env'
    if env_path.exists():
        load_dotenv(dotenv_path=env_path)
    else:
        # Спробуємо завантажити з поточної директорії
        load_dotenv()
except ImportError:
    # python-dotenv не встановлено, використовуємо тільки environment variables
    pass

# ============================================================================
# WHITELIST - Легітимні видавці та бібліотеки
# ============================================================================

# Легітимні видавці цифрових підписів
TRUSTED_SIGNERS: Set[str] = {
    "Microsoft Corporation",
    "Microsoft Windows",
    "Microsoft Windows Publisher",
    "Microsoft Corporation",
    "NVIDIA Corporation",
    "Advanced Micro Devices, Inc.",
    "Intel Corporation",
    "Oracle America, Inc.",
    "Python Software Foundation",
    "GitHub, Inc.",
    "Mobatek",
    "OpenSSL Software Foundation",
    "The OpenSSL Project",
    "Mozilla Corporation",
    "Google LLC",
    "Adobe Inc.",
    "Oracle Corporation"
}

# Легітимні crypto-бібліотеки (НЕ вважати майнером без поведінкових ознак)
CRYPTO_LIBRARIES: Set[str] = {
    "libcrypto",
    "libssl",
    "cygcrypto",
    "openssl",
    "crypt32",
    "ncrypt",
    "bcrypt",
    "cryptsp",
    "rsaenh",
    "dssenh",
    "msasn1"
}

# Легітимні процеси (не перевіряти як майнери)
TRUSTED_PROCESSES: Set[str] = {
    "svchost.exe",
    "explorer.exe",
    "winlogon.exe",
    "csrss.exe",
    "services.exe",
    "lsass.exe",
    "dwm.exe",
    "smss.exe",
    "System",
    "python.exe",
    "pythonw.exe",
    "chrome.exe",
    "firefox.exe",
    "msedge.exe",
    "steam.exe",
    "discord.exe"
}

# Легітимні шляхи (не сканувати)
TRUSTED_PATHS: List[str] = [
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Program Files\Windows Defender",
    r"C:\Program Files (x86)\Windows Defender",
    r"C:\Program Files\Common Files\Microsoft Shared",
    r"C:\Program Files (x86)\Common Files\Microsoft Shared"
]

# ============================================================================
# ПІДОЗРІЛІ ІНДИКАТОРИ
# ============================================================================

# Підозрілі імена процесів майнерів
SUSPICIOUS_PROCESS_NAMES: List[str] = [
    'xmrig', 'xmr-stak', 'minerd', 'cpuminer', 'ccminer', 'cgminer',
    'bfgminer', 'sgminer', 'ethminer', 'claymore', 'nicehash',
    'mining', 'miner', 'cryptonight', 'monero', 'bitcoin',
    'gminer', 'phoenixminer', 'nbminer', 'trex', 'lolminer',
    'teamredminer', 'nanominer', 'srbminer', 'cudaminer',
    'cryptocurrency', 'crypto', 'hash', 'pool', 'stratum'
]

# Підозрілі розширення файлів
SUSPICIOUS_EXTENSIONS: List[str] = [
    '.miner', '.cryptominer', '.xmrig', '.minerd', '.cpuminer'
]

# Підозрілі порти майнінгу
SUSPICIOUS_PORTS: Set[int] = {
    3333, 4444, 5555, 6666, 7777, 8888, 9999, 
    14444, 33333, 44444, 55555, 66666, 77777, 88888, 99999,
    8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089
}

# Підозрілі домени та IP адреси пулів майнінгу
SUSPICIOUS_DOMAINS: List[str] = [
    'miningpool', 'stratum', 'pool', 'mine', 'mining',
    'cryptonight', 'monero', 'xmr', 'nicehash', 'miningpoolhub',
    'supportxmr', 'nanopool', 'minergate'
]

# Підозрілі ключові слова в коді/конфігах
MINER_KEYWORDS: List[str] = [
    'stratum+tcp', 'stratum+ssl', 'pool', 'wallet', 'xmr',
    'monero', 'cryptonight', 'hashrate', 'mining', 'rig',
    'nicehash', 'miningpool', 'worker', 'algo'
]

# ============================================================================
# ПОРОГИ ТА НАЛАШТУВАННЯ
# ============================================================================

# Пороги використання CPU (у відсотках)
CPU_THRESHOLD_HIGH = 80.0      # Високе навантаження - явна загроза
CPU_THRESHOLD_MEDIUM = 10.0     # Середнє навантаження - підозра
CPU_THRESHOLD_LOW = 5.0         # Низьке навантаження - для системних процесів
CPU_SAMPLING_INTERVAL = 2.0     # Секунди для вимірювання CPU
CPU_SAMPLES_COUNT = 3           # Кількість зразків для усереднення

# Поріг використання GPU
GPU_THRESHOLD = 80.0

# Поріг використання диска
DISK_THRESHOLD = 50.0

# Поріг мережевої активності (байт/сек)
NETWORK_THRESHOLD_BYTES = 1024 * 1024  # 1 MB/сек

# Поріг entropy для виявлення packer (0-8)
ENTROPY_THRESHOLD_HIGH = 7.0    # Висока entropy = packer
ENTROPY_THRESHOLD_MEDIUM = 6.0

# Мінімальний розмір файлу для аналізу (байти)
MIN_FILE_SIZE = 1024  # 1 KB

# Максимальний розмір файлу для аналізу (байти)
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB

# ============================================================================
# RISK SCORING - Система балів
# ============================================================================

# Бали за різні ознаки
SCORE_UNSIGNED_EXE = 20
SCORE_SUSPICIOUS_NAME = 30
SCORE_HIGH_CPU = 25
SCORE_HIGH_GPU = 25
SCORE_SUSPICIOUS_PORT = 30
SCORE_PERSISTENCE = 35
SCORE_HIGH_ENTROPY = 15
SCORE_TEMP_LOCATION = 10
SCORE_APPDATA_LOCATION = 15
SCORE_NO_GUI_NETWORK = 20
SCORE_MASQUERADING = 40
SCORE_CRYPTO_KEYWORDS = 25
SCORE_EXTERNAL_IP = 15

# Бонус за кореляцію (множинні ознаки)
CORRELATION_BONUS = 10

# Пороги для severity
SCORE_THRESHOLD_LOW = 20
SCORE_THRESHOLD_MEDIUM = 40
SCORE_THRESHOLD_HIGH = 60
SCORE_THRESHOLD_CRITICAL = 80

# Зниження ризику для легітимних підписів
TRUSTED_SIGNER_REDUCTION = -30
CRYPTO_LIB_ONLY_REDUCTION = -20

# ============================================================================
# ШЛЯХИ ДЛЯ СКАНУВАННЯ
# ============================================================================

# Шляхи для сканування файлів
SCAN_PATHS: List[str] = [
    os.path.expanduser(r'~\AppData\Local'),
    os.path.expanduser(r'~\AppData\Roaming'),
    os.path.expanduser(r'~\Downloads'),
    os.path.expanduser(r'~\Desktop'),
    os.path.expanduser(r'~\Temp'),
    r'C:\ProgramData',
    r'C:\Windows\Temp',
    r'C:\Temp'
]

# Шляхи для перевірки автозавантаження
AUTOSTART_PATHS: List[str] = [
    os.path.expanduser(r'~\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'),
    r'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp',
    r'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run',
    r'HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run',
    r'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    r'HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce'
]

# Глибина сканування (рівнів вкладеності)
SCAN_DEPTH_LIMIT = 3

# ============================================================================
# ІНШІ НАЛАШТУВАННЯ
# ============================================================================

# Час очікування для мережевих з'єднань (секунди)
NETWORK_CONNECTION_TIMEOUT = 5.0

# Перевіряти Prefetch для визначення виконання файлів
CHECK_PREFETCH = True
PREFETCH_PATH = r'C:\Windows\Prefetch'

# Перевіряти Recent для визначення недавніх файлів
CHECK_RECENT = True
RECENT_PATH = os.path.expanduser(r'~\AppData\Roaming\Microsoft\Windows\Recent')

# Максимальна кількість процесів для одночасного аналізу
MAX_CONCURRENT_PROCESSES = 50

# ============================================================================
# VIRUSTOTAL API CONFIGURATION
# ============================================================================

# VirusTotal API ключ (отримується з .env файлу або environment variable VT_API_KEY)
VT_API_KEY = os.getenv('VT_API_KEY', '')

# Чи використовувати VirusTotal для enrichment (з .env або за замовчуванням True)
USE_VIRUSTOTAL = os.getenv('USE_VIRUSTOTAL', 'true').lower() in ('true', '1', 'yes', 'on')

# Пороги для VT детекцій (з .env або за замовчуванням)
VT_MALICIOUS_THRESHOLD_HIGH = int(os.getenv('VT_MALICIOUS_THRESHOLD_HIGH', '5'))
VT_SUSPICIOUS_THRESHOLD_MEDIUM = int(os.getenv('VT_SUSPICIOUS_THRESHOLD_MEDIUM', '3'))

# VirusTotal Cache Configuration (з .env або за замовчуванням)
VT_CACHE_FILE = os.getenv('VT_CACHE_FILE', 'vt_cache.json')
VT_CACHE_EXPIRATION_DAYS = int(os.getenv('VT_CACHE_EXPIRATION_DAYS', '7'))
VT_RATE_LIMIT_SECONDS = int(os.getenv('VT_RATE_LIMIT_SECONDS', '15'))
VT_MAX_REQUESTS_PER_WINDOW = int(os.getenv('VT_MAX_REQUESTS_PER_WINDOW', '4'))
