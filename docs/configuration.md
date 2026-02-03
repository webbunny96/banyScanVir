---
layout: default
title: Конфігурація
permalink: /configuration.html
---

# Конфігурація

Детальний опис усіх параметрів налаштування BanyScanVir.

## Файл конфігурації

Всі налаштування знаходяться у файлі `config.py`. Ви можете редагувати цей файл для зміни поведінки програми.

## Основні розділи конфігурації

### 1. Whitelist - Довірені видавці та бібліотеки

#### TRUSTED_SIGNERS

Список довірених видавців цифрових підписів. Файли з цими підписами не вважаються загрозами.

```python
TRUSTED_SIGNERS = {
    "Microsoft Corporation",
    "Microsoft Windows",
    "NVIDIA Corporation",
    "Advanced Micro Devices, Inc.",
    "Intel Corporation",
    # ... інші
}
```

**Додавання нових видавців:**

```python
TRUSTED_SIGNERS.add("Your Trusted Vendor")
```

#### CRYPTO_LIBRARIES

Легітимні crypto-бібліотеки. Ці файли НЕ вважаються майнерами без поведінкових ознак.

```python
CRYPTO_LIBRARIES = {
    "libcrypto",
    "libssl",
    "openssl",
    "crypt32",
    # ... інші
}
```

#### TRUSTED_PROCESSES

Список довірених процесів, які не перевіряються як майнери.

```python
TRUSTED_PROCESSES = {
    "svchost.exe",
    "explorer.exe",
    "python.exe",
    # ... інші
}
```

#### TRUSTED_PATHS

Шляхи, які не скануються на файли.

```python
TRUSTED_PATHS = [
    r"C:\Windows\System32",
    r"C:\Program Files\Windows Defender",
    # ... інші
]
```

### 2. Пороги та налаштування

#### CPU Пороги

```python
CPU_THRESHOLD_HIGH = 80.0      # Високе навантаження - явна загроза
CPU_THRESHOLD_MEDIUM = 10.0    # Середнє навантаження - підозра
CPU_THRESHOLD_LOW = 5.0        # Низьке навантаження - для системних процесів
CPU_SAMPLING_INTERVAL = 2.0    # Секунди для вимірювання CPU
CPU_SAMPLES_COUNT = 3          # Кількість зразків для усереднення
```

**Рекомендації:**
- Для серверів з високим навантаженням збільште `CPU_THRESHOLD_MEDIUM` до 15-20%
- Для слабких систем зменште `CPU_THRESHOLD_HIGH` до 60-70%

#### Entropy Пороги

```python
ENTROPY_THRESHOLD_HIGH = 7.0    # Висока entropy = packer
ENTROPY_THRESHOLD_MEDIUM = 6.0
```

**Що таке entropy?**
- Entropy вимірює випадковість даних у файлі
- Висока entropy (>7.0) часто вказує на пакування/шифрування
- Майнери часто пакуються для уникнення виявлення

#### Мережеві пороги

```python
NETWORK_THRESHOLD_BYTES = 1024 * 1024  # 1 MB/сек
```

### 3. Risk Scoring - Система балів

#### Бали за ознаки

```python
SCORE_UNSIGNED_EXE = 20           # Непідписаний EXE
SCORE_SUSPICIOUS_NAME = 30        # Підозріле ім'я
SCORE_HIGH_CPU = 25               # Високе CPU
SCORE_HIGH_GPU = 25               # Високе GPU
SCORE_SUSPICIOUS_PORT = 30        # Підозрілий порт
SCORE_PERSISTENCE = 35             # Автозапуск
SCORE_HIGH_ENTROPY = 15           # Висока entropy
SCORE_TEMP_LOCATION = 10          # Файл у Temp
SCORE_APPDATA_LOCATION = 15       # Файл у AppData
SCORE_MASQUERADING = 40           # Маскування під системний
SCORE_CRYPTO_KEYWORDS = 25        # Ключові слова майнера
SCORE_EXTERNAL_IP = 15            # Зовнішнє з'єднання
```

#### Пороги severity

```python
SCORE_THRESHOLD_LOW = 20          # LOW severity
SCORE_THRESHOLD_MEDIUM = 40       # MEDIUM severity
SCORE_THRESHOLD_HIGH = 60         # HIGH severity
SCORE_THRESHOLD_CRITICAL = 80     # CRITICAL severity
```

#### Зниження ризику

```python
TRUSTED_SIGNER_REDUCTION = -30    # Довірений підпис
CRYPTO_LIB_ONLY_REDUCTION = -20  # Тільки crypto-бібліотека
CORRELATION_BONUS = 10            # Бонус за кореляцію
```

### 4. Шляхи сканування

#### SCAN_PATHS

Каталоги для сканування файлів:

```python
SCAN_PATHS = [
    os.path.expanduser(r'~\AppData\Local'),
    os.path.expanduser(r'~\AppData\Roaming'),
    os.path.expanduser(r'~\Downloads'),
    r'C:\ProgramData',
    r'C:\Windows\Temp',
]
```

**Додавання нових шляхів:**

```python
SCAN_PATHS.append(r'C:\Custom\Path')
```

#### SCAN_DEPTH_LIMIT

Глибина сканування (рівнів вкладеності):

```python
SCAN_DEPTH_LIMIT = 3  # Максимум 3 рівні вкладеності
```

**Рекомендації:**
- Збільште для детального сканування (повільніше)
- Зменште для швидкого сканування (менш детально)

### 5. VirusTotal Налаштування

#### VT_API_KEY

```python
VT_API_KEY = None  # Або встановіть через environment variable
```

**Встановлення через environment variable (рекомендовано):**

```bash
set VT_API_KEY=your_api_key_here
```

#### USE_VIRUSTOTAL

```python
USE_VIRUSTOTAL = True  # False = вимкнути VT перевірки
```

#### Пороги VT детекцій

```python
VT_MALICIOUS_THRESHOLD_HIGH = 5   # >5 malicious = HIGH
VT_SUSPICIOUS_THRESHOLD_MEDIUM = 3  # >3 suspicious = MEDIUM
```

### 6. Підозрілі індикатори

#### SUSPICIOUS_PROCESS_NAMES

```python
SUSPICIOUS_PROCESS_NAMES = [
    'xmrig', 'xmr-stak', 'minerd',
    'cpuminer', 'ccminer', 'cgminer',
    # ... інші
]
```

#### SUSPICIOUS_PORTS

```python
SUSPICIOUS_PORTS = {
    3333, 4444, 5555, 6666, 7777,
    14444, 33333, 44444,
    # ... інші
}
```

#### MINER_KEYWORDS

Ключові слова для static heuristics:

```python
MINER_KEYWORDS = [
    'stratum+tcp', 'stratum+ssl',
    'pool', 'wallet', 'xmr',
    'monero', 'cryptonight',
    # ... інші
]
```

## Приклади конфігурацій

### Production конфігурація

```python
# Більш консервативні пороги
CPU_THRESHOLD_MEDIUM = 15.0
SCORE_THRESHOLD_MEDIUM = 50

# Детальне сканування
SCAN_DEPTH_LIMIT = 5

# VT увімкнено
USE_VIRUSTOTAL = True
```

### Development конфігурація

```python
# Менш строгі пороги для тестування
CPU_THRESHOLD_MEDIUM = 5.0
SCORE_THRESHOLD_LOW = 10

# Швидке сканування
SCAN_DEPTH_LIMIT = 2

# VT вимкнено для швидкості
USE_VIRUSTOTAL = False
```

### High Security конфігурація

```python
# Дуже строгі пороги
CPU_THRESHOLD_MEDIUM = 5.0
SCORE_THRESHOLD_LOW = 15

# Максимальна глибина
SCAN_DEPTH_LIMIT = 10

# Обов'язковий VT
USE_VIRUSTOTAL = True
```

## Перезавантаження конфігурації

Після зміни `config.py` перезапустіть програму:

```bash
python main.py
```

## Перевірка конфігурації

Перевірте поточні налаштування:

```python
import config
print("CPU Threshold:", config.CPU_THRESHOLD_MEDIUM)
print("VT Enabled:", config.USE_VIRUSTOTAL)
print("Scan Depth:", config.SCAN_DEPTH_LIMIT)
```

## Безпека

<div class="alert alert-warning">
  <strong>Увага:</strong> Ніколи не комітьте API ключі у Git! Використовуйте environment variables або додайте config.py до .gitignore.
</div>

---

<div class="alert alert-info">
  <strong>Порада:</strong> Почніть з дефолтних налаштувань та змінюйте їх за потреби на основі результатів сканування.
</div>

