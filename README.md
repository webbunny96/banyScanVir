# AutoDelMiner

**Forensic-сканер для виявлення прихованих криптомайнерів у Windows**

## Опис

AutoDelMiner - це професійний інструмент безпеки (Blue Team / DFIR), який виконує глибокий forensic-аналіз системи для виявлення активних та сплячих майнерів. Програма працює як lightweight EDR, а не як простий сигнатурний сканер.

### Ключові особливості

✅ **Мінімізація False Positives** - розумна система whitelist та кореляція ознак  
✅ **Forensic-підхід** - детальний аналіз з entropy, підписів, хешів  
✅ **Кореляція знахідок** - зв'язування процесів, файлів, мережі та автозапуску  
✅ **Система scoring** - оцінка ризику з confidence (0-100)  
✅ **JSON звіти** - структуровані дані для подальшого аналізу  
✅ **Розширювана архітектура** - модульна структура для додавання нових перевірок  
✅ **VirusTotal інтеграція** - enrichment через VT Public API з кешуванням та rate limiting  

## Архітектура

Програма складається з модулів:

### Основні модулі сканування

- **`process_scanner.py`** - Детальний аналіз процесів
  - CPU/GPU/Memory usage
  - Цифрові підписи
  - Маскування під системні імена
  - Командний рядок

- **`file_scanner.py`** - Аналіз файлів
  - Entropy (виявлення packer)
  - Static heuristics (ключові слова)
  - SHA256/MD5 хеші
  - Перевірка Prefetch

- **`network_scanner.py`** - Мережевий аналіз
  - Підозрілі порти майнінгу
  - Зовнішні IP адреси
  - Тривалість з'єднань
  - DNS аналітика

- **`persistence_scanner.py`** - Механізми автозапуску
  - Registry (Run/RunOnce)
  - Startup folders
  - Windows Services
  - Scheduled Tasks

### Допоміжні модулі

- **`signature_checker.py`** - Перевірка цифрових підписів
  - Authenticode валідація
  - Whitelist довірених видавців
  - Визначення crypto-бібліотек

- **`risk_engine.py`** - Кореляція та scoring
  - Зв'язування знахідок за хешем/PID/шляхом
  - Оновлення scoring на основі кореляції
  - Зменшення false positives

- **`models.py`** - Моделі даних
  - ThreatFinding з severity/confidence
  - ProcessInfo, FileInfo, NetworkConnection
  - PersistenceEntry

- **`logger.py`** - Структуроване логування
  - Кольоровий вивід
  - Рівні логування (DEBUG/INFO/WARNING/ERROR/ALERT)

## Встановлення

1. **Вимоги:**
   - Python 3.10+
   - Windows 10/11
   - Права адміністратора (рекомендовано)

2. **Встановлення залежностей:**
```bash
pip install -r requirements.txt
```

3. **Налаштування VirusTotal (опціонально):**
```bash
# Встановіть API ключ через environment variable
set VT_API_KEY=your_api_key_here  # Windows
export VT_API_KEY=your_api_key_here  # Linux/Mac

# Або додайте в config.py:
# VT_API_KEY = "your_api_key_here"
```

**Примітка:** VirusTotal використовується як enrichment джерело, не як обов'язковий компонент. Програма працює і без API ключа.

## Використання

### Базове сканування

```bash
python main.py
```

### Тільки сканування з JSON звітом

```bash
python main.py --scan-only --json report.json
```

### Фільтр за серйозністю

```bash
python main.py --severity CRITICAL
```

### Детальний вивід

```bash
python main.py --verbose --log-file scan.log
```

## Параметри командного рядка

- `--scan-only` - Тільки сканування без видалення
- `--json FILE` - Зберегти JSON звіт у файл
- `--log-file FILE` - Зберегти логи у файл
- `--severity {LOW,MEDIUM,HIGH,CRITICAL}` - Фільтр за мінімальною серйозністю
- `--verbose` - Детальний вивід (DEBUG рівень)

## Формат JSON звіту

```json
{
  "scan_info": {
    "timestamp": "2024-01-01T12:00:00",
    "total_findings": 5,
    "summary": {
      "by_severity": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 2},
      "by_type": {"process": 2, "file": 2, "network": 1}
    }
  },
  "findings": [
    {
      "object": "process",
      "object_id": "1234",
      "severity": "CRITICAL",
      "confidence": 85,
      "reasons": ["Підозріле ім'я", "Високе CPU", "Без підпису"],
      "hash": "ABC123...",
      "process": {
        "pid": 1234,
        "name": "suspicious.exe",
        "executable_path": "C:\\Temp\\suspicious.exe",
        "cpu_percent": 85.5,
        "signature_info": {...}
      }
    }
  ]
}
```

## Система Scoring

Програма використовує систему балів для оцінки ризику:

### Бали за ознаки

- Непідписаний EXE: **20**
- Підозріле ім'я: **30**
- Високе CPU (>80%): **25**
- Підозрілий порт: **30**
- Автозапуск: **35**
- Висока entropy: **15**
- Temp/AppData локація: **10-15**
- Маскування: **40**
- Crypto keywords: **25**

### Пороги severity

- **LOW**: 20-39 балів
- **MEDIUM**: 40-59 балів
- **HIGH**: 60-79 балів
- **CRITICAL**: 80+ балів

### Кореляція

Множинні ознаки дають бонус:
- Процес + Мережа + Автозапуск: **+20 балів**
- Процес + Мережа: **+10 балів**
- Файл + Автозапуск: **+10 балів**

## False Positive Reduction

Програма автоматично знижує ризик для:

- ✅ **Довірених видавців** (Microsoft, NVIDIA, AMD, тощо): -30 балів
- ✅ **Crypto-бібліотек** без поведінкових ознак: -20 балів
- ✅ **Системних процесів** з валідними підписами

**Важливо:** Crypto-бібліотеки (libcrypto, libssl) НЕ вважаються майнерами без інших поведінкових ознак (CPU + Network + Persistence).

## Структура проекту

```
BanyScanVir/
├── main.py                  # Точка входу програми
├── setup.py                 # Setup файл для встановлення як пакет
├── requirements.txt         # Залежності Python
├── README.md                # Документація
│
├── bany_scan_vir/           # Головний пакет
│   ├── __init__.py
│   │
│   ├── core/                # Основні модулі
│   │   ├── __init__.py
│   │   ├── models.py        # Моделі даних
│   │   ├── config.py        # Конфігурація
│   │   ├── logger.py        # Логування
│   │   └── risk_engine.py   # Кореляція та scoring
│   │
│   ├── scanners/            # Сканери загроз
│   │   ├── __init__.py
│   │   ├── process_scanner.py
│   │   ├── file_scanner.py
│   │   ├── network_scanner.py
│   │   └── persistence_scanner.py
│   │
│   ├── security/            # Модулі безпеки
│   │   ├── __init__.py
│   │   ├── signature_checker.py
│   │   └── security_checks.py
│   │
│   ├── external/            # Зовнішні інтеграції
│   │   ├── __init__.py
│   │   └── virustotal_client.py
│   │
│   └── utils/               # Допоміжні утиліти
│       ├── __init__.py
│       ├── utils.py
│       └── remover.py
│
├── legacy/                  # Legacy код для сумісності
│   ├── __init__.py
│   └── scanner.py
│
└── docs/                    # Документація для GitHub Pages
    ├── index.md
    ├── getting-started.md
    └── ...
```

## Як це працює

1. **Сканування процесів**
   - Збір метрик (CPU, Memory, GPU)
   - Перевірка цифрових підписів
   - Виявлення маскування

2. **Сканування файлів**
   - Обчислення entropy (packer detection)
   - Static heuristics (ключові слова)
   - Перевірка хешів та підписів

3. **Сканування мережі**
   - Аналіз активних з'єднань
   - Виявлення підозрілих портів
   - Перевірка зовнішніх IP

4. **Сканування автозапуску**
   - Registry, Startup folders
   - Services, Scheduled Tasks

5. **Кореляція**
   - Зв'язування знахідок за хешем/PID/шляхом
   - Оновлення scoring
   - Зменшення false positives

6. **Генерація звіту**
   - JSON формат для автоматизації
   - CLI summary для людини

## Конфігурація через .env файл

Проєкт підтримує конфігурацію через `.env` файл. Детальна інформація у [README_ENV.md](README_ENV.md).

**Швидкий старт:**
1. Скопіюйте шаблон: `cp .env.example .env`
2. Відредагуйте `.env` та встановіть свій `VT_API_KEY`
3. Запустіть програму

## Важливо

⚠️ **Для повної функціональності запускайте програму з правами адміністратора!**

Деякі операції (перевірка реєстру, служб, процесів) вимагають прав адміністратора.

⚠️ **Файл `.env` містить чутливі дані і НЕ повинен бути закомічений у Git!**

## Перевірка хешів

Після сканування перевіряйте SHA256 хеші на:

- **VirusTotal**: https://www.virustotal.com/
- **Microsoft Security Intelligence**: https://www.microsoft.com/en-us/wdsi/threats
- **Hybrid Analysis**: https://www.hybrid-analysis.com/

## VirusTotal Інтеграція

Програма інтегрована з VirusTotal Public API v3 для enrichment знахідок:

### Особливості:

- ✅ **Кешування результатів** - локальний кеш (vt_cache.json) на 7 днів
- ✅ **Rate limiting** - автоматичне дотримання лімітів (4 запити/хв, 500/день)
- ✅ **Розумна перевірка** - перевіряє тільки підозрілі файли (не Microsoft signed, не crypto-libs)
- ✅ **Enrichment scoring** - VT дані використовуються для підвищення confidence, не як вирішальний фактор

### Логіка перевірки:

1. Файл має бути **unsigned** або з невідомим підписом
2. Файл **не** у whitelist (Microsoft, crypto-libs)
3. Файл має **підозрілий score** (локальні евристики)

### VT Scoring:

- **malicious > 5** → +15 балів, HIGH
- **malicious > 0** → +10 балів
- **suspicious > 3** → +10 балів, MEDIUM
- **suspicious > 0** → +5 балів

### Формат у JSON:

```json
{
  "virustotal": {
    "checked": true,
    "cached": false,
    "status": "malicious",
    "malicious": 12,
    "suspicious": 3,
    "total_engines": 65,
    "engines": ["Kaspersky", "ESET", "BitDefender"],
    "confidence": 85,
    "last_analysis_date": "2024-01-01T12:00:00"
  }
}
```

## Обмеження

- Оптимізовано для Windows 10/11
- GPU моніторинг потребує додаткових бібліотек (pynvml для NVIDIA)
- Деякі функції вимагають прав адміністратора
- Сканування файлів обмежене глибиною для продуктивності
- VirusTotal має обмеження: 4 запити/хв, 500/день (free tier)

## Ліцензія

Цей проект створено для освітніх та захисту системи. Використовуйте на свій розсуд.

## Автор

Створено як lightweight EDR / miner hunter для Blue Team та DFIR.
