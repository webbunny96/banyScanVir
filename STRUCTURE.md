# Структура проєкту BanyScanVir

## Загальна структура

```
BanyScanVir/
│
├── main.py                    # Точка входу програми
├── setup.py                   # Setup файл для встановлення як пакет
├── requirements.txt           # Python залежності
├── README.md                  # Основна документація
├── RESTRUCTURE.md             # Документація реструктуризації
├── STRUCTURE.md               # Цей файл
│
├── bany_scan_vir/             # Головний пакет
│   ├── __init__.py            # Експорти основного пакету
│   │
│   ├── core/                  # Основні модулі
│   │   ├── __init__.py
│   │   ├── models.py          # Моделі даних (ThreatFinding, ProcessInfo, тощо)
│   │   ├── config.py          # Конфігурація та налаштування
│   │   ├── logger.py          # Система логування
│   │   └── risk_engine.py      # Кореляція знахідок та оцінка ризиків
│   │
│   ├── scanners/              # Модулі сканування загроз
│   │   ├── __init__.py
│   │   ├── process_scanner.py      # Сканування процесів
│   │   ├── file_scanner.py         # Сканування файлів
│   │   ├── network_scanner.py      # Сканування мережі
│   │   └── persistence_scanner.py  # Сканування автозапуску
│   │
│   ├── security/              # Модулі безпеки
│   │   ├── __init__.py
│   │   ├── signature_checker.py   # Перевірка цифрових підписів
│   │   └── security_checks.py      # Додаткові перевірки безпеки
│   │
│   ├── external/              # Зовнішні інтеграції
│   │   ├── __init__.py
│   │   └── virustotal_client.py   # Клієнт VirusTotal API
│   │
│   └── utils/                 # Допоміжні утиліти
│       ├── __init__.py
│       ├── utils.py           # Допоміжні функції
│       └── remover.py          # Видалення загроз
│
├── legacy/                    # Legacy код для сумісності
│   ├── __init__.py
│   └── scanner.py             # Старий SystemScanner
│
└── docs/                      # Документація для GitHub Pages
    ├── index.md
    ├── getting-started.md
    ├── configuration.md
    ├── api.md
    ├── development.md
    ├── contributing.md
    ├── faq.md
    └── license.md
```

## Опис модулів

### Core модулі (`bany_scan_vir/core/`)

- **`models.py`** - Визначає всі dataclass моделі:
  - `ThreatFinding` - основна модель знахідки
  - `ProcessInfo`, `FileInfo`, `NetworkConnection`, `PersistenceEntry` - інформація про об'єкти
  - `SignatureInfo`, `VirusTotalInfo` - додаткова інформація
  - `Severity`, `ObjectType` - enum типи

- **`config.py`** - Конфігурація проєкту:
  - Списки підозрілих процесів, портів, доменів
  - Пороги CPU/GPU/Disk/Network
  - Налаштування VirusTotal API
  - Whitelist підписів

- **`logger.py`** - Система логування:
  - Кольоровий вивід
  - Різні рівні логування
  - Збереження у файл

- **`risk_engine.py`** - Кореляція та оцінка ризиків:
  - Кореляція знахідок за хешем/PID/шляхом
  - Розрахунок загального risk score
  - Зменшення false positives
  - Генерація summary

### Scanners (`bany_scan_vir/scanners/`)

- **`process_scanner.py`** - Сканування процесів:
  - Збір метрик (CPU, Memory, GPU, Disk, Network)
  - Перевірка цифрових підписів
  - Виявлення маскування
  - Аналіз command line

- **`file_scanner.py`** - Сканування файлів:
  - Обчислення entropy (packer detection)
  - Static heuristics (ключові слова)
  - Перевірка хешів та підписів
  - Інтеграція з VirusTotal

- **`network_scanner.py`** - Сканування мережі:
  - Аналіз активних TCP/UDP з'єднань
  - Виявлення підозрілих портів
  - Перевірка зовнішніх IP
  - DNS аналітика

- **`persistence_scanner.py`** - Сканування автозапуску:
  - Registry Run/RunOnce
  - Startup folders
  - Scheduled Tasks
  - Services (AutoStart)
  - WMI Event Subscriptions

### Security (`bany_scan_vir/security/`)

- **`signature_checker.py`** - Перевірка підписів:
  - Authenticode signature validation
  - Whitelist довірених видавців
  - Ідентифікація crypto-бібліотек

- **`security_checks.py`** - Додаткові перевірки (legacy)

### External (`bany_scan_vir/external/`)

- **`virustotal_client.py`** - VirusTotal API клієнт:
  - Hash lookup
  - Rate limiting (4 req/min)
  - Локальне кешування (7 днів)
  - Обробка помилок

### Utils (`bany_scan_vir/utils/`)

- **`utils.py`** - Допоміжні функції:
  - Перевірка прав адміністратора
  - Виведення банера
  - Форматування даних

- **`remover.py`** - Видалення загроз:
  - Видалення процесів
  - Видалення файлів
  - Очищення реєстру
  - Видалення з автозапуску

## Залежності між модулями

```
main.py
  └── bany_scan_vir/
      ├── core/
      │   ├── models (використовується всіма)
      │   ├── config (використовується всіма)
      │   ├── logger (використовується всіма)
      │   └── risk_engine (корелює знахідки)
      │
      ├── scanners/
      │   ├── process_scanner ──┐
      │   ├── file_scanner ─────┤──► core/models, core/config, core/logger
      │   ├── network_scanner ───┤
      │   └── persistence_scanner┘
      │           │
      │           └──► security/signature_checker
      │           └──► external/virustotal_client
      │
      ├── security/
      │   └── signature_checker ──► core/models, core/config, core/logger
      │
      └── external/
          └── virustotal_client ──► core/config, core/logger
```

## Використання

### Як пакет:
```python
from bany_scan_vir.core.models import ThreatFinding, Severity
from bany_scan_vir.scanners import ProcessScanner, FileScanner
from bany_scan_vir.core.risk_engine import RiskEngine
```

### Прямий запуск:
```bash
python main.py
```

### Встановлення:
```bash
pip install -e .
```

