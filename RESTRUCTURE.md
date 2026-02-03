# Реструктуризація проєкту BanyScanVir

## Огляд змін

Проєкт було реструктуризовано для кращої організації коду та підтримки модульної архітектури.

## Нова структура

### Пакет `bany_scan_vir/`

Головний пакет проєкту, що містить усі основні модулі:

- **`core/`** - Основні модулі:
  - `models.py` - Моделі даних (ThreatFinding, ProcessInfo, тощо)
  - `config.py` - Конфігурація та налаштування
  - `logger.py` - Система логування
  - `risk_engine.py` - Кореляція знахідок та оцінка ризиків

- **`scanners/`** - Модулі сканування:
  - `process_scanner.py` - Сканування процесів
  - `file_scanner.py` - Сканування файлів
  - `network_scanner.py` - Сканування мережі
  - `persistence_scanner.py` - Сканування автозапуску

- **`security/`** - Модулі безпеки:
  - `signature_checker.py` - Перевірка цифрових підписів
  - `security_checks.py` - Додаткові перевірки безпеки

- **`external/`** - Зовнішні інтеграції:
  - `virustotal_client.py` - Клієнт VirusTotal API

- **`utils/`** - Допоміжні утиліти:
  - `utils.py` - Допоміжні функції
  - `remover.py` - Видалення загроз

### Legacy код

Старий код переміщено у папку `legacy/` для сумісності:
- `legacy/scanner.py` - Старий SystemScanner

## Зміни в імпортах

### Старий формат:
```python
from models import ThreatFinding
from process_scanner import ProcessScanner
import config
```

### Новий формат:
```python
from bany_scan_vir.core.models import ThreatFinding
from bany_scan_vir.scanners import ProcessScanner
from bany_scan_vir.core import config
```

## Встановлення

### Як пакет:
```bash
pip install -e .
```

### Прямий запуск:
```bash
python main.py
```

## Міграція коду

Якщо ви використовуєте проєкт як бібліотеку:

1. Оновіть імпорти згідно з новою структурою
2. Використовуйте `from bany_scan_vir import ...` для основних класів
3. Legacy код доступний через `legacy.scanner`

## Переваги нової структури

1. ✅ Модульність - кожен компонент у своїй папці
2. ✅ Масштабованість - легко додавати нові модулі
3. ✅ Тестованість - простіше писати тести
4. ✅ Пакетування - можна встановити як Python пакет
5. ✅ Чіткість - зрозуміла організація коду

## Зворотна сумісність

Legacy код залишено для сумісності зі старим API, але рекомендується використовувати нову структуру.

