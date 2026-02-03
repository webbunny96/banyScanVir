---
layout: default
title: Розробка
permalink: /development.html
---

# Розробка

Цей розділ описує архітектуру проєкту та як розширити функціональність.

## Архітектура компонентів

### Модульна структура

```
BanyScanVir/
├── main.py                  # Точка входу
├── config.py                # Конфігурація
├── models.py                # Моделі даних
├── logger.py                # Логування
│
├── process_scanner.py       # Сканер процесів
├── file_scanner.py          # Сканер файлів
├── network_scanner.py       # Сканер мережі
├── persistence_scanner.py  # Сканер автозапуску
│
├── signature_checker.py    # Перевірка підписів
├── virustotal_client.py    # VT API клієнт
├── risk_engine.py           # Кореляція та scoring
│
├── scanner.py              # Legacy модуль
├── remover.py              # Видалення загроз
└── utils.py                # Допоміжні функції
```

### Потік даних

```
┌─────────────┐
│   main.py   │
└──────┬──────┘
       │
       ├──► ProcessScanner ──┐
       ├──► FileScanner ──────┤
       ├──► NetworkScanner ───┤──► RiskEngine ──► Findings
       └──► PersistenceScanner┘
              │
              └──► SignatureChecker
              └──► VirusTotalClient
```

## Налаштування локального оточення

### 1. Клонування репозиторію

```bash
git clone https://github.com/yourusername/BanyScanVir.git
cd BanyScanVir
```

### 2. Створення віртуального середовища

```bash
python -m venv venv
venv\Scripts\activate  # Windows
# або
source venv/bin/activate  # Linux/Mac
```

### 3. Встановлення залежностей

```bash
pip install -r requirements.txt
```

### 4. Встановлення dev залежностей (опціонально)

```bash
pip install pytest pytest-cov black flake8 mypy
```

## Структура коду

### Моделі даних (models.py)

Всі моделі використовують `dataclass` для типізації:

```python
@dataclass
class ThreatFinding:
    object_type: ObjectType
    object_id: str
    severity: Severity
    confidence: int  # 0-100
    reasons: List[str]
    # ...
```

### Сканери

Всі сканери наслідують однакову структуру:

```python
class Scanner:
    def __init__(self):
        # Ініціалізація
    
    def scan(self) -> List[ThreatFinding]:
        # Основна логіка сканування
        findings = []
        # ...
        return findings
```

### Risk Engine

Корелює знахідки та оновлює scoring:

```python
class RiskEngine:
    def correlate_findings(self, findings: List[ThreatFinding]) -> List[ThreatFinding]:
        # Кореляція та оновлення scoring
        # ...
    
    def reduce_false_positives(self, findings: List[ThreatFinding]) -> List[ThreatFinding]:
        # Фільтрація false positives
        # ...
```

## Запуск тестів

### Створення тестів

Створіть файл `test_scanner.py`:

```python
import pytest
from process_scanner import ProcessScanner
from models import ThreatFinding

def test_process_scanner():
    scanner = ProcessScanner()
    findings = scanner.scan_processes()
    assert isinstance(findings, list)
    for finding in findings:
        assert isinstance(finding, ThreatFinding)
```

### Запуск тестів

```bash
# Всі тести
pytest

# З покриттям
pytest --cov=. --cov-report=html

# Конкретний тест
pytest test_scanner.py::test_process_scanner
```

## Стиль коду

### Форматування

Використовуємо `black`:

```bash
black .
```

### Лінтер

Використовуємо `flake8`:

```bash
flake8 .
```

### Type hints

Всі функції мають type hints:

```python
def scan_processes(self) -> List[ThreatFinding]:
    """Сканує процеси"""
    # ...
```

## Додавання нового функціоналу

### Приклад: Додавання нового сканера

1. **Створіть новий модуль** `custom_scanner.py`:

```python
from typing import List
from models import ThreatFinding, ObjectType, Severity
from logger import get_logger

logger = get_logger()

class CustomScanner:
    def __init__(self):
        self.logger = get_logger()
    
    def scan(self) -> List[ThreatFinding]:
        """Ваша логіка сканування"""
        findings = []
        # ...
        return findings
```

2. **Інтегруйте в main.py**:

```python
from custom_scanner import CustomScanner

class AutoDelMiner:
    def __init__(self):
        # ...
        self.custom_scanner = CustomScanner()
    
    def scan_all(self):
        # ...
        custom_findings = self.custom_scanner.scan()
        all_findings.extend(custom_findings)
```

3. **Додайте тести**:

```python
def test_custom_scanner():
    scanner = CustomScanner()
    findings = scanner.scan()
    assert len(findings) >= 0
```

### Приклад: Додавання нової перевірки

1. **Додайте в config.py**:

```python
NEW_CHECK_THRESHOLD = 10.0
```

2. **Додайте перевірку в сканер**:

```python
def _analyze_process(self, process_info):
    # ...
    if some_condition > config.NEW_CHECK_THRESHOLD:
        score += config.SCORE_NEW_CHECK
        reasons.append("Нова перевірка")
```

3. **Оновіть scoring**:

```python
SCORE_NEW_CHECK = 15
```

## CI/CD (GitHub Actions)

### Створення workflow

Створіть `.github/workflows/ci.yml`:

```yaml
name: CI

on: [push, pull_request]

jobs:
  test:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v2
      - uses: actions/setup-python@v2
        with:
          python-version: '3.10'
      - run: pip install -r requirements.txt
      - run: pip install pytest pytest-cov
      - run: pytest --cov=. --cov-report=xml
      - run: black --check .
      - run: flake8 .
```

## Деплой

### Локальний деплой

```bash
# Створення дистрибутиву
python setup.py sdist bdist_wheel

# Встановлення
pip install dist/bany_scan_vir-1.0.0.tar.gz
```

### GitHub Pages (Документація)

1. Увімкніть GitHub Pages у налаштуваннях репозиторію
2. Виберіть source: `docs/` folder
3. Документація буде доступна за адресою: `https://yourusername.github.io/BanyScanVir/`

## Діагностика проблем

### Логування

Використовуйте logger для діагностики:

```python
from logger import get_logger

logger = get_logger()
logger.debug("Детальна інформація")
logger.info("Загальна інформація")
logger.warning("Попередження")
logger.error("Помилка")
```

### Debug режим

```bash
python main.py --verbose --log-file debug.log
```

### Перевірка імпортів

```python
python -c "from process_scanner import ProcessScanner; print('OK')"
```

## Профілювання

### cProfile

```python
import cProfile
import pstats

profiler = cProfile.Profile()
profiler.enable()

# Ваш код
scanner.scan_all()

profiler.disable()
stats = pstats.Stats(profiler)
stats.sort_stats('cumulative')
stats.print_stats(10)
```

## Документування коду

### Docstrings

```python
def scan_processes(self) -> List[ThreatFinding]:
    """
    Сканує всі процеси та виявляє підозрілі.
    
    Returns:
        Список знайдених загроз
        
    Raises:
        PermissionError: Якщо немає прав доступу
    """
    # ...
```

---

<div class="alert alert-success">
  <strong>Готово!</strong> Тепер ви знаєте як розширити функціональність BanyScanVir. Якщо маєте питання, створіть Issue на GitHub.
</div>

