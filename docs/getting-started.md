---
layout: default
title: Швидкий старт
permalink: /getting-started.html
---

# Швидкий старт

Цей розділ допоможе вам швидко розпочати роботу з BanyScanVir.

## Попередні вимоги

### Системні вимоги

- **ОС**: Windows 10/11 (64-bit)
- **Python**: 3.10 або новіший
- **Права**: Адміністратор (рекомендовано для повної функціональності)
- **RAM**: Мінімум 512 MB вільної пам'яті
- **Диск**: ~50 MB для програми та залежностей

### Перевірка версії Python

```bash
python --version
# Має вивести: Python 3.10.x або новіший
```

Якщо Python не встановлено, завантажте з [python.org](https://www.python.org/downloads/).

## Встановлення

### Крок 1: Клонування репозиторію

```bash
git clone https://github.com/yourusername/BanyScanVir.git
cd BanyScanVir
```

### Крок 2: Створення віртуального середовища (рекомендовано)

```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux/Mac
python3 -m venv venv
source venv/bin/activate
```

### Крок 3: Встановлення залежностей

```bash
pip install -r requirements.txt
```

**Залежності:**
- `psutil>=5.9.0` - для роботи з процесами та системою
- `requests>=2.28.0` - для VirusTotal API

### Крок 4: Налаштування VirusTotal (опціонально)

BanyScanVir працює без VirusTotal, але для кращого enrichment рекомендується налаштувати API ключ.

#### Отримання API ключа

1. Зареєструйтеся на [VirusTotal](https://www.virustotal.com/)
2. Перейдіть у [API ключі](https://www.virustotal.com/gui/user/your_username/apikey)
3. Скопіюйте ваш Public API ключ

#### Встановлення ключа

**Варіант 1: Environment Variable (рекомендовано)**

```bash
# Windows (PowerShell)
$env:VT_API_KEY="your_api_key_here"

# Windows (CMD)
set VT_API_KEY=your_api_key_here

# Linux/Mac
export VT_API_KEY=your_api_key_here
```

**Варіант 2: Конфігураційний файл**

Відредагуйте `config.py`:

```python
VT_API_KEY = "your_api_key_here"
```

<div class="alert alert-info">
  <strong>Примітка:</strong> Не комітьте API ключ у Git! Використовуйте environment variables або додайте config.py до .gitignore.
</div>

## Перший запуск

### Базове сканування

```bash
python main.py
```

Це виконає повне сканування системи та виведе результати у консоль.

### Сканування з JSON звітом

```bash
python main.py --json report.json
```

Звіт буде збережено у файл `report.json` для подальшого аналізу.

### Тільки сканування (без видалення)

```bash
python main.py --scan-only
```

## Приклади команд

### Фільтр за серйозністю

```bash
# Тільки критичні загрози
python main.py --severity CRITICAL

# Високі та критичні
python main.py --severity HIGH
```

### Детальний вивід

```bash
# З логами у файл
python main.py --log-file scan.log --verbose

# Тільки детальний вивід
python main.py --verbose
```

### Комбіноване використання

```bash
# Повне сканування з JSON звітом та логами
python main.py --json report.json --log-file scan.log --severity MEDIUM
```

## Перевірка встановлення

### Тестовий запуск

```bash
python main.py --scan-only --severity CRITICAL
```

Якщо все працює правильно, ви побачите:

```
[*] Початок сканування системи...
[*] Сканування процесів...
[*] Сканування файлів...
[*] Сканування мережевих з'єднань...
[*] Сканування механізмів автозапуску...
[*] Кореляція знахідок та оцінка ризиків...
[+] Сканування завершено: X загроз після кореляції та фільтрації
```

### Перевірка VirusTotal

Якщо налаштовано VT_API_KEY, перевірте роботу:

```bash
python -c "from virustotal_client import VirusTotalClient; vt = VirusTotalClient(); print('VT enabled:', vt.enabled)"
```

Має вивести: `VT enabled: True`

## Наступні кроки

- **[Конфігурація](configuration.md)** - Детальні налаштування програми
- **[API Документація](api.md)** - Повний список команд та параметрів
- **[Розробка](development.md)** - Як розширити функціональність

## Вирішення проблем

### Помилка: "No module named 'psutil'"

```bash
pip install psutil
```

### Помилка: "Access Denied"

Запустіть програму з правами адміністратора:

```bash
# Windows (PowerShell як адміністратор)
python main.py
```

### Помилка: "VT_API_KEY not found"

Це нормально! Програма працює без VirusTotal. Якщо хочете використовувати VT, встановіть API ключ (див. вище).

### Помилка: "Rate limit exceeded"

VirusTotal має обмеження: 4 запити/хвилину. Програма автоматично чекає, але якщо помилка повторюється, перевірте кеш:

```bash
# Перевірте файл vt_cache.json
cat vt_cache.json
```

---

<div class="alert alert-success">
  <strong>Готово!</strong> Тепер ви готові використовувати BanyScanVir. Перейдіть до <a href="configuration.html">конфігурації</a> для детальних налаштувань.
</div>

