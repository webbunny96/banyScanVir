# Конфігурація через .env файл

BanyScanVir підтримує конфігурацію через `.env` файл для зручного управління налаштуваннями без зміни коду.

## Швидкий старт

1. Скопіюйте шаблон:
   ```bash
   cp .env.example .env
   ```

2. Відредагуйте `.env` файл та встановіть свої значення

3. Запустіть програму:
   ```bash
   python main.py
   ```

## Доступні параметри

### VirusTotal API

- **`VT_API_KEY`** - API ключ VirusTotal (отримайте на https://www.virustotal.com/gui/join-us)
- **`USE_VIRUSTOTAL`** - Чи використовувати VirusTotal (true/false)
- **`VT_MALICIOUS_THRESHOLD_HIGH`** - Поріг для HIGH severity (>5 за замовчуванням)
- **`VT_SUSPICIOUS_THRESHOLD_MEDIUM`** - Поріг для MEDIUM severity (>3 за замовчуванням)

### VirusTotal Cache

- **`VT_CACHE_FILE`** - Файл кешу (за замовчуванням: `vt_cache.json`)
- **`VT_CACHE_EXPIRATION_DAYS`** - Термін дії кешу в днях (за замовчуванням: 7)
- **`VT_RATE_LIMIT_SECONDS`** - Секунди між запитами (за замовчуванням: 15)
- **`VT_MAX_REQUESTS_PER_WINDOW`** - Максимальна кількість запитів за вікно (за замовчуванням: 4)

### Logging

- **`LOG_LEVEL`** - Рівень логування: DEBUG, INFO, WARNING, ERROR, CRITICAL (за замовчуванням: INFO)
- **`LOG_FILE`** - Шлях до файлу логів (залиште порожнім для виводу у консоль)

## Приклад .env файлу

```env
# VirusTotal API
VT_API_KEY=your_api_key_here
USE_VIRUSTOTAL=true
VT_MALICIOUS_THRESHOLD_HIGH=5
VT_SUSPICIOUS_THRESHOLD_MEDIUM=3

# Cache
VT_CACHE_FILE=vt_cache.json
VT_CACHE_EXPIRATION_DAYS=7
VT_RATE_LIMIT_SECONDS=15
VT_MAX_REQUESTS_PER_WINDOW=4

# Logging
LOG_LEVEL=INFO
LOG_FILE=
```

## Пріоритет конфігурації

1. **Аргументи командного рядка** (найвищий пріоритет)
2. **Environment variables** (з системи або .env файлу)
3. **Значення за замовчуванням** (з config.py)

## Безпека

⚠️ **ВАЖЛИВО**: Файл `.env` містить чутливі дані (API ключі) і **НЕ** повинен бути закомічений у Git!

Файл `.env` автоматично додано у `.gitignore`.

## Встановлення залежностей

Для роботи з `.env` файлами потрібен пакет `python-dotenv`:

```bash
pip install -r requirements.txt
```

Або встановіть окремо:

```bash
pip install python-dotenv
```

