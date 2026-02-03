---
layout: default
title: API Документація
permalink: /api.html
---

# API Документація

BanyScanVir надає CLI інтерфейс для сканування системи. Цей розділ описує всі доступні команди та параметри.

## Основна команда

```bash
python main.py [OPTIONS]
```

## Параметри командного рядка

### `--scan-only`

Тільки сканування без видалення загроз.

**Приклад:**

```bash
python main.py --scan-only
```

**Використання:**
- Для моніторингу без змін у системі
- Для збору статистики
- Для тестування конфігурації

### `--json FILE`

Зберегти JSON звіт у файл.

**Приклад:**

```bash
python main.py --json report.json
```

**Формат звіту:**

```json
{
  "scan_info": {
    "timestamp": "2024-01-01T12:00:00",
    "total_findings": 5,
    "summary": {
      "by_severity": {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 2
      },
      "by_type": {
        "process": 2,
        "file": 2,
        "network": 1
      }
    }
  },
  "findings": [
    {
      "object": "process",
      "object_id": "1234",
      "severity": "CRITICAL",
      "confidence": 85,
      "reasons": ["Підозріле ім'я", "Високе CPU"],
      "hash": "ABC123...",
      "process": { ... },
      "virustotal": { ... }
    }
  ]
}
```

### `--log-file FILE`

Зберегти логи у файл.

**Приклад:**

```bash
python main.py --log-file scan.log
```

**Рівні логування:**
- `DEBUG` - Детальна інформація (з `--verbose`)
- `INFO` - Загальна інформація (за замовчуванням)
- `WARNING` - Попередження
- `ERROR` - Помилки
- `CRITICAL` - Критичні помилки

### `--severity {LOW,MEDIUM,HIGH,CRITICAL}`

Фільтр за мінімальною серйозністю.

**Приклади:**

```bash
# Тільки критичні загрози
python main.py --severity CRITICAL

# Високі та критичні
python main.py --severity HIGH

# Середні, високі та критичні
python main.py --severity MEDIUM
```

**Логіка фільтрації:**
- `CRITICAL` - тільки CRITICAL
- `HIGH` - HIGH та CRITICAL
- `MEDIUM` - MEDIUM, HIGH та CRITICAL
- `LOW` - всі знахідки

### `--verbose`

Детальний вивід (DEBUG рівень).

**Приклад:**

```bash
python main.py --verbose
```

**Що виводиться:**
- Детальна інформація про кожен перевірений файл/процес
- Cache hits/misses для VirusTotal
- Rate limiting інформація
- Помилки та винятки

## Приклади використання

### Базове сканування

```bash
python main.py
```

Виконує повне сканування з інтерактивним виведенням результатів.

### Сканування з звітом

```bash
python main.py --json report.json --log-file scan.log
```

Створює JSON звіт та логи для подальшого аналізу.

### Тільки критичні загрози

```bash
python main.py --severity CRITICAL --json critical.json
```

Шукає тільки критичні загрози та зберігає у файл.

### Детальне сканування з логами

```bash
python main.py --verbose --log-file detailed.log --json report.json
```

Максимально детальне сканування з усіма логами.

### Швидке сканування (тільки процеси)

```bash
python main.py --scan-only --severity HIGH
```

Швидке сканування без детального аналізу файлів.

## Формат JSON звіту

### Структура звіту

```json
{
  "scan_info": {
    "timestamp": "ISO 8601 timestamp",
    "total_findings": 0,
    "summary": {
      "by_severity": {},
      "by_type": {},
      "correlated_groups": 0
    }
  },
  "findings": []
}
```

### Структура знахідки (Finding)

```json
{
  "object": "process|file|network|persistence",
  "object_id": "unique identifier",
  "severity": "LOW|MEDIUM|HIGH|CRITICAL",
  "confidence": 0-100,
  "reasons": ["reason1", "reason2"],
  "timestamp": "ISO 8601 timestamp",
  "hash": "SHA256 hash (optional)",
  "correlation_ids": ["id1", "id2"],
  "process": { ... },      // Якщо object = "process"
  "file": { ... },         // Якщо object = "file"
  "network": { ... },      // Якщо object = "network"
  "persistence": { ... },   // Якщо object = "persistence"
  "virustotal": { ... }     // Якщо перевірено через VT
}
```

### Process Info

```json
{
  "pid": 1234,
  "name": "suspicious.exe",
  "executable_path": "C:\\Temp\\suspicious.exe",
  "parent_pid": 5678,
  "command_line": "suspicious.exe --mining",
  "cpu_percent": 85.5,
  "memory_mb": 256.0,
  "gpu_percent": 0.0,
  "has_gui": false,
  "username": "DOMAIN\\user",
  "creation_time": "2024-01-01T12:00:00",
  "signature_info": {
    "signed": false,
    "valid": false,
    "status": "NotSigned"
  }
}
```

### File Info

```json
{
  "path": "C:\\Temp\\suspicious.exe",
  "name": "suspicious.exe",
  "size_bytes": 1048576,
  "sha256": "ABC123...",
  "md5": "DEF456...",
  "entropy": 7.5,
  "compile_timestamp": "2024-01-01T12:00:00",
  "signature_info": { ... },
  "extension": ".exe",
  "was_executed": true,
  "in_temp": true,
  "in_appdata": false,
  "virustotal_info": { ... }
}
```

### Network Info

```json
{
  "pid": 1234,
  "local_address": "192.168.1.100",
  "local_port": 12345,
  "remote_address": "185.220.101.50",
  "remote_port": 3333,
  "protocol": "TCP",
  "status": "ESTABLISHED",
  "process_name": "suspicious.exe",
  "duration_seconds": 3600.0
}
```

### VirusTotal Info

```json
{
  "checked": true,
  "cached": false,
  "status": "malicious|suspicious|clean|unknown",
  "malicious": 12,
  "suspicious": 3,
  "total_engines": 65,
  "engines": ["Kaspersky", "ESET", "BitDefender"],
  "confidence": 85,
  "last_analysis_date": "2024-01-01T12:00:00"
}
```

## Коди виходу

- `0` - Успішне виконання
- `1` - Помилка виконання
- `130` - Перервано користувачем (Ctrl+C)

## Обробка помилок

### Rate Limit (VirusTotal)

Якщо досягнуто rate limit, програма автоматично чекає та продовжує:

```
[INFO] Rate limit досягнуто. Очікування 15.0 секунд...
```

### Access Denied

Якщо немає прав доступу:

```
[WARNING] Програма запущена без прав адміністратора.
[WARNING] Деякі операції можуть бути недоступні.
```

### File Not Found

Якщо файл не знайдено:

```
[DEBUG] Помилка при зборі інформації про файл: FileNotFoundError
```

## Інтеграція з іншими інструментами

### PowerShell скрипт

```powershell
# Запуск сканування та обробка JSON
python main.py --json report.json
$report = Get-Content report.json | ConvertFrom-Json
$report.findings | Where-Object { $_.severity -eq "CRITICAL" }
```

### Python скрипт

```python
import json
import subprocess

# Запуск сканування
result = subprocess.run(
    ['python', 'main.py', '--json', 'report.json'],
    capture_output=True
)

# Читання звіту
with open('report.json') as f:
    report = json.load(f)

# Обробка знахідок
for finding in report['findings']:
    if finding['severity'] == 'CRITICAL':
        print(f"CRITICAL: {finding['object_id']}")
```

### Bash скрипт

```bash
#!/bin/bash
python main.py --json report.json

# Перевірка критичних загроз
jq '.findings[] | select(.severity == "CRITICAL")' report.json
```

---

<div class="alert alert-info">
  <strong>Порада:</strong> Використовуйте JSON звіти для автоматизації та інтеграції з іншими системами безпеки.
</div>

