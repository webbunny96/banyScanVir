# 📚 Документація BanyScanVir

Повна документація для проєкту BanyScanVir у форматі GitHub Pages.

## 🎯 Що створено

Створено повну документацію у стилі NetGateDashboard з наступними розділами:

### Основні розділи

1. ✅ **Головна сторінка** (`docs/index.md`)
   - Опис проєкту
   - Архітектура
   - Ключові особливості

2. ✅ **Швидкий старт** (`docs/getting-started.md`)
   - Попередні вимоги
   - Встановлення
   - Перший запуск
   - Приклади команд

3. ✅ **Конфігурація** (`docs/configuration.md`)
   - Усі параметри налаштування
   - Приклади конфігурацій
   - Production/Dev налаштування

4. ✅ **API Документація** (`docs/api.md`)
   - Всі команди та параметри
   - Формат JSON звіту
   - Приклади використання
   - Інтеграція з іншими інструментами

5. ✅ **Розробка** (`docs/development.md`)
   - Архітектура компонентів
   - Налаштування оточення
   - Запуск тестів
   - Додавання функціоналу

6. ✅ **Внесок у проєкт** (`docs/contributing.md`)
   - Як створювати PR
   - Стиль коду
   - Правила рев'ю

7. ✅ **FAQ** (`docs/faq.md`)
   - Часті питання
   - Вирішення проблем
   - Troubleshooting

8. ✅ **Ліцензія** (`docs/license.md`)
   - MIT License
   - Відмова від відповідальності

## 📁 Структура файлів

```
docs/
├── index.md                    # Головна сторінка
├── getting-started.md          # Швидкий старт
├── configuration.md            # Конфігурація
├── api.md                      # API документація
├── development.md              # Розробка
├── contributing.md             # Внесок
├── faq.md                      # FAQ
├── license.md                  # Ліцензія
├── _config.yml                 # Jekyll конфігурація
├── .nojekyll                   # Для GitHub Pages
├── assets/
│   └── css/
│       └── style.css          # Кастомний CSS
├── GITHUB_PAGES_SETUP.md      # Інструкція з налаштування
├── PUBLISH.md                  # Швидка інструкція
├── NAVIGATION.md               # Навігація
└── SUMMARY.md                  # Підсумок
```

## 🚀 Швидка публікація

### Крок 1: Оновіть конфігурацію

Відредагуйте `docs/_config.yml`:

```yaml
baseurl: "/BanyScanVir"  # Замініть на назву вашого репозиторію
url: "https://yourusername.github.io"  # Замініть на ваш GitHub username
```

### Крок 2: Commit та Push

```bash
git add docs/
git commit -m "Додано повну документацію для GitHub Pages"
git push origin main
```

### Крок 3: Налаштуйте GitHub Pages

1. Перейдіть у **Settings** репозиторію
2. Виберіть **Pages** у лівому меню
3. **Source**: Deploy from a branch
4. **Branch**: `main`, **Folder**: `/docs`
5. Натисніть **Save**

### Крок 4: Очікуйте публікації

GitHub Pages зазвичай публікує сайт протягом 1-2 хвилин.

### Крок 5: Перевірте сайт

Ваш сайт буде доступний за адресою:

```
https://yourusername.github.io/BanyScanVir/
```

## ✨ Особливості документації

- ✅ **Повна українською мовою** - весь контент українською
- ✅ **Структуровані code blocks** - з підсвіткою синтаксису
- ✅ **Приклади команд** - готові до використання
- ✅ **Alert boxes** - для важливої інформації
- ✅ **Таблиці та схеми** - візуалізація даних
- ✅ **Навігація** - зручне переміщення між розділами
- ✅ **Готово для GitHub Pages** - автоматична публікація

## 📖 Використання

### Локальний перегляд (опціонально)

Якщо хочете переглянути документацію локально:

```bash
# Встановіть Jekyll
gem install bundler jekyll

# Запустіть локальний сервер
cd docs
jekyll serve

# Відкрийте http://localhost:4000/BanyScanVir/
```

### Оновлення документації

Після змін у файлах `.md`:

```bash
git add docs/*.md
git commit -m "Оновлено документацію"
git push origin main
```

GitHub автоматично перебудує сайт.

## 🎨 Кастомізація

### Зміна теми

Відредагуйте `docs/_config.yml`:

```yaml
theme: jekyll-theme-minimal  # або інша тема
```

Популярні теми:
- `jekyll-theme-minimal`
- `jekyll-theme-cayman`
- `jekyll-theme-hacker`
- `jekyll-theme-midnight`

### Додавання CSS

Редагуйте `docs/assets/css/style.css` для кастомних стилів.

### Додавання зображень

Додайте зображення у `docs/assets/images/` та використовуйте:

```markdown
![Опис](assets/images/image.png)
```

## 📝 Додаткові матеріали

Якщо потрібно додати:
- **Скріншоти** - додайте у `docs/assets/images/`
- **Діаграми** - використовуйте Mermaid або додайте зображення
- **Відео** - додайте посилання на YouTube/Vimeo

## 🔗 Корисні посилання

- [GitHub Pages Documentation](https://docs.github.com/en/pages)
- [Jekyll Documentation](https://jekyllrb.com/docs/)
- [Markdown Guide](https://www.markdownguide.org/)

## ✅ Checklist перед публікацією

- [ ] Оновлено `baseurl` у `_config.yml`
- [ ] Оновлено `url` у `_config.yml`
- [ ] Всі посилання працюють
- [ ] Приклади команд перевірені
- [ ] Немає помилок у Markdown
- [ ] GitHub Pages налаштовано

---

<div class="alert alert-success">
  <strong>Готово!</strong> Документація повністю готова до публікації на GitHub Pages! 🎉
</div>

