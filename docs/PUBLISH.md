# Інструкція з публікації документації

## Швидкий старт

1. **Оновіть _config.yml**
   - Змініть `baseurl` на назву вашого репозиторію
   - Змініть `url` на ваш GitHub username

2. **Commit зміни**
   ```bash
   git add docs/
   git commit -m "Додано документацію"
   git push origin main
   ```

3. **Налаштуйте GitHub Pages**
   - Settings → Pages
   - Source: Deploy from a branch
   - Branch: main, Folder: /docs

4. **Очікуйте публікації** (1-2 хвилини)

5. **Перевірте сайт**: `https://yourusername.github.io/BanyScanVir/`

## Структура файлів

```
docs/
├── index.md              # Головна сторінка
├── getting-started.md    # Швидкий старт
├── configuration.md      # Конфігурація
├── api.md               # API документація
├── development.md       # Розробка
├── contributing.md      # Внесок
├── faq.md              # FAQ
├── license.md          # Ліцензія
├── _config.yml         # Jekyll конфігурація
├── .nojekyll          # Для GitHub Pages
└── assets/
    └── css/
        └── style.css  # Кастомний CSS
```

## Оновлення документації

Після змін у файлах `.md`:

```bash
git add docs/*.md
git commit -m "Оновлено документацію"
git push origin main
```

GitHub автоматично перебудує сайт.

## Локальний перегляд (опціонально)

Якщо хочете переглянути документацію локально:

```bash
# Встановіть Jekyll
gem install bundler jekyll

# Запустіть локальний сервер
cd docs
jekyll serve

# Відкрийте http://localhost:4000/BanyScanVir/
```

---

**Готово!** Ваша документація тепер доступна на GitHub Pages.

