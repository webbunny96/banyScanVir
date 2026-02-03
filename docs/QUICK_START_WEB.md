# 🚀 Швидкий старт для веб-сторінки

## Крок 1: Оновіть конфігурацію

Відредагуйте `docs/_config.yml`:

```yaml
baseurl: "/BanyScanVir"  # Замініть на назву ВАШОГО репозиторію
url: "https://yourusername.github.io"  # Замініть на ВАШ GitHub username
```

## Крок 2: Commit та Push

```bash
git add docs/
git commit -m "Додано файли для веб-сторінки GitHub Pages"
git push origin main
```

## Крок 3: Налаштуйте GitHub Pages

1. Перейдіть на GitHub у ваш репозиторій
2. Натисніть **Settings** (Налаштування)
3. У лівому меню знайдіть **Pages**
4. У розділі **Source**:
   - Виберіть **Deploy from a branch**
   - **Branch**: виберіть `main` (або `master`)
   - **Folder**: виберіть `/docs`
5. Натисніть **Save**

## Крок 4: Очікуйте публікації

GitHub Pages зазвичай публікує сайт протягом **1-2 хвилин**.

Ви можете перевірити статус у **Settings → Pages → Build logs**.

## Крок 5: Перевірте сайт

Після публікації ваш сайт буде доступний за адресою:

```
https://yourusername.github.io/BanyScanVir/
```

**Примітка:** Замініть `yourusername` на ваш GitHub username та `BanyScanVir` на назву вашого репозиторію.

## ✅ Готово!

Ваша документація тепер доступна як статичний сайт на GitHub Pages!

## 🔧 Troubleshooting

### Сайт не публікується

1. Перевірте що файли у папці `docs/`
2. Перевірте що `_config.yml` правильний
3. Перевірте логи у **Settings → Pages → Build logs**

### Сторінки не знаходяться

Перевірте що `baseurl` у `_config.yml` відповідає назві репозиторію.

### CSS/JS не завантажуються

Перевірте що шляхи правильні:
- CSS: `/BanyScanVir/assets/css/style.css`
- JS: `/BanyScanVir/assets/js/main.js`

---

**Питання?** Створіть Issue на GitHub!

