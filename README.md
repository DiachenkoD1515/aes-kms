# СР №2. Модуль шифрування та управління ключами AES

Програмний модуль на Python для шифрування файлів у режимах **AES-256-GCM** (основний) та **AES-256-CBC + HMAC-SHA256** (альтернатива для сумісності), а також базового управління ключами (KMS) з підтримкою генерації, обгортання ключем KEK (PBKDF2-HMAC-SHA256) та ротації ключів.

## Структура проєкту
- `kms/aes_kms.py` — ядро KMS, шифрування/дешифрування AES-GCM та AES-CBC+HMAC, робота з контейнерами.
- `kms/keystore.json` — сховище метаданих та зашифрованих ключів.
- `app/cli.py` — консольний інтерфейс (CLI) для демонстрації.
- `tests/test_roundtrip.py` — автоматичні тести (round-trip, tamper, невірний пароль, ротація).
- `data/sample.txt` — тестовий файл.

## Встановлення
```bash
pip install -r requirements.txt
```

## Швидкий старт
```bash
# 1. Створення ключа
python app/cli.py key new --label default --password changeit

# 2. Шифрування та дешифрування (AES-GCM)
python app/cli.py enc --in data/sample.txt --out outputs/sample.gcm --mode gcm --label default --password changeit
python app/cli.py dec --in outputs/sample.gcm --out outputs/sample.dec --password changeit

# 3. Тест на підміну даних (очікується помилка)
python app/cli.py tamper --in outputs/sample.gcm
python app/cli.py dec --in outputs/sample.gcm --out outputs/sample.dec --password changeit

# 4. Ротація ключа
python app/cli.py key rotate --label default --password changeit
```

## Запуск тестів
```bash
pytest -v
```
