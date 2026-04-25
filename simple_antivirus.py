import hashlib
import os

# 1. База данных сигнатур вирусов (в реальном антивирусе их миллионы)
# Здесь мы храним хеш-суммы (SHA256) известных вредоносных файлов.
# Для примера я запишу сюда хеш одного тестового файла, который мы создадим позже.
VIRUS_DATABASE = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "Empty_Virus_Demo",
    # Сюда можно добавлять новые хеши в формате: "хеш": "Название_вируса"
}

def calculate_file_hash(filepath):
    """
    Функция вычисляет SHA256 хеш для файла.
    SHA256 — это криптографический алгоритм, превращающий файл в уникальную строку.
    """
    sha256_hash = hashlib.sha256()
    
    try:
        # Открываем файл в режиме чтения байтов ("rb")
        with open(filepath, "rb") as f:
            # Читаем файл частями по 4096 байт, чтобы не перегружать память
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        
        return sha256_hash.hexdigest()
    except FileNotFoundError:
        return None
    except Exception as e:
        print(f"Ошибка при чтении файла {filepath}: {e}")
        return None

def scan_file(filepath):
    """
    Основная функция сканирования: сравнивает хеш файла с базой вирусов.
    """
    print(f"\n--- Сканирование файла: {filepath} ---")
    
    if not os.path.exists(filepath):
        print("❌ Файл не найден!")
        return

    file_hash = calculate_file_hash(filepath)
    
    if file_hash is None:
        print("⚠️ Не удалось вычислить хеш файла.")
        return

    print(f"🔐 Хеш файла (SHA256): {file_hash}")

    # Проверка наличия хеша в базе вирусов
    if file_hash in VIRUS_DATABASE:
        virus_name = VIRUS_DATABASE[file_hash]
        print(f"🚨 ТРЕВОГА! Обнаружен вирус: {virus_name}")
        print("Рекомендуется удалить этот файл немедленно.")
    else:
        print("✅ Файл чист. Вирусов из базы не обнаружено.")

def add_sample_virus_to_db():
    """
    Вспомогательная функция: создает тестовый 'вирус' и добавляет его хеш в базу,
    чтобы ты мог увидеть, как работает детектирование.
    """
    test_filename = "test_virus_sample.exe"
    
    # Создаем фейковый вирусный файл (просто текстовый файл с опасным именем)
    with open(test_filename, "w") as f:
        f.write("This is a fake virus file for testing purposes only.")
    
    # Вычисляем его хеш
    sample_hash = calculate_file_hash(test_filename)
    
    # Добавляем в нашу базу
    VIRUS_DATABASE[sample_hash] = "Win32.FakeTest.Virus"
    
    print(f"ℹ️ Создан тестовый файл '{test_filename}' и добавлен в базу вирусов.")
    print(f"   Его хеш: {sample_hash}")
    return test_filename

if __name__ == "__main__":
    print("🛡️  Мой Первый Антивирус v1.0 🛡️")
    
    # 1. Сначала создадим тестовый вирус, чтобы было что ловить
    virus_file = add_sample_virus_to_db()
    
    # 2. Просканируем этот "вирус"
    scan_file(virus_file)
    
    # 3. Просканируем сам скрипт антивируса (он должен быть чистым)
    scan_file("simple_antivirus.py")
    
    # 4. Предложим пользователю проверить свой файл
    user_file = input("\nВведите путь к файлу, который хотите проверить (или нажмите Enter для выхода): ")
    if user_file:
        scan_file(user_file)
