#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Простой антивирусный сканер с сигнатурным анализом
Уровень 2: Рекурсивное сканирование папок

Этот код демонстрирует:
- Рекурсивный обход директорий (os.walk)
- Фильтрацию по расширениям файлов
- Прогресс-бар при сканировании
- Статистику по результатам проверки
"""

import hashlib
import os
import json
from datetime import datetime


class SimpleAntivirus:
    def __init__(self, virus_db_path="virus_database.json"):
        self.virus_db_path = virus_db_path
        self.virus_signatures = self.load_virus_database()
        self.scanned_files = 0
        self.infected_files = []
        self.clean_files = 0
        
    def load_virus_database(self):
        """Загружает базу данных вирусов из JSON файла"""
        if os.path.exists(self.virus_db_path):
            try:
                with open(self.virus_db_path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception as e:
                print(f"⚠️ Ошибка загрузки базы вирусов: {e}")
                return {}
        else:
            print("ℹ️ База вирусов не найдена, создаём новую")
            return {}
    
    def save_virus_database(self):
        """Сохраняет базу данных вирусов в JSON файл"""
        try:
            with open(self.virus_db_path, 'w', encoding='utf-8') as f:
                json.dump(self.virus_signatures, f, indent=2, ensure_ascii=False)
            return True
        except Exception as e:
            print(f"❌ Ошибка сохранения базы вирусов: {e}")
            return False
    
    def calculate_file_hash(self, file_path):
        """Вычисляет SHA256 хеш файла"""
        sha256_hash = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                # Читаем файл частями для работы с большими файлами
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(chunk)
            return sha256_hash.hexdigest()
        except Exception as e:
            print(f"⚠️ Ошибка чтения файла {file_path}: {e}")
            return None
    
    def add_virus_signature(self, file_path, virus_name):
        """Добавляет сигнатуру вируса в базу"""
        if not os.path.exists(file_path):
            print(f"❌ Файл не найден: {file_path}")
            return False
            
        file_hash = self.calculate_file_hash(file_path)
        if file_hash:
            self.virus_signatures[file_hash] = {
                "name": virus_name,
                "date_added": datetime.now().isoformat(),
                "original_file": os.path.basename(file_path)
            }
            if self.save_virus_database():
                print(f"✅ Вирус '{virus_name}' добавлен в базу")
                print(f"   Хеш: {file_hash}")
                return True
        return False
    
    def scan_file(self, file_path):
        """Сканирует один файл на наличие вирусов"""
        self.scanned_files += 1
        
        file_hash = self.calculate_file_hash(file_path)
        if not file_hash:
            return None
            
        if file_hash in self.virus_signatures:
            virus_info = self.virus_signatures[file_hash]
            self.infected_files.append({
                "path": file_path,
                "virus_name": virus_info["name"],
                "hash": file_hash
            })
            return virus_info["name"]
        else:
            self.clean_files += 1
            return None
    
    def scan_directory(self, directory_path, extensions=None, show_progress=True):
        """
        Рекурсивно сканирует директорию
        
        Args:
            directory_path: Путь к директории для сканирования
            extensions: Список расширений для проверки (None = все файлы)
            show_progress: Показывать прогресс сканирования
        """
        if not os.path.exists(directory_path):
            print(f"❌ Директория не найдена: {directory_path}")
            return
            
        if not os.path.isdir(directory_path):
            print(f"❌ Это не директория: {directory_path}")
            return
            
        print(f"\n🔍 Начало сканирования директории: {directory_path}")
        if extensions:
            print(f"   Фильтр по расширениям: {', '.join(extensions)}")
        else:
            print("   Сканируются все файлы")
        print("-" * 60)
        
        # Сбрасываем счётчики перед новым сканированием
        self.scanned_files = 0
        self.infected_files = []
        self.clean_files = 0
        
        total_files = 0
        # Сначала считаем общее количество файлов для прогресса
        for root, dirs, files in os.walk(directory_path):
            for file in files:
                if extensions is None:
                    total_files += 1
                else:
                    file_ext = os.path.splitext(file)[1].lower()
                    if file_ext in extensions:
                        total_files += 1
        
        current_file = 0
        
        # 🔑 КЛЮЧЕВОЙ МОМЕНТ: os.walk() рекурсивно обходит все подпапки
        for root, dirs, files in os.walk(directory_path):
            # Пропускаем системные папки
            dirs[:] = [d for d in dirs if d not in ['.git', '__pycache__', '$Recycle.Bin', 'System Volume Information']]
            
            for file in files:
                file_path = os.path.join(root, file)
                
                # Фильтрация по расширениям
                if extensions is not None:
                    file_ext = os.path.splitext(file)[1].lower()
                    if file_ext not in extensions:
                        continue
                
                current_file += 1
                
                if show_progress and total_files > 0:
                    progress = (current_file / total_files) * 100
                    print(f"\rПрогресс: {progress:.1f}% ({current_file}/{total_files}) - {file}", end="", flush=True)
                
                result = self.scan_file(file_path)
                
                if result:
                    print(f"\n🚨 ТРЕВОГА! Обнаружен вирус: {result}")
                    print(f"   Файл: {file_path}")
        
        if show_progress and total_files > 0:
            print()  # Новая строка после прогресса
        
        self.print_scan_summary()
    
    def print_scan_summary(self):
        """Выводит итоги сканирования"""
        print("\n" + "=" * 60)
        print("📊 ИТОГИ СКАНИРОВАНИЯ")
        print("=" * 60)
        print(f"✅ Проверено файлов: {self.scanned_files}")
        print(f"✅ Чистых файлов: {self.clean_files}")
        print(f"🚨 Заражённых файлов: {len(self.infected_files)}")
        
        if self.infected_files:
            print("\n⚠️ СПИСОК ЗАРАЖЁННЫХ ФАЙЛОВ:")
            print("-" * 60)
            for infected in self.infected_files:
                print(f"🦠 {infected['virus_name']}")
                print(f"   Путь: {infected['path']}")
                print(f"   Хеш: {infected['hash']}")
                print()
        else:
            print("\n🎉 Угроз не обнаружено!")
        
        print("=" * 60)


def create_test_environment():
    """Создаёт тестовую среду с образцом вируса"""
    print("🛡️  ПРОСТОЙ АНТИВИРУСНЫЙ СКАНЕР (Уровень 2)")
    print("=" * 60)
    
    # Создаём тестовый "вирус"
    test_virus_path = "test_virus_sample.exe"
    with open(test_virus_path, "wb") as f:
        # Записываем случайные байты, имитирующие вирус
        f.write(b"MZ" + b"\x00" * 10 + b"FAKE_VIRUS_CODE" + b"\x00" * 100)
    
    antivirus = SimpleAntivirus()
    
    # Добавляем тестовый файл в базу вирусов
    virus_name = "Win32.FakeTest.Virus"
    antivirus.add_virus_signature(test_virus_path, virus_name)
    
    # Создаём тестовую папку с файлами
    os.makedirs("test_folder/subfolder1", exist_ok=True)
    os.makedirs("test_folder/subfolder2", exist_ok=True)
    
    # Создаём чистые файлы
    with open("test_folder/clean1.txt", "w") as f:
        f.write("Это чистый текстовый файл")
    
    with open("test_folder/subfolder1/clean2.txt", "w") as f:
        f.write("Ещё один чистый файл в подпапке")
    
    with open("test_folder/subfolder2/clean3.dll", "w") as f:
        f.write("Чистый DLL файл")
    
    # Копируем "вирус" в подпапку
    with open("test_folder/subfolder1/infected_file.exe", "wb") as f:
        f.write(b"MZ" + b"\x00" * 10 + b"FAKE_VIRUS_CODE" + b"\x00" * 100)
    
    print("\n✅ Тестовая среда создана!")
    print("   📁 test_folder/")
    print("      ├── clean1.txt (чистый)")
    print("      ├── subfolder1/")
    print("      │   ├── clean2.txt (чистый)")
    print("      │   └── infected_file.exe (ВИРУС!)")
    print("      └── subfolder2/")
    print("          └── clean3.dll (чистый)")
    print()
    
    return antivirus


def main():
    """Основная функция программы"""
    antivirus = create_test_environment()
    
    # Автоматически сканируем тестовую папку
    print("\n🚀 Запуск автоматического сканирования тестовой папки...")
    print("=" * 60)
    
    antivirus.scan_directory("test_folder", show_progress=True)
    
    # Теперь показываем меню для ручного использования
    while True:
        print("\nМЕНЮ:")
        print("1. Сканировать файл")
        print("2. Сканировать директорию (рекурсивно)")
        print("3. Добавить вирус в базу")
        print("4. Показать текущую базу вирусов")
        print("5. Выход")
        
        choice = input("\nВыберите действие (1-5): ").strip()
        
        if choice == "1":
            file_path = input("Введите путь к файлу: ").strip().strip('"')
            if os.path.exists(file_path):
                result = antivirus.scan_file(file_path)
                if result:
                    print(f"\n🚨 ТРЕВОГА! Обнаружен вирус: {result}")
                    print(f"   Файл: {file_path}")
                else:
                    print(f"\n✅ Файл чист: {file_path}")
            else:
                print("❌ Файл не найден")
                
        elif choice == "2":
            dir_path = input("Введите путь к директории: ").strip().strip('"')
            if os.path.exists(dir_path):
                # Спрашиваем про фильтр расширений
                filter_choice = input("Фильтровать по расширениям? (y/n): ").strip().lower()
                extensions = None
                if filter_choice == 'y':
                    ext_input = input("Введите расширения через пробел (например: .exe .dll .bat): ").strip().lower()
                    extensions = [ext.strip() for ext in ext_input.split()]
                
                antivirus.scan_directory(dir_path, extensions=extensions)
            else:
                print("❌ Директория не найдена")
                
        elif choice == "3":
            file_path = input("Введите путь к файлу вируса: ").strip().strip('"')
            if os.path.exists(file_path):
                virus_name = input("Введите название вируса (например: Win32.Test.Virus): ").strip()
                antivirus.add_virus_signature(file_path, virus_name)
            else:
                print("❌ Файл не найден")
                
        elif choice == "4":
            if antivirus.virus_signatures:
                print("\n📋 ТЕКУЩАЯ БАЗА ВИРУСОВ:")
                print("-" * 60)
                for hash_val, info in antivirus.virus_signatures.items():
                    print(f"🦠 {info['name']}")
                    print(f"   Хеш: {hash_val}")
                    print(f"   Добавлен: {info['date_added']}")
                    print(f"   Оригинальное имя: {info['original_file']}")
                    print()
                print(f"Всего сигнатур: {len(antivirus.virus_signatures)}")
            else:
                print("\nℹ️ База вирусов пуста")
                
        elif choice == "5":
            print("\n👋 До свидания! Берегите свою систему!")
            break
            
        else:
            print("❌ Неверный выбор. Попробуйте снова.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️ Сканирование прервано пользователем")
    except Exception as e:
        print(f"\n❌ Произошла ошибка: {e}")
