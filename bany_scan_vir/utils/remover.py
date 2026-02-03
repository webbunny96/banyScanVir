"""
Модуль для видалення знайдених майнерів
"""

import os
import psutil
import platform
import winreg
import shutil
from typing import List, Tuple
# Legacy import - використовується для сумісності зі старим кодом
try:
    from ...legacy.scanner import MinerThreat
except ImportError:
    MinerThreat = None


class MinerRemover:
    """Клас для видалення майнерів з системи"""
    
    def __init__(self):
        self.removed_count = 0
        self.failed_count = 0
        self.removed_items = []
        self.failed_items = []
    
    def remove_threat(self, threat: MinerThreat) -> Tuple[bool, str]:
        """
        Видаляє загрозу з системи
        Повертає (успіх, повідомлення)
        """
        try:
            if threat.threat_type == 'process':
                return self._remove_process(threat)
            elif threat.threat_type == 'file':
                return self._remove_file(threat)
            elif threat.threat_type == 'autostart':
                return self._remove_autostart(threat)
            elif threat.threat_type == 'network':
                return self._remove_network_connection(threat)
            else:
                return False, f"Невідомий тип загрози: {threat.threat_type}"
        except Exception as e:
            return False, f"Помилка при видаленні: {str(e)}"
    
    def remove_all_threats(self, threats: List[MinerThreat], auto_confirm: bool = False) -> dict:
        """
        Видаляє всі загрози зі списку
        Повертає статистику видалення
        """
        self.removed_count = 0
        self.failed_count = 0
        self.removed_items = []
        self.failed_items = []
        
        if not threats:
            return {
                'removed': 0,
                'failed': 0,
                'removed_items': [],
                'failed_items': []
            }
        
        print(f"\n[*] Початок видалення {len(threats)} загроз...")
        
        for threat in threats:
            if not auto_confirm:
                print(f"\n[?] Видалити: {threat.name} ({threat.threat_type})? [y/n]: ", end='')
                try:
                    response = input().strip().lower()
                    if response != 'y':
                        print(f"  [-] Пропущено: {threat.name}")
                        continue
                except KeyboardInterrupt:
                    print("\n[!] Операцію перервано користувачем")
                    break
            
            success, message = self.remove_threat(threat)
            
            if success:
                self.removed_count += 1
                self.removed_items.append({
                    'name': threat.name,
                    'type': threat.threat_type,
                    'path': threat.path
                })
                print(f"  [+] Видалено: {threat.name} - {message}")
            else:
                self.failed_count += 1
                self.failed_items.append({
                    'name': threat.name,
                    'type': threat.threat_type,
                    'path': threat.path,
                    'error': message
                })
                print(f"  [-] Помилка: {threat.name} - {message}")
        
        print(f"\n[+] Видалення завершено:")
        print(f"    Успішно видалено: {self.removed_count}")
        print(f"    Помилок: {self.failed_count}")
        
        return {
            'removed': self.removed_count,
            'failed': self.failed_count,
            'removed_items': self.removed_items,
            'failed_items': self.failed_items
        }
    
    def _remove_process(self, threat: MinerThreat) -> Tuple[bool, str]:
        """Видаляє процес майнера"""
        if not threat.pid:
            return False, "PID не вказано"
        
        try:
            process = psutil.Process(threat.pid)
            
            # Спочатку завершуємо дочірні процеси
            try:
                children = process.children(recursive=True)
                for child in children:
                    child.terminate()
            except:
                pass
            
            # Завершуємо основний процес
            process.terminate()
            
            # Чекаємо завершення процесу
            try:
                process.wait(timeout=5)
            except psutil.TimeoutExpired:
                # Якщо процес не завершився, примусово завершуємо
                process.kill()
                process.wait(timeout=5)
            
            return True, f"Процес завершено (PID: {threat.pid})"
        
        except psutil.NoSuchProcess:
            return True, "Процес вже не існує"
        except psutil.AccessDenied:
            return False, "Немає прав доступу для завершення процесу (запустіть як адміністратор)"
        except Exception as e:
            return False, f"Помилка: {str(e)}"
    
    def _remove_file(self, threat: MinerThreat) -> Tuple[bool, str]:
        """Видаляє файл майнера"""
        if not threat.path or not os.path.exists(threat.path):
            return False, "Файл не знайдено"
        
        try:
            # Перевіряємо чи файл не використовується процесом
            for proc in psutil.process_iter(['pid', 'exe', 'open_files']):
                try:
                    if proc.info.get('exe') == threat.path:
                        # Спочатку завершуємо процес
                        proc.terminate()
                        proc.wait(timeout=5)
                except:
                    continue
            
            # Видаляємо файл
            if os.path.isfile(threat.path):
                os.remove(threat.path)
                return True, f"Файл видалено: {threat.path}"
            elif os.path.isdir(threat.path):
                shutil.rmtree(threat.path)
                return True, f"Папка видалено: {threat.path}"
            else:
                return False, "Невідомий тип файлу"
        
        except PermissionError:
            return False, "Немає прав доступу для видалення файлу (запустіть як адміністратор)"
        except Exception as e:
            return False, f"Помилка: {str(e)}"
    
    def _remove_autostart(self, threat: MinerThreat) -> Tuple[bool, str]:
        """Видаляє запис автозавантаження"""
        if platform.system() != 'Windows':
            return False, "Автозавантаження підтримується тільки на Windows"
        
        # Видалення з реєстру
        registry_paths = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ]
        
        for hkey, subkey in registry_paths:
            try:
                key = winreg.OpenKey(hkey, subkey, 0, winreg.KEY_SET_VALUE)
                try:
                    winreg.DeleteValue(key, threat.name)
                    winreg.CloseKey(key)
                    return True, f"Запис видалено з реєстру: {threat.name}"
                except FileNotFoundError:
                    winreg.CloseKey(key)
                    continue
                except PermissionError:
                    winreg.CloseKey(key)
                    return False, "Немає прав доступу до реєстру (запустіть як адміністратор)"
            except Exception:
                continue
        
        # Видалення файлу з папки автозавантаження
        if threat.path and os.path.exists(threat.path):
            try:
                os.remove(threat.path)
                return True, f"Файл автозавантаження видалено: {threat.path}"
            except PermissionError:
                return False, "Немає прав доступу для видалення файлу (запустіть як адміністратор)"
            except Exception as e:
                return False, f"Помилка: {str(e)}"
        
        return False, "Запис автозавантаження не знайдено"
    
    def _remove_network_connection(self, threat: MinerThreat) -> Tuple[bool, str]:
        """Закриває мережеве з'єднання майнера"""
        if not threat.pid:
            return False, "PID не вказано"
        
        try:
            process = psutil.Process(threat.pid)
            # Завершуємо процес, що використовує підозріле з'єднання
            process.terminate()
            process.wait(timeout=5)
            return True, f"Процес з підозрілим з'єднанням завершено (PID: {threat.pid})"
        except psutil.NoSuchProcess:
            return True, "Процес вже не існує"
        except psutil.AccessDenied:
            return False, "Немає прав доступу (запустіть як адміністратор)"
        except Exception as e:
            return False, f"Помилка: {str(e)}"

