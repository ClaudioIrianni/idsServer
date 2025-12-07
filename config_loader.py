"""
Cargador de configuración del sistema IDS
"""

import json
import logging
from typing import Dict, Any


class ConfigLoader:
    """Carga y gestiona la configuración del sistema"""
    
    @staticmethod
    def load(config_file: str = 'config.json') -> Dict[str, Any]:
        """Carga la configuración desde archivo"""
        try:
            with open(config_file, 'r', encoding='utf-8') as f:
                config = json.load(f)
            return config
        except FileNotFoundError:
            logging.warning(f"Archivo de configuración no encontrado: {config_file}")
            config = ConfigLoader.get_default_config()
            ConfigLoader.save(config, config_file)
            return config
        except json.JSONDecodeError as e:
            logging.error(f"Error al parsear configuración: {e}")
            return ConfigLoader.get_default_config()
    
    @staticmethod
    def get_default_config() -> Dict[str, Any]:
        """Retorna la configuración por defecto"""
        return {
            "interface": "eth0",
            "packet_filter": "",
            "sensitivity": "medium",
            "rules_file": "rules.json",
            "alert_file": "alerts.log",
            "log_file": "ids.log",
            "log_level": "INFO",
            "email": {
                "enabled": False,
                "smtp_server": "smtp.gmail.com",
                "smtp_port": 587,
                "username": "",
                "password": "",
                "from": "",
                "to": []
            }
        }
    
    @staticmethod
    def save(config: Dict[str, Any], config_file: str = 'config.json'):
        """Guarda la configuración en archivo"""
        try:
            with open(config_file, 'w', encoding='utf-8') as f:
                json.dump(config, f, indent=2, ensure_ascii=False)
            logging.info(f"Configuración guardada en {config_file}")
        except Exception as e:
            logging.error(f"Error al guardar configuración: {e}")








