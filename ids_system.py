#!/usr/bin/env python3
"""
Sistema IDS (Intrusion Detection System)
Sistema de detección de intrusiones basado en reglas
"""

import argparse
import signal
import sys
import time
import threading
from datetime import datetime
from typing import Dict, List, Optional
import json
import logging

from packet_capture import PacketCapture
from detection_engine import DetectionEngine
from alert_system import AlertSystem
from config_loader import ConfigLoader


class IDSSystem:
    """Sistema principal de detección de intrusiones"""
    
    def __init__(self, config_file: str = "config.json"):
        """Inicializa el sistema IDS"""
        self.config = ConfigLoader.load(config_file)
        self.running = False
        
        # Configurar logging
        self._setup_logging()
        
        # Detectar interfaz automáticamente si no está especificada o no existe
        interface = self.config.get('interface', 'eth0')
        if interface == 'eth0' or not interface:
            # Intentar detectar interfaz automáticamente
            try:
                from scapy.all import get_if_list, get_working_ifaces
                ifaces = get_working_ifaces()
                if ifaces:
                    interface = ifaces[0].name
                    self.logger.info(f"Interfaz detectada automáticamente: {interface}")
                elif get_if_list():
                    interface = get_if_list()[0]
                    self.logger.info(f"Usando primera interfaz disponible: {interface}")
            except Exception as e:
                self.logger.warning(f"No se pudo detectar interfaz automáticamente: {e}")
        
        # Inicializar componentes
        self.packet_capture = PacketCapture(
            interface=interface,
            filter=self.config.get('packet_filter', '')
        )
        
        self.detection_engine = DetectionEngine(
            rules_file=self.config.get('rules_file', 'rules.json'),
            sensitivity=self.config.get('sensitivity', 'medium')
        )
        
        self.alert_system = AlertSystem(
            alert_file=self.config.get('alert_file', 'alerts.log'),
            email_config=self.config.get('email', {})
        )
        
        # Estadísticas
        self.stats = {
            'packets_analyzed': 0,
            'threats_detected': 0,
            'start_time': None
        }
        
        # Registrar manejador de señales para cierre limpio (solo en el hilo principal)
        # IMPORTANTE: Las señales solo funcionan en el hilo principal de Python
        # Cuando se ejecuta en un hilo secundario (como desde Flask), simplemente no registramos señales
        # Esto es seguro porque el IDS se puede detener de otras formas
        _should_register_signals = False
        try:
            # Verificar si estamos en el hilo principal
            current_thread = threading.current_thread()
            main_thread = threading.main_thread()
            _should_register_signals = (current_thread is main_thread)
        except:
            _should_register_signals = False
        
        # Solo intentar registrar señales si estamos en el hilo principal
        if _should_register_signals:
            try:
                signal.signal(signal.SIGINT, self._signal_handler)
                signal.signal(signal.SIGTERM, self._signal_handler)
            except (ValueError, RuntimeError, AttributeError, OSError, TypeError):
                # Cualquier error al registrar señales se ignora silenciosamente
                pass
        # Si no estamos en el hilo principal, simplemente no registramos señales (esto es normal)
    
    def _setup_logging(self):
        """Configura el sistema de logging"""
        log_level = self.config.get('log_level', 'INFO')
        log_file = self.config.get('log_file', 'ids.log')
        
        logging.basicConfig(
            level=getattr(logging, log_level),
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.logger = logging.getLogger('IDS')
    
    def _signal_handler(self, signum, frame):
        """Maneja señales de interrupción"""
        self.logger.info("Señal de interrupción recibida. Deteniendo IDS...")
        self.stop()
    
    def start(self):
        """Inicia el sistema IDS"""
        self.logger.info("=" * 60)
        self.logger.info("Iniciando Sistema IDS")
        self.logger.info("=" * 60)
        self.logger.info(f"Interfaz: {self.config.get('interface', 'eth0')}")
        self.logger.info(f"Filtro: {self.config.get('packet_filter', 'Ninguno')}")
        self.logger.info(f"Sensibilidad: {self.config.get('sensitivity', 'medium')}")
        self.logger.info("=" * 60)
        
        self.running = True
        self.stats['start_time'] = datetime.now()
        
        try:
            self.packet_capture.start()
            
            while self.running:
                packet = self.packet_capture.get_packet()
                
                if packet:
                    self.stats['packets_analyzed'] += 1
                    
                    # Analizar paquete con el motor de detección
                    threats = self.detection_engine.analyze_packet(packet)
                    
                    if threats:
                        self.stats['threats_detected'] += len(threats)
                        for threat in threats:
                            self.alert_system.send_alert(threat, packet)
                            self.logger.warning(f"AMENAZA DETECTADA: {threat['type']} - {threat['description']}")
                    
                    # Mostrar estadísticas periódicamente
                    if self.stats['packets_analyzed'] % 1000 == 0:
                        self._print_stats()
        
        except KeyboardInterrupt:
            self.logger.info("Interrupción del usuario")
        except Exception as e:
            self.logger.error(f"Error en el sistema IDS: {e}", exc_info=True)
        finally:
            self.stop()
    
    def stop(self):
        """Detiene el sistema IDS"""
        if not self.running:
            return
        
        self.running = False
        self.packet_capture.stop()
        
        self.logger.info("=" * 60)
        self.logger.info("Sistema IDS detenido")
        self._print_stats()
        self.logger.info("=" * 60)
    
    def _print_stats(self):
        """Imprime estadísticas del sistema"""
        if self.stats['start_time']:
            uptime = datetime.now() - self.stats['start_time']
            self.logger.info(
                f"Estadísticas - Paquetes analizados: {self.stats['packets_analyzed']}, "
                f"Amenazas detectadas: {self.stats['threats_detected']}, "
                f"Tiempo activo: {uptime}"
            )


def main():
    """Función principal"""
    parser = argparse.ArgumentParser(description='Sistema IDS - Detección de Intrusiones')
    parser.add_argument('-c', '--config', default='config.json',
                       help='Archivo de configuración (default: config.json)')
    parser.add_argument('-i', '--interface', help='Interfaz de red a monitorear')
    parser.add_argument('-f', '--filter', help='Filtro BPF para paquetes')
    
    args = parser.parse_args()
    
    # Crear y ejecutar IDS
    ids = IDSSystem(config_file=args.config)
    
    # Sobrescribir configuración con argumentos de línea de comandos
    if args.interface:
        ids.config['interface'] = args.interface
        ids.packet_capture.interface = args.interface
    if args.filter:
        ids.config['packet_filter'] = args.filter
        ids.packet_capture.filter = args.filter
    
    try:
        ids.start()
    except Exception as e:
        print(f"Error fatal: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()

