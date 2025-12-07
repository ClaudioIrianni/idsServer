"""
Motor de detección de intrusiones basado en reglas
"""

import json
import logging
from typing import List, Dict, Optional, Any, TYPE_CHECKING
from datetime import datetime
import re

if TYPE_CHECKING:
    from scapy.all import Packet

try:
    from scapy.all import Packet, IP, TCP, UDP, ICMP, ARP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    Packet = Any


class DetectionEngine:
    """Motor de detección de amenazas"""
    
    def __init__(self, rules_file: str = 'rules.json', sensitivity: str = 'medium'):
        """Inicializa el motor de detección"""
        self.rules_file = rules_file
        self.sensitivity = sensitivity  # low, medium, high
        self.rules = []
        self.logger = logging.getLogger('IDS.DetectionEngine')
        
        self._load_rules()
    
    def _load_rules(self):
        """Carga las reglas de detección desde archivo"""
        try:
            with open(self.rules_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.rules = data.get('rules', [])
            
            # Filtrar reglas por sensibilidad
            self.rules = [
                r for r in self.rules 
                if r.get('sensitivity', 'medium') in self._get_sensitivity_levels()
            ]
            
            self.logger.info(f"Cargadas {len(self.rules)} reglas de detección")
        except FileNotFoundError:
            self.logger.warning(f"Archivo de reglas no encontrado: {self.rules_file}")
            self.rules = self._get_default_rules()
            self._save_default_rules()
        except json.JSONDecodeError as e:
            self.logger.error(f"Error al parsear reglas: {e}")
            self.rules = self._get_default_rules()
    
    def _get_sensitivity_levels(self) -> List[str]:
        """Obtiene los niveles de sensibilidad a incluir"""
        levels = ['low']
        if self.sensitivity in ['medium', 'high']:
            levels.append('medium')
        if self.sensitivity == 'high':
            levels.append('high')
        return levels
    
    def _get_default_rules(self) -> List[Dict]:
        """Reglas por defecto del sistema"""
        return [
            {
                "id": "port_scan",
                "name": "Detección de Port Scan",
                "type": "port_scan",
                "sensitivity": "medium",
                "enabled": True,
                "conditions": {
                    "protocol": "TCP",
                    "flags": ["SYN"],
                    "threshold": 10
                },
                "description": "Múltiples intentos de conexión SYN desde la misma IP"
            },
            {
                "id": "syn_flood",
                "name": "Ataque SYN Flood",
                "type": "syn_flood",
                "sensitivity": "high",
                "enabled": True,
                "conditions": {
                    "protocol": "TCP",
                    "flags": ["SYN"],
                    "threshold": 50,
                    "time_window": 5
                },
                "description": "Ataque de denegación de servicio SYN Flood"
            },
            {
                "id": "suspicious_port",
                "name": "Puerto Sospechoso",
                "type": "suspicious_port",
                "sensitivity": "medium",
                "enabled": True,
                "conditions": {
                    "suspicious_ports": [4444, 31337, 12345, 54321]
                },
                "description": "Tráfico hacia puertos comúnmente usados por malware"
            },
            {
                "id": "icmp_flood",
                "name": "Ataque ICMP Flood",
                "type": "icmp_flood",
                "sensitivity": "high",
                "enabled": True,
                "conditions": {
                    "protocol": "ICMP",
                    "threshold": 100,
                    "time_window": 5
                },
                "description": "Ataque de inundación ICMP"
            },
            {
                "id": "arp_spoofing",
                "name": "ARP Spoofing",
                "type": "arp_spoofing",
                "sensitivity": "high",
                "enabled": True,
                "conditions": {
                    "protocol": "ARP"
                },
                "description": "Posible intento de ARP spoofing detectado"
            },
            {
                "id": "large_packet",
                "name": "Paquete Anormalmente Grande",
                "type": "large_packet",
                "sensitivity": "low",
                "enabled": True,
                "conditions": {
                    "min_size": 1500
                },
                "description": "Paquete excepcionalmente grande detectado"
            }
        ]
    
    def _save_default_rules(self):
        """Guarda las reglas por defecto en un archivo"""
        try:
            with open(self.rules_file, 'w', encoding='utf-8') as f:
                json.dump({'rules': self.rules}, f, indent=2, ensure_ascii=False)
            self.logger.info(f"Reglas por defecto guardadas en {self.rules_file}")
        except Exception as e:
            self.logger.error(f"Error al guardar reglas: {e}")
    
    def analyze_packet(self, packet: Any) -> List[Dict]:
        """Analiza un paquete y retorna amenazas detectadas"""
        if not SCAPY_AVAILABLE:
            return []
        
        threats = []
        
        for rule in self.rules:
            if not rule.get('enabled', True):
                continue
            
            threat = self._check_rule(packet, rule)
            if threat:
                threats.append(threat)
        
        return threats
    
    def _check_rule(self, packet: Any, rule: Dict) -> Optional[Dict]:
        """Verifica si un paquete coincide con una regla"""
        rule_type = rule.get('type', '')
        conditions = rule.get('conditions', {})
        
        try:
            # Port Scan Detection
            if rule_type == 'port_scan':
                return self._detect_port_scan(packet, conditions, rule)
            
            # SYN Flood Detection
            elif rule_type == 'syn_flood':
                return self._detect_syn_flood(packet, conditions, rule)
            
            # Suspicious Port Detection
            elif rule_type == 'suspicious_port':
                return self._detect_suspicious_port(packet, conditions, rule)
            
            # ICMP Flood Detection
            elif rule_type == 'icmp_flood':
                return self._detect_icmp_flood(packet, conditions, rule)
            
            # ARP Spoofing Detection
            elif rule_type == 'arp_spoofing':
                return self._detect_arp_spoofing(packet, conditions, rule)
            
            # Large Packet Detection
            elif rule_type == 'large_packet':
                return self._detect_large_packet(packet, conditions, rule)
        
        except Exception as e:
            self.logger.debug(f"Error al verificar regla {rule.get('id')}: {e}")
        
        return None
    
    def _detect_port_scan(self, packet: Any, conditions: Dict, rule: Dict) -> Optional[Dict]:
        """Detecta escaneo de puertos"""
        if IP in packet and TCP in packet:
            if packet[TCP].flags == 2:  # SYN flag
                return {
                    'rule_id': rule.get('id'),
                    'type': rule.get('type'),
                    'severity': 'medium',
                    'description': rule.get('description', ''),
                    'timestamp': datetime.now().isoformat(),
                    'source_ip': packet[IP].src,
                    'dest_ip': packet[IP].dst,
                    'source_port': packet[TCP].sport,
                    'dest_port': packet[TCP].dport
                }
        return None
    
    def _detect_syn_flood(self, packet: Any, conditions: Dict, rule: Dict) -> Optional[Dict]:
        """Detecta ataque SYN Flood"""
        if IP in packet and TCP in packet:
            if packet[TCP].flags == 2:  # SYN flag
                return {
                    'rule_id': rule.get('id'),
                    'type': rule.get('type'),
                    'severity': 'high',
                    'description': rule.get('description', ''),
                    'timestamp': datetime.now().isoformat(),
                    'source_ip': packet[IP].src,
                    'dest_ip': packet[IP].dst
                }
        return None
    
    def _detect_suspicious_port(self, packet: Any, conditions: Dict, rule: Dict) -> Optional[Dict]:
        """Detecta tráfico hacia puertos sospechosos"""
        suspicious_ports = conditions.get('suspicious_ports', [])
        
        if IP in packet:
            dest_port = None
            if TCP in packet:
                dest_port = packet[TCP].dport
            elif UDP in packet:
                dest_port = packet[UDP].dport
            
            if dest_port and dest_port in suspicious_ports:
                return {
                    'rule_id': rule.get('id'),
                    'type': rule.get('type'),
                    'severity': 'medium',
                    'description': rule.get('description', ''),
                    'timestamp': datetime.now().isoformat(),
                    'source_ip': packet[IP].src,
                    'dest_ip': packet[IP].dst,
                    'suspicious_port': dest_port
                }
        return None
    
    def _detect_icmp_flood(self, packet: Any, conditions: Dict, rule: Dict) -> Optional[Dict]:
        """Detecta ataque ICMP Flood"""
        if IP in packet and ICMP in packet:
            return {
                'rule_id': rule.get('id'),
                'type': rule.get('type'),
                'severity': 'high',
                'description': rule.get('description', ''),
                'timestamp': datetime.now().isoformat(),
                'source_ip': packet[IP].src,
                'dest_ip': packet[IP].dst
            }
        return None
    
    def _detect_arp_spoofing(self, packet: Any, conditions: Dict, rule: Dict) -> Optional[Dict]:
        """Detecta posible ARP spoofing"""
        if ARP in packet:
            return {
                'rule_id': rule.get('id'),
                'type': rule.get('type'),
                'severity': 'high',
                'description': rule.get('description', ''),
                'timestamp': datetime.now().isoformat(),
                'source_mac': packet[ARP].hwsrc if hasattr(packet[ARP], 'hwsrc') else 'N/A',
                'source_ip': packet[ARP].psrc if hasattr(packet[ARP], 'psrc') else 'N/A'
            }
        return None
    
    def _detect_large_packet(self, packet: Any, conditions: Dict, rule: Dict) -> Optional[Dict]:
        """Detecta paquetes anormalmente grandes"""
        min_size = conditions.get('min_size', 1500)
        
        if IP in packet:
            packet_size = len(packet)
            if packet_size > min_size:
                return {
                    'rule_id': rule.get('id'),
                    'type': rule.get('type'),
                    'severity': 'low',
                    'description': rule.get('description', ''),
                    'timestamp': datetime.now().isoformat(),
                    'source_ip': packet[IP].src,
                    'dest_ip': packet[IP].dst,
                    'packet_size': packet_size
                }
        return None

