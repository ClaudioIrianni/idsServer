"""
Sistema de alertas y notificaciones
"""

import json
import logging
from typing import Dict, Optional
from datetime import datetime
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


class AlertSystem:
    """Sistema de gestión de alertas"""
    
    def __init__(self, alert_file: str = 'alerts.log', email_config: Optional[Dict] = None):
        """Inicializa el sistema de alertas"""
        self.alert_file = alert_file
        self.email_config = email_config or {}
        self.logger = logging.getLogger('IDS.AlertSystem')
        self.alert_count = 0
    
    def send_alert(self, threat: Dict, packet=None):
        """Envía una alerta por amenaza detectada"""
        self.alert_count += 1
        
        # Crear mensaje de alerta
        alert = {
            'id': self.alert_count,
            'timestamp': datetime.now().isoformat(),
            'threat': threat,
            'packet_info': self._extract_packet_info(packet) if packet else None
        }
        
        # Escribir en archivo de alertas
        self._write_alert(alert)
        
        # Enviar por email si está configurado
        if self.email_config.get('enabled', False):
            self._send_email_alert(alert)
        
        # Log de alerta
        severity = threat.get('severity', 'unknown')
        self.logger.warning(
            f"ALERTA [{severity.upper()}] - {threat.get('type', 'unknown')}: "
            f"{threat.get('description', '')}"
        )
    
    def _extract_packet_info(self, packet) -> Optional[Dict]:
        """Extrae información relevante del paquete"""
        if not packet:
            return None
        
        try:
            info = {}
            
            # Información de capa IP
            if hasattr(packet, 'src') and hasattr(packet, 'dst'):
                info['source'] = packet.src
                info['destination'] = packet.dst
            
            # Información de capa TCP/UDP
            if hasattr(packet, 'sport') and hasattr(packet, 'dport'):
                info['source_port'] = packet.sport
                info['destination_port'] = packet.dport
            
            # Tamaño del paquete
            info['size'] = len(packet)
            
            return info
        
        except Exception as e:
            self.logger.debug(f"Error al extraer información del paquete: {e}")
            return None
    
    def _write_alert(self, alert: Dict):
        """Escribe la alerta en el archivo de log"""
        try:
            with open(self.alert_file, 'a', encoding='utf-8') as f:
                f.write(json.dumps(alert, ensure_ascii=False) + '\n')
        except Exception as e:
            self.logger.error(f"Error al escribir alerta: {e}")
    
    def _send_email_alert(self, alert: Dict):
        """Envía alerta por correo electrónico"""
        if not self.email_config.get('enabled'):
            return
        
        try:
            threat = alert['threat']
            
            # Crear mensaje
            msg = MIMEMultipart()
            msg['From'] = self.email_config.get('from')
            msg['To'] = ', '.join(self.email_config.get('to', []))
            msg['Subject'] = f"IDS Alert: {threat.get('type', 'Unknown Threat')}"
            
            # Cuerpo del mensaje
            body = f"""
Sistema IDS - Alerta de Seguridad

Tipo de Amenaza: {threat.get('type', 'Desconocido')}
Severidad: {threat.get('severity', 'Desconocida')}
Descripción: {threat.get('description', 'N/A')}
Timestamp: {alert['timestamp']}

Información del Paquete:
{json.dumps(alert.get('packet_info', {}), indent=2, ensure_ascii=False)}

Detalles de la Amenaza:
{json.dumps(threat, indent=2, ensure_ascii=False)}
"""
            
            msg.attach(MIMEText(body, 'plain', 'utf-8'))
            
            # Enviar email
            smtp_server = self.email_config.get('smtp_server', 'smtp.gmail.com')
            smtp_port = self.email_config.get('smtp_port', 587)
            username = self.email_config.get('username')
            password = self.email_config.get('password')
            
            with smtplib.SMTP(smtp_server, smtp_port) as server:
                server.starttls()
                server.login(username, password)
                server.send_message(msg)
            
            self.logger.info("Alerta enviada por correo electrónico")
        
        except Exception as e:
            self.logger.error(f"Error al enviar alerta por email: {e}")
    
    def get_recent_alerts(self, limit: int = 10) -> list:
        """Obtiene las alertas recientes"""
        alerts = []
        try:
            with open(self.alert_file, 'r', encoding='utf-8') as f:
                lines = f.readlines()
                for line in lines[-limit:]:
                    try:
                        alerts.append(json.loads(line.strip()))
                    except json.JSONDecodeError:
                        continue
        except FileNotFoundError:
            pass
        
        return alerts








