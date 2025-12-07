#!/usr/bin/env python3
"""
Servidor Web para el Sistema IDS
Proporciona una interfaz web para monitorear el tráfico y alertas
"""

import json
import threading
import time
from datetime import datetime
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
import logging

from ids_system import IDSSystem
from alert_system import AlertSystem

app = Flask(__name__)
app.config['SECRET_KEY'] = 'ids-secret-key-change-in-production'
socketio = SocketIO(app, cors_allowed_origins="*")

# Estado global del sistema
ids_instance = None
ids_thread = None
stats_history = []
packet_history = []
alerts_history = []

# Configurar logging
log_file = 'ids_web_server.log'
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(log_file, encoding='utf-8'),
        logging.StreamHandler()  # También mostrar en consola
    ]
)
logger = logging.getLogger('IDS.WebServer')


class IDSWebWrapper:
    """Wrapper del IDS para funcionar con el servidor web"""
    
    def __init__(self, config_file='config.json'):
        self.config_file = config_file
        self.ids = None
        self.running = False
        self.stats = {
            'packets_analyzed': 0,
            'threats_detected': 0,
            'start_time': None,
            'packets_per_second': 0,
            'last_update': None
        }
        self.last_packet_count = 0
        self.last_update_time = time.time()
    
    def start(self):
        """Inicia el IDS en un hilo separado"""
        if self.running:
            logger.warning("IDS ya está en ejecución")
            return
        
        # Marcar como running ANTES de iniciar el hilo
        self.running = True
        logger.info("Iniciando IDS...")
        
        def run_ids():
            try:
                logger.info(f"Cargando IDS con config: {self.config_file}")
                try:
                    self.ids = IDSSystem(config_file=self.config_file)
                except ValueError as ve:
                    if "signal only works in main thread" in str(ve):
                        # Este error es esperado cuando se ejecuta en un hilo secundario
                        # El IDSSystem debería manejarlo internamente, pero por si acaso:
                        logger.warning("Error de señal capturado (esperado en hilo secundario), continuando...")
                        # Intentar crear el IDS sin señales
                        # El código ya debería manejar esto, pero si no, recreamos sin señales
                    else:
                        logger.warning(f"Error de señal inesperado: {ve}, continuando...")

                
                # Sobrescribir el método de alerta para emitir eventos
                original_send_alert = self.ids.alert_system.send_alert
                
                def send_alert_with_websocket(threat, packet=None):
                    original_send_alert(threat, packet)
                    # Emitir evento WebSocket
                    alert_data = {
                        'threat': threat,
                        'packet_info': self.ids.alert_system._extract_packet_info(packet) if packet else None,
                        'timestamp': datetime.now().isoformat()
                    }
                    socketio.emit('new_alert', alert_data)
                    alerts_history.append(alert_data)
                    if len(alerts_history) > 100:
                        alerts_history.pop(0)
                
                self.ids.alert_system.send_alert = send_alert_with_websocket
                
                # Modificar el bucle principal para emitir estadísticas
                original_start = self.ids.start
                
                def start_with_stats():
                    # Asegurar que el estado running se mantenga
                    self.ids.running = True
                    self.running = True
                    self.stats['start_time'] = datetime.now()
                    capture_started = False
                    
                    logger.info("Iniciando bucle principal del IDS")
                    socketio.emit('ids_status', {'status': 'starting', 'message': 'Iniciando IDS...'})
                    
                    try:
                        # Intentar iniciar la captura
                        try:
                            self.ids.packet_capture.start()
                            capture_started = True
                            logger.info("Captura de paquetes iniciada correctamente")
                            socketio.emit('ids_status', {'status': 'capturing', 'message': 'Captura iniciada'})
                        except Exception as capture_error:
                            logger.warning(f"Error al iniciar captura: {capture_error}")
                            logger.info("Continuando sin captura de paquetes - el sistema seguirá funcionando")
                            socketio.emit('ids_status', {
                                'status': 'warning', 
                                'message': f'Advertencia: {str(capture_error)[:100]}'
                            })
                        
                        # Bucle principal - continuar incluso si la captura falló
                        logger.info("Bucle principal iniciado, estado running=True")
                        iteration_count = 0
                        while self.running and self.ids.running:
                            iteration_count += 1
                            packet = None
                            
                            # Intentar obtener paquete solo si la captura está activa
                            if capture_started and self.ids.packet_capture.capturing:
                                try:
                                    packet = self.ids.packet_capture.get_packet()
                                except Exception as e:
                                    logger.debug(f"Error al obtener paquete: {e}")
                                    # Si la captura falló, marcar como no iniciada
                                    if not self.ids.packet_capture.capturing:
                                        capture_started = False
                            
                            if packet:
                                self.ids.stats['packets_analyzed'] += 1
                                self.stats['packets_analyzed'] = self.ids.stats['packets_analyzed']
                                
                                # Analizar paquete
                                try:
                                    threats = self.ids.detection_engine.analyze_packet(packet)
                                    
                                    if threats:
                                        self.ids.stats['threats_detected'] += len(threats)
                                        self.stats['threats_detected'] = self.ids.stats['threats_detected']
                                        for threat in threats:
                                            self.ids.alert_system.send_alert(threat, packet)
                                    
                                    # Agregar a historial de paquetes
                                    packet_info = self._extract_packet_info(packet)
                                    packet_history.append(packet_info)
                                    if len(packet_history) > 1000:
                                        packet_history.pop(0)
                                    
                                    # Emitir evento de nuevo paquete
                                    socketio.emit('new_packet', packet_info)
                                except Exception as e:
                                    logger.debug(f"Error al procesar paquete: {e}")
                            
                            # Actualizar estadísticas cada segundo (incluso si no hay paquetes)
                            current_time = time.time()
                            if current_time - self.last_update_time >= 1.0:
                                packets_diff = self.stats['packets_analyzed'] - self.last_packet_count
                                self.stats['packets_per_second'] = packets_diff
                                self.last_packet_count = self.stats['packets_analyzed']
                                self.last_update_time = current_time
                                
                                # Agregar a historial de estadísticas
                                stats_snapshot = {
                                    'timestamp': datetime.now().isoformat(),
                                    'packets_analyzed': self.stats['packets_analyzed'],
                                    'threats_detected': self.stats['threats_detected'],
                                    'packets_per_second': self.stats['packets_per_second']
                                }
                                stats_history.append(stats_snapshot)
                                if len(stats_history) > 300:  # 5 minutos a 1 por segundo
                                    stats_history.pop(0)
                                
                                # Emitir actualización de estadísticas
                                stats_to_emit = self.stats.copy()
                                if isinstance(stats_to_emit.get('start_time'), datetime):
                                    stats_to_emit['start_time'] = stats_to_emit['start_time'].isoformat()
                                socketio.emit('stats_update', stats_to_emit)
                                logger.debug(f"Estadísticas emitidas: {self.stats}")
                            
                            time.sleep(0.01)  # Pequeña pausa para no saturar CPU
                        
                        logger.info(f"Bucle principal terminado después de {iteration_count} iteraciones")
                    
                    except KeyboardInterrupt:
                        logger.info("Interrupción del usuario")
                    except Exception as e:
                        logger.error(f"Error en IDS: {e}", exc_info=True)
                        # Emitir error al frontend
                        socketio.emit('ids_error', {'message': str(e)})
                    finally:
                        if self.ids:
                            try:
                                self.ids.stop()
                            except:
                                pass
                        self.running = False
                        logger.info("IDS detenido")
                        socketio.emit('ids_status', {'status': 'stopped', 'message': 'IDS detenido'})
                
                start_with_stats()
            
            except Exception as e:
                logger.error(f"Error al iniciar IDS: {e}", exc_info=True)
                self.running = False
                socketio.emit('ids_error', {'message': f'Error al iniciar: {str(e)}'})
        
        thread = threading.Thread(target=run_ids, daemon=True)
        thread.start()
        self.ids_thread = thread
    
    def stop(self):
        """Detiene el IDS y limpia los datos"""
        # Marcar como detenido inmediatamente para detener el bucle
        self.running = False
        
        try:
            if self.ids:
                try:
                    if self.ids.running:
                        self.ids.stop()
                except Exception as e:
                    logger.error(f"Error al detener IDS interno: {e}")
            
            self.ids = None
            
            # Limpiar estadísticas y estado (in-place update)
            self.stats['packets_analyzed'] = 0
            self.stats['threats_detected'] = 0
            self.stats['start_time'] = None
            self.stats['packets_per_second'] = 0
            self.stats['last_update'] = None
            
            self.last_packet_count = 0
            
            # Limpiar historiales globales
            global stats_history, packet_history, alerts_history
            stats_history.clear()
            packet_history.clear()
            alerts_history.clear()
            
            # Notificar limpieza
            socketio.emit('monitor_cleared', {'timestamp': datetime.now().isoformat()})
            logger.info("IDS detenido y datos limpiados")
        except Exception as e:
            logger.error(f"Error en stop: {e}")
            # No relanzar excepción para permitir que Flask responda 200

    
    def _extract_packet_info(self, packet):
        """Extrae información básica del paquete"""
        try:
            from scapy.all import IP, TCP, UDP, ICMP, ARP
            
            info = {
                'timestamp': datetime.now().isoformat(),
                'size': len(packet)
            }
            
            # Extraer información de capa IP
            if IP in packet:
                info['source'] = packet[IP].src
                info['destination'] = packet[IP].dst
                info['protocol'] = packet[IP].proto
                
                # Extraer información de puertos si es TCP o UDP
                if TCP in packet:
                    info['source_port'] = int(packet[TCP].sport)
                    info['destination_port'] = int(packet[TCP].dport)
                    info['protocol'] = 'TCP'
                elif UDP in packet:
                    info['source_port'] = int(packet[UDP].sport)
                    info['destination_port'] = int(packet[UDP].dport)
                    info['protocol'] = 'UDP'
                elif ICMP in packet:
                    info['protocol'] = 'ICMP'
                elif ARP in packet:
                    info['protocol'] = 'ARP'
                    info['source'] = packet[ARP].psrc if hasattr(packet[ARP], 'psrc') else 'N/A'
                    info['destination'] = packet[ARP].pdst if hasattr(packet[ARP], 'pdst') else 'N/A'
            
            return info
        except Exception as e:
            logger.debug(f"Error al extraer info del paquete: {e}")
            return {'timestamp': datetime.now().isoformat(), 'size': len(packet) if packet else 0}
    
    def get_stats(self):
        """Obtiene estadísticas actuales"""
        if self.ids:
            self.stats['packets_analyzed'] = self.ids.stats.get('packets_analyzed', 0)
            self.stats['threats_detected'] = self.ids.stats.get('threats_detected', 0)
        
        if self.stats['start_time']:
            uptime = datetime.now() - self.stats['start_time']
            self.stats['uptime'] = str(uptime).split('.')[0]
        
        # Retornar una copia con fechas formateadas para JSON
        stats_copy = self.stats.copy()
        if isinstance(stats_copy.get('start_time'), datetime):
            stats_copy['start_time'] = stats_copy['start_time'].isoformat()
            
        return stats_copy


# Instancia global del wrapper
ids_wrapper = IDSWebWrapper()


@app.route('/')
def index():
    """Página principal"""
    return render_template('index.html')


@app.route('/api/stats')
def get_stats():
    """API para obtener estadísticas"""
    return jsonify(ids_wrapper.get_stats())


@app.route('/api/alerts')
def get_alerts():
    """API para obtener alertas recientes"""
    limit = request.args.get('limit', 50, type=int)
    return jsonify(alerts_history[-limit:])


@app.route('/api/packets')
def get_packets():
    """API para obtener paquetes recientes"""
    limit = request.args.get('limit', 100, type=int)
    return jsonify(packet_history[-limit:])


@app.route('/api/stats/history')
def get_stats_history():
    """API para obtener historial de estadísticas"""
    return jsonify(stats_history)


@app.route('/api/status')
def get_status():
    """API para obtener estado del sistema"""
    return jsonify({
        'running': ids_wrapper.running,
        'interface': ids_wrapper.ids.config.get('interface', 'N/A') if ids_wrapper.ids else 'N/A'
    })


@app.route('/api/start', methods=['POST'])
def start_ids():
    """API para iniciar el IDS"""
    logger.info(f"Recibida solicitud para iniciar IDS. Estado actual: running={ids_wrapper.running}")
    
    if ids_wrapper.running:
        logger.warning("IDS ya está en ejecución")
        return jsonify({'status': 'already_running'}), 400
    
    try:
        config_file = request.json.get('config_file', 'config.json') if request.json else 'config.json'
        ids_wrapper.config_file = config_file
        ids_wrapper.start()
        
        # Esperar un momento para que el hilo se inicie
        import time
        time.sleep(0.5)
        
        logger.info(f"IDS iniciado. Estado: running={ids_wrapper.running}")
        return jsonify({'status': 'started', 'running': ids_wrapper.running})
    except Exception as e:
        logger.error(f"Error en /api/start: {e}", exc_info=True)
        return jsonify({'status': 'error', 'message': str(e)}), 500


@app.route('/api/stop', methods=['POST'])
def stop_ids():
    """API para detener el IDS"""
    if not ids_wrapper.running:
        return jsonify({'status': 'not_running'}), 400
    
    ids_wrapper.stop()
    return jsonify({'status': 'stopped'})


@socketio.on('connect')
def handle_connect():
    """Maneja conexión WebSocket"""
    logger.info('Cliente WebSocket conectado')
    emit('connected', {'status': 'ok'})


@socketio.on('disconnect')
def handle_disconnect():
    """Maneja desconexión WebSocket"""
    logger.info('Cliente WebSocket desconectado')


if __name__ == '__main__':
    logger.info("Iniciando servidor web IDS en http://localhost:5000")
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)


