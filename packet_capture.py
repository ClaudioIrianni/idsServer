"""
Módulo de captura de paquetes de red
"""

import queue
import threading
import logging
from typing import Optional, Any, TYPE_CHECKING

if TYPE_CHECKING:
    from scapy.all import Packet

try:
    from scapy.all import sniff, Packet, conf
    import platform
    # En Windows, configurar para usar L3socket si hay problemas con WinPcap/Npcap
    if platform.system() == 'Windows':
        try:
            # Intentar configurar para usar L3socket como fallback
            if not hasattr(conf, 'L3socket') or conf.L3socket is None:
                from scapy.layers.inet import IP
                # Forzar uso de L3socket
                conf.L3socket = conf.L3socket6 if hasattr(conf, 'L3socket6') else None
        except:
            pass
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    Packet = Any


class PacketCapture:
    """Captura y procesa paquetes de red"""
    
    def __init__(self, interface: str = 'eth0', filter: str = ''):
        """Inicializa el capturador de paquetes"""
        if not SCAPY_AVAILABLE:
            raise ImportError(
                "scapy no está instalado. Instálelo con: pip install scapy"
            )
        
        self.interface = interface
        self.filter = filter
        self.packet_queue = queue.Queue(maxsize=1000)
        self.capturing = False
        self.sniff_thread = None
        self.logger = logging.getLogger('IDS.PacketCapture')
    
    def _packet_handler(self, packet: Any):
        """Maneja cada paquete capturado"""
        if self.capturing:
            try:
                # Intentar agregar a la cola (no bloqueante)
                self.packet_queue.put_nowait(packet)
            except queue.Full:
                self.logger.warning("Cola de paquetes llena, descartando paquete")
    
    def _sniff_loop(self):
        """Bucle de captura de paquetes en hilo separado"""
        import platform
        
        # En Windows, usar None para que scapy elija automáticamente
        # Esto debería usar L3socket si L2 no está disponible
        iface_param = None if platform.system() == 'Windows' else (self.interface if self.interface else None)
        
        self.logger.info(f"Iniciando captura en modo: {'automático (Windows)' if platform.system() == 'Windows' else 'interfaz específica'}")
        
        try:
            # Intentar captura con los parámetros configurados
            sniff(
                iface=iface_param,
                filter=self.filter if self.filter else None,
                prn=self._packet_handler,
                stop_filter=lambda x: not self.capturing,
                store=False
            )
        except Exception as e:
            error_msg = str(e)
            self.logger.error(f"Error en captura de paquetes: {error_msg}")
            
            # Si el error menciona WinPcap/Npcap, intentar sin interfaz específica
            if 'winpcap' in error_msg.lower() or 'npcap' in error_msg.lower() or 'layer 2' in error_msg.lower():
                self.logger.warning("Intentando captura sin interfaz específica (modo L3)...")
                try:
                    sniff(
                        iface=None,
                        filter=self.filter if self.filter else None,
                        prn=self._packet_handler,
                        stop_filter=lambda x: not self.capturing,
                        store=False
                    )
                except Exception as e2:
                    self.logger.error(f"Error en captura L3: {e2}")
                    self.capturing = False
            else:
                self.capturing = False
    
    def start(self):
        """Inicia la captura de paquetes"""
        if self.capturing:
            return
        
        self.capturing = True
        self.sniff_thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self.sniff_thread.start()
        self.logger.info(f"Captura iniciada en interfaz: {self.interface}")
    
    def stop(self):
        """Detiene la captura de paquetes"""
        self.capturing = False
        if self.sniff_thread:
            self.sniff_thread.join(timeout=2)
        self.logger.info("Captura detenida")
    
    def get_packet(self) -> Optional[Any]:
        """Obtiene un paquete de la cola (no bloqueante)"""
        try:
            return self.packet_queue.get_nowait()
        except queue.Empty:
            return None
    
    def get_packet_blocking(self, timeout: float = 1.0) -> Optional[Any]:
        """Obtiene un paquete de la cola (bloqueante con timeout)"""
        try:
            return self.packet_queue.get(timeout=timeout)
        except queue.Empty:
            return None

