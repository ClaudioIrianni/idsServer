# Sistema IDS (Intrusion Detection System)

Sistema de detección de intrusiones basado en reglas que monitorea el tráfico de red en tiempo real y detecta posibles amenazas de seguridad. Incluye una moderna interfaz web para visualización y control.

## Características

- 🔍 **Monitoreo en tiempo real** del tráfico de red y estadísticas de paquetes/segundo
- 🕹️ **Dashboard Web** con gráficos dinámicos y control de estado (Start/Stop)
- 🛡️ **Detección basada en reglas** de múltiples tipos de amenazas
- 📊 **Sistema de alertas** con historial persistente y notificaciones
- 🧹 **Gestión de Sesión** con limpieza automática de datos al detener el análisis
- ⚙️ **Configuración flexible** mediante archivos JSON y sensibilidad ajustable

## Tipos de Amenazas Detectadas

1. **Port Scan** - Detección de escaneo de puertos (TCP SYN scan)
2. **SYN Flood** - Detección de ataques DoS por inundación SYN
3. **Puertos Sospechosos** - Tráfico hacia puertos comúnmente usados por malware (ej. 4444, 31337)
4. **ICMP Flood** - Ataques de inundación ICMP (Ping Flood)
5. **ARP Spoofing** - Intentos de envenenamiento ARP
6. **Paquetes Anormales** - Paquetes de tamaño inusual

## Requisitos

- Python 3.11+
- Scapy (captura de paquetes)
- Flask + Flask-SocketIO (servidor web y websockets)
- Permisos de administrador (para captura de tráfico en modo promiscuo)

## Instalación

1. Clonar el repositorio
2. Instalar dependencias:
```bash
pip install -r requirements.txt
```
3. (Linux) Instalar librerías de sistema si es necesario (`libpcap-dev`).

## Uso

### A. Interfaz Web (Recomendado)

La forma principal de usar el IDS es a través de su servidor web, que incluye un dashboard visual.

1. Iniciar el servidor:
```bash
python ids_web_server.py
```
2. Abrir navegador en: [http://localhost:5000](http://localhost:5000)
3. Presionar **"Iniciar Monitor"** para comenzar la captura.
4. Presionar **"Detener"** para finalizar y limpiar los datos de la sesión actual.

### B. Modo CLI (Consola)

Para ejecutar el IDS sin interfaz gráfica:

```bash
python ids_system.py
```

Opciones:
- `-i <interfaz>`: Especificar interfaz (ej: eth0, wlan0)
- `-c <config>`: Archivo de configuración personalizado

## Estructura del Proyecto

```
.
├── ids_web_server.py      # Servidor Web (Flask) y API
├── ids_system.py          # Núcleo del IDS (Controlador principal)
├── detection_engine.py    # Lógica de detección de amenazas
├── packet_capture.py      # Captura de tráfico con Scapy
├── alert_system.py        # Gestión de alertas y notificaciones
├── config_loader.py       # Carga de configuración
├── templates/
│   └── index.html         # Dashboard Frontend
├── config.json            # Configuración local (ignorado en git)
├── config.example.json    # Plantilla de configuración
├── rules.json             # Reglas de detección
└── requirements.txt       # Dependencias
```

## Configuración

Crea un archivo `config.json` basado en `config.example.json`. Puedes ajustar:
- **sensitivity**: `low`, `medium`, `high` (afecta qué reglas se activan)
- **rules_file**: Archivo de definiciones de reglas
- **email**: Configuración SMTP para alertas por correo (opcional)

## Notas de Desarrollo

- El servidor web usa `Flask-SocketIO` para enviar actualizaciones de tráfico en tiempo real al frontend.
- La captura de paquetes se ejecuta en un hilo separado para no bloquear la interfaz.
- **Importante**: Al desplegar en producción, cambiar la `SECRET_KEY` en `ids_web_server.py` y usar un servidor WSGI real (Gunicorn/uWSGI).

## Licencia

Código abierto para fines educativos y de investigación.
