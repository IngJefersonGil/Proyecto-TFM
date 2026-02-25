# IoT Botnet Security Framework
**Samsung IoT Device Protection System**

Un framework académico avanzado de seguridad diseñado para la monitorización de dispositivos de Internet de las Cosas (IoT), con un gran enfoque en la detección de anomalías y comportamientos maliciosos característicos de Botnets (como DDoS, Mirai, etc.). 

El proyecto puede funcionar tanto capturando tráfico de red en vivo como utilizando un sistema simulador interno para generar tráfico de análisis automatizado.

---

## 🏛 Arquitectura y Componentes
El framework está subdividido en módulos con responsabilidades claras para facilitar su mantenimiento:

- 🧠 **Framework Core (Motor Principal)**: Gestiona el ciclo de vida de la monitorización, registrando los módulos, coordinando su ejecución conjunta y evaluando los puntajes finales de riesgo a través de su `Risk Engine`.
- 📡 **Colectores (Data Collectors)**: Componentes encargados de absorber datos del dispositivo IoT en tiempo real. Un ejemplo es el `TrafficCollector`, que, usando `Scapy`, lee paquetes de red crudos en una interfaz activa.
- 🔬 **Detectores (Threat Detectors)**: Módulos heurísticos o estadísticos que leen los datos recolectados buscando patrones peligrosos; incluye detectores especializados como `AnomalyDetector` o `MiraiDetector`.
- 🤖 **Simulador Iterativo**: Un inyector de datos falso (ej: `SamsungIoTSimulator`) diseñado para probar la lógica en ambientes de prueba sin necesidad de generar tráfico de la vida real.
- 🚨 **Manejador de Alertas (Hooks)**: Permite inyectar comportamiento reaccionario y personalizado a eventos (como desconexiones temporales al detectar un nivel de amenaza crítico).

---

## 💻 Requisitos Previos

Para ejecutar la aplicación de forma natural se recomienda **exclusivamente Docker**:
- **Docker** y **Docker Compose**

*Si se desea ejecutar nativamente, disponer de Python 3.8+ instalado.*

---

## 🚀 Instalación y Ejecución

El proyecto es totalmente Standalone e incluye su `docker-compose.yml` preconfigurado.

### 1. Ejecutar Mediante Docker Compose (Modo Simulador)
Por defecto, la solución levantará rápidamente corriendo su inyector de simulador para probar los índices de detección de amenaza en terminal sin afectar redes reales.

```bash
docker compose up --build
```
*(Los logs y reportes críticos saldrán a través del stdout para comprobar el veredicto del framework)*.

### 2. Variables de Configuración en Docker
El comportamiento dictado del contendor principal se procesa usando las las variables de entorno dentro del archivo `docker-compose.yml`:
- `USE_SIMULATOR` (boolena): Ponerlo en `true` para usar tráfico falsificado de pruebas o en `false` para comenzar la vigilancia en vivo de la red (`eth0`).
- `DEVICE_ID` (string): Determina a qué dispositivo lógico está asignado el monitor (ej: `samsung-tv-001`).
- `LOG_LEVEL` (string): Verbosity del formato transaccional (Normalmente `INFO`).

### 3. Entorno de Desarrollo Python (Modo Clásico)
Si se desea depurar en tu sistema anfitrión en vez de con contenedores:
1. Asegúrate de crear el entorno virtual y acceder al mismo:
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # O \.venv\Scripts\activate.ps1 en Windows
   ```
2. Instala las dependencias necesarias de red y procesamiento de datos:
   ```bash
   pip install -r requirements.txt
   ```
3. Lanza el orquestador principal:
   ```bash
   python -m src.main
   ```

---

## 📂 Estructura Principal del Proyecto
```text
.
├── config/              # Ficheros YAML/JSON de configuración fina.
├── data/                # Bases de datos o persistencia cruda (.pcap o bases relacionales).
├── docker/              # Dockerfile y guías de imagen o script points de docker.
├── docker-compose.yml   # Definición global de servicios para arrancar todo por defecto.
├── logs/                # Histórico de detecciones y warnings almacenados de formato JSON.
├── requirements.txt     # Librerías core utilizadas como Pandas, Scapy o python-json-logger.
├── src/                 # ⭐️ CÓDIGO FUENTE DE LA APLICACIÓN.
│   ├── collectors/      # -> Adquisición en vivo de tráfico local (ej: TrafficCollector).
│   ├── detectors/       # -> Múltiples lógicas de detección contra ataques.
│   ├── framework/       # -> Base base del cálculo de riesgo y motor base de ciclo.
│   ├── simulator/       # -> Botón de prueba para simular inyecciones.
│   └── main.py          # -> Entrypoint Orquestador Principal.
└── tests/               # Pruebas funcionales de Test Driven Development y aseguramiento.
```
