from scapy.all import sniff, IP
from ..core.base.base_detector import BaseCollector


class TrafficCollector(BaseCollector):
    """
    Colector de tráfico de red que extiende de BaseCollector.
    
    Esta clase se encarga de capturar paquetes de red en una interfaz específica
    utilizando la librería Scapy, o de simular la captura utilizando paquetes 
    predefinidos (útil para pruebas en entornos donde no se puede capturar tráfico).
    """

    def _initialize(self):
        """
        Inicializa el colector leyendo los parámetros de configuración.
        
        Extrae de la configuración:
        - packet_limit: Número máximo de paquetes a capturar (por defecto 10).
        - interface: Interfaz de red de donde capturar (por defecto "eth0").
        - use_simulator: Bandera para usar el modo simulador (por defecto False).
        """
        self.packet_limit = self.config.get("packet_limit", 10)
        self.interface = self.config.get("interface", "eth0")
        self.use_simulator = self.config.get("use_simulator", False)
        self.captured_packets = []

    def collect(self):
        """
        Ejecuta el proceso de recolección de tráfico de red.
        
        Si 'use_simulator' es True, retorna los paquetes que fueron cargados 
        previamente mediante 'set_simulated_packets()'.
        De lo contrario, realiza una captura de red real en la interfaz configurada 
        hasta alcanzar el límite de paquetes o ser interrumpido.

        Returns:
            dict: Diccionario que contiene la información de la captura con la siguiente estructura:
                  - timestamp: Marca de tiempo de la captura.
                  - device_id: Identificador del dispositivo.
                  - packets: Lista de paquetes capturados (diccionarios con src, dst y proto).
                  - metrics: Diccionario con métricas adicionales (vacío por defecto).
                  - metadata: Metadatos de la captura (incluye si fue simulada).
        """
        # Si está en modo simulador, devolver paquetes ya cargados
        if self.use_simulator:
            self.logger.info(f"Using simulated traffic data ({len(self.captured_packets)} packets)")
            return {
                "timestamp": self.config.get("timestamp"),
                "device_id": self.config.get("device_id", "unknown"),
                "packets": self.captured_packets,
                "metrics": {},
                "metadata": {"simulated": True}
            }
        
        # Captura real en la interfaz de red
        self.captured_packets = []
        self.logger.info(
            f"Capturing {self.packet_limit} packets on {self.interface}"
        )

        sniff(
            iface=self.interface,
            prn=self._process_packet,
            count=self.packet_limit,
            store=False
        )

        return {
            "timestamp": None,
            "device_id": self.config.get("device_id", "unknown"),
            "packets": self.captured_packets,
            "metrics": {},
            "metadata": {"simulated": False}
        }

    def _process_packet(self, packet):
        """
        Callback de Scapy que procesa cada paquete capturado en tiempo real.
        
        Extrae la IP de origen, IP de destino y el protocolo de los paquetes 
        que contengan la capa IP (Internet Protocol), y los almacena en la 
        lista interna 'self.captured_packets'.
        
        Args:
            packet: Objeto paquete capturado proporcionado por Scapy.
        """
        if IP in packet:
            info = {
                "src": packet[IP].src,
                "dst": packet[IP].dst,
                "proto": packet[IP].proto
            }
            self.captured_packets.append(info)

    def validate_data(self, data):
        """
        Valida que los datos recolectados cumplan con el formato esperado.
        
        Asegura que el resultado sea un diccionario que contenga la clave "packets" 
        y que su valor asociado sea una lista.
        
        Args:
            data (dict): Datos resultantes del método collect().
            
        Returns:
            bool: True si los datos tienen el formato válido, False en caso contrario.
        """
        return (
            isinstance(data, dict)
            and "packets" in data
            and isinstance(data["packets"], list)
        )
    
    def set_simulated_packets(self, packets):
        """
        Establece los paquetes simulados para ser utilizados en modo de prueba.
        
        Cuando el parámetro de configuración 'use_simulator' es True, estos
        paquetes serán devueltos por collect() sin realizar captura de red.
        
        Args:
            packets (list): Lista de diccionarios que representan datos de paquetes.
        """
        self.captured_packets = packets
        self.logger.info(f"Loaded {len(packets)} simulated packets")

    def cleanup(self):
        """
        Limpia y libera los recursos utilizados por el colector tras la ejecución.
        (Actualmente no requiere limpiar recursos explícitos).
        """
        pass