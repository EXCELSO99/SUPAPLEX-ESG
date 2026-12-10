
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import unicodedata

from flask import Flask, Response, jsonify, request

# ==============================================================================
# MURPHY-CORE (SUPAPLEX RETRO CLONE) - PARTE 1 DE 7
# ==============================================================================
# Base estructural, configuracion, directorios, registro de eventos,
# auditoria, utilidades compartidas y rutas iniciales de diagnostico.
#
# Plan de distribucion en 7 partes:
#   - Parte 1: Estructura base, rutas de salud/manifiesto, logs y auditoria.
#   - Parte 2: Entidades clasicas (Murphy, Base, Muro, Zonk, Infotron, Salida,
#              Snik Snak, Electron) y reglas de tablero.
#   - Parte 3: Motor de gravedad, rodadura lateral, aplastamiento y recoleccion.
#   - Parte 4: Comportamiento de enemigos, apertura de puerto/salida y estados.
#   - Parte 5: Catalogo completo de niveles (todos desbloqueados desde inicio).
#   - Parte 6: Persistencia SQLite (partidas, records, telemetria y PWA/APK).
#   - Parte 7: Interfaz grafica retro (Canvas estilo Supaplex clasico,
#              controles tactiles/teclado, portal de descarga/instalacion).
# ==============================================================================

PROYECTO_NOMBRE: str = "Murphy-Core Supaplex Retro"
PROYECTO_CODIGO_INTERNO: str = "MC-SUPAPLEX-V1"
PROYECTO_VERSION: str = "1.0.0-parte1"
PARTE_ACTUAL: int = 1
TOTAL_PARTES: int = 7
TODOS_LOS_NIVELES_DESBLOQUEADOS: bool = True

DEFAULT_HOST: str = "0.0.0.0"
DEFAULT_PORT: int = 5000
DB_TIMEOUT_SEGUNDOS: float = 10.0

BASE_DIR: Path = Path(__file__).resolve().parent
DATA_DIR: Path = BASE_DIR / "data"
LOGS_DIR: Path = BASE_DIR / "logs"
BACKUPS_DIR: Path = BASE_DIR / "backups"
STATIC_DIR: Path = BASE_DIR / "static"

BOOT_LOG_FILE: Path = LOGS_DIR / "murphy_boot.log"
AUDIT_LOG_FILE: Path = LOGS_DIR / "murphy_auditoria.jsonl"

_INICIO_PROCESO_EPOCH: float = time.time()
_LOCK_LOG = threading.RLock()
_LOCK_AUDITORIA = threading.RLock()

_RE_ESPACIOS_MULTIPLES = re.compile(r"[ \t\r\f\v]+")
_RE_SALTOS_EXCESIVOS = re.compile(r"\n{3,}")

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024


# ==============================================================================
# ESTRUCTURAS DE DATOS BASE (PARTE 1)
# ==============================================================================

@dataclass
class EstadoDirectorioBase:
    nombre: str
    ruta: str
    existe_previo: bool
    existe_actual: bool
    es_directorio: bool
    escribible: bool
    prueba_escritura_ok: bool
    detalle: str


@dataclass
class ResumenBaseParte1:
    proyecto: str
    codigo_interno: str
    version: str
    parte_actual: int
    total_partes: int
    todos_niveles_desbloqueados: bool
    estado_general: str
    generado_utc: str
    uptime_segundos: float
    python_version: str
    directorios: List[Dict[str, Any]]
    archivos_log: Dict[str, Any]
    rutas_disponibles: List[str]


# ==============================================================================
# UTILIDADES DE TIEMPO, HASH, PARSEO Y NORMALIZACION
# ==============================================================================

def obtener_timestamp_utc() -> str:
    """Retorna la marca de tiempo actual en formato ISO-8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def obtener_uptime_segundos() -> float:
    """Retorna los segundos transcurridos desde el inicio del proceso."""
    return round(max(0.0, time.time() - _INICIO_PROCESO_EPOCH), 3)


def leer_env_limpio(nombre_var: str, defecto: str = "") -> str:
    """Lee una variable de entorno limpiando espacios y saltos de linea."""
    valor = os.environ.get(nombre_var)
    if valor is None:
        return defecto
    limpio = str(valor).strip()
    return limpio if limpio else defecto


def parsear_entero_seguro(
    valor: Any,
    defecto: int = 0,
    minimo: Optional[int] = None,
    maximo: Optional[int] = None,
) -> int:
    """Convierte valores de forma segura a entero dentro de limites opcionales."""
    resultado = defecto
    if isinstance(valor, bool):
        resultado = 1 if valor else 0
    elif isinstance(valor, int):
        resultado = valor
    elif isinstance(valor, float):
        resultado = int(valor)
    elif isinstance(valor, str):
        limpio = valor.strip()
        if limpio:
            try:
                resultado = int(float(limpio))
            except ValueError:
                resultado = defecto

    if minimo is not None and resultado < minimo:
        resultado = minimo
    if maximo is not None and resultado > maximo:
        resultado = maximo
    return int(resultado)


def parsear_booleano_seguro(valor: Any, defecto: bool = False) -> bool:
    """Interpreta banderas booleanas de JSON, formularios o query strings."""
    if isinstance(valor, bool):
        return valor
    if isinstance(valor, (int, float)):
        return bool(valor != 0)
    if isinstance(valor, str):
        limpio = valor.strip().lower()
        if limpio in ("1", "true", "yes", "si", "on", "ok"):
            return True
        if limpio in ("0", "false", "no", "off", ""):
            return False
    return defecto


def calcular_sha256_texto(texto: str) -> str:
    """Calcula el hash SHA-256 hexadecimal en minusculas de una cadena."""
    return hashlib.sha256(str(texto or "").encode("utf-8")).hexdigest()


def sanear_entrada_texto(valor: Any) -> str:
    """Convierte cualquier entrada en cadena segura sin caracteres de control nulos."""
    if valor is None:
        return ""
    if isinstance(valor, (dict, list, tuple)):
        try:
            texto = json.dumps(valor, ensure_ascii=False)
        except (TypeError, ValueError):
            texto = str(valor)
    else:
        texto = str(valor)
    return texto.replace("\x00", "")


def limpiar_texto_base(valor: Any) -> str:
    """Normaliza saltos de linea y espacios redundantes conservando legibilidad."""
    crudo = sanear_entrada_texto(valor).replace("\r\n", "\n").replace("\r", "\n")
    lineas_limpias = [_RE_ESPACIOS_MULTIPLES.sub(" ", linea).strip() for linea in crudo.split("\n")]
    unido = "\n".join(lineas_limpias)
    unido = _RE_SALTOS_EXCESIVOS.sub("\n\n", unido)
    return unido.strip()


def construir_texto_canonico(valor: Any) -> str:
    """Genera una forma canonica sin tildes ni mayusculas para comparaciones."""
    base = limpiar_texto_base(valor).lower()
    if not base:
        return ""
    sin_acentos = "".join(
        ch for ch in unicodedata.normalize("NFKD", base) if not unicodedata.combining(ch)
    )
    return _RE_ESPACIOS_MULTIPLES.sub(" ", sin_acentos).strip()


# ==============================================================================
# GESTION DE DIRECTORIOS, LOGS Y AUDITORIA (PARTE 1)
# ==============================================================================

def _probar_escritura_directorio(directorio: Path) -> Tuple[bool, str]:
    """Verifica si un directorio permite crear y eliminar un archivo temporal."""
    try:
        directorio.mkdir(parents=True, exist_ok=True)
        if not os.access(directorio, os.W_OK | os.X_OK):
            return False, "sin_permisos_escritura_o_ejecucion"
        archivo_prueba = directorio / f".write_check_{os.getpid()}_{threading.get_ident()}.tmp"
        archivo_prueba.write_text("ok", encoding="utf-8")
        archivo_prueba.unlink(missing_ok=True)
        return True, "escritura_verificada"
    except OSError as exc:
        return False, f"error_os:{exc}"


def preparar_directorios_base() -> List[EstadoDirectorioBase]:
    """Asegura y audita los directorios requeridos por la aplicacion."""
    objetivos = [
        ("data", DATA_DIR),
        ("logs", LOGS_DIR),
        ("backups", BACKUPS_DIR),
        ("static", STATIC_DIR),
    ]
    estados: List[EstadoDirectorioBase] = []

    for nombre, ruta in objetivos:
        existe_prev = ruta.exists()
        es_dir_prev = ruta.is_dir() if existe_prev else False
        write_ok, detalle = _probar_escritura_directorio(ruta)
        existe_act = ruta.exists()
        es_dir_act = ruta.is_dir() if existe_act else False
        escribible_act = bool(existe_act and os.access(ruta, os.W_OK))

        estados.append(
            EstadoDirectorioBase(
                nombre=nombre,
                ruta=str(ruta),
                existe_previo=existe_prev,
                existe_actual=existe_act,
                es_directorio=es_dir_act or es_dir_prev,
                escribible=escribible_act,
                prueba_escritura_ok=write_ok,
                detalle=detalle,
            )
        )

    return estados


def _configurar_logger_base() -> logging.Logger:
    """Configura un logger de consola y archivo sin duplicar manejadores."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(PROYECTO_CODIGO_INTERNO)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not logger.handlers:
        formato = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        manejador_consola = logging.StreamHandler(sys.stdout)
        manejador_consola.setFormatter(formato)
        logger.addHandler(manejador_consola)

        try:
            manejador_archivo = logging.FileHandler(BOOT_LOG_FILE, encoding="utf-8")
            manejador_archivo.setFormatter(formato)
            logger.addHandler(manejador_archivo)
        except OSError:
            pass

    return logger


_LOGGER_BASE: logging.Logger = _configurar_logger_base()


def escribir_evento_log(
    mensaje: str,
    nivel: str = "INFO",
    categoria: str = "SISTEMA",
    metadatos: Optional[Dict[str, Any]] = None,
) -> None:
    """Registra un evento en consola y en el archivo de log del sistema."""
    nivel_limpio = str(nivel or "INFO").strip().upper()
    cat_limpia = str(categoria or "SISTEMA").strip().upper()
    msg_limpio = limpiar_texto_base(mensaje)
    extra_str = ""
    if isinstance(metadatos, dict) and metadatos:
        try:
            extra_str = " | " + json.dumps(metadatos, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            extra_str = ""

    linea = f"[{cat_limpia}] {msg_limpio}{extra_str}"

    with _LOCK_LOG:
        try:
            LOGS_DIR.mkdir(parents=True, exist_ok=True)
            if nivel_limpio == "ERROR":
                _LOGGER_BASE.error(linea)
            elif nivel_limpio in ("WARN", "WARNING"):
                _LOGGER_BASE.warning(linea)
            else:
                _LOGGER_BASE.info(linea)
        except OSError:
            pass


def escribir_auditoria(
    accion: str,
    detalle: str,
    metadatos: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Escribe un registro estructurado JSONL de auditoria."""
    registro = {
        "timestamp_utc": obtener_timestamp_utc(),
        "proyecto": PROYECTO_CODIGO_INTERNO,
        "parte": PARTE_ACTUAL,
        "accion": str(accion or "EVENTO").strip().upper(),
        "detalle": limpiar_texto_base(detalle),
        "metadatos": metadatos if isinstance(metadatos, dict) else {},
    }

    with _LOCK_AUDITORIA:
        try:
            LOGS_DIR.mkdir(parents=True, exist_ok=True)
            with AUDIT_LOG_FILE.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(registro, ensure_ascii=False) + "\n")
        except OSError:
            pass

    return registro


def leer_ultimos_logs(limite: int = 50) -> Dict[str, Any]:
    """Lee las ultimas lineas del log principal y de auditoria."""
    limite_seguro = parsear_entero_seguro(limite, defecto=50, minimo=1, maximo=500)
    lineas_boot: List[str] = []
    lineas_audit: List[Dict[str, Any]] = []

    with _LOCK_LOG:
        if BOOT_LOG_FILE.exists():
            try:
                todas = BOOT_LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
                lineas_boot = todas[-limite_seguro:]
            except OSError:
                lineas_boot = []

    with _LOCK_AUDITORIA:
        if AUDIT_LOG_FILE.exists():
            try:
                crudas = AUDIT_LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
                for item in crudas[-limite_seguro:]:
                    try:
                        parsed = json.loads(item)
                        if isinstance(parsed, dict):
                            lineas_audit.append(parsed)
                    except json.JSONDecodeError:
                        lineas_audit.append({"raw": item})
            except OSError:
                lineas_audit = []

    return {
        "limite": limite_seguro,
        "boot_log_archivo": str(BOOT_LOG_FILE),
        "boot_log_lineas": lineas_boot,
        "audit_log_archivo": str(AUDIT_LOG_FILE),
        "audit_log_eventos": lineas_audit,
    }


def _responder_json(payload: Dict[str, Any], codigo_http: int = 200) -> Response:
    """Devuelve una respuesta JSON uniforme con codificacion UTF-8."""
    resp = jsonify(payload)
    resp.status_code = codigo_http
    return resp


def construir_resumen_parte_1() -> ResumenBaseParte1:
    """Construye el diagnostico integral de la Parte 1."""
    estados_dir = preparar_directorios_base()
    todos_ok = all(d.existe_actual and d.escribible and d.prueba_escritura_ok for d in estados_dir)
    estado_general = "listo" if todos_ok else "degradado"

    archivos_log = {
        "boot_log": {
            "ruta": str(BOOT_LOG_FILE),
            "existe": BOOT_LOG_FILE.exists(),
            "tamano_bytes": BOOT_LOG_FILE.stat().st_size if BOOT_LOG_FILE.exists() else 0,
        },
        "audit_log": {
            "ruta": str(AUDIT_LOG_FILE),
            "existe": AUDIT_LOG_FILE.exists(),
            "tamano_bytes": AUDIT_LOG_FILE.stat().st_size if AUDIT_LOG_FILE.exists() else 0,
        },
    }

    rutas = [
        "/",
        "/salud",
        "/parte-1",
        "/parte-1/diagnostico",
        "/parte-1/logs",
        "/manifest.json",
    ]

    return ResumenBaseParte1(
        proyecto=PROYECTO_NOMBRE,
        codigo_interno=PROYECTO_CODIGO_INTERNO,
        version=PROYECTO_VERSION,
        parte_actual=PARTE_ACTUAL,
        total_partes=TOTAL_PARTES,
        todos_niveles_desbloqueados=TODOS_LOS_NIVELES_DESBLOQUEADOS,
        estado_general=estado_general,
        generado_utc=obtener_timestamp_utc(),
        uptime_segundos=obtener_uptime_segundos(),
        python_version=sys.version.split()[0],
        directorios=[asdict(d) for d in estados_dir],
        archivos_log=archivos_log,
        rutas_disponibles=rutas,
    )


ESTADO_PARTE_1: ResumenBaseParte1 = construir_resumen_parte_1()
escribir_evento_log(
    mensaje=(
        f"{PROYECTO_NOMBRE} ({PROYECTO_CODIGO_INTERNO}) inicializado en Parte {PARTE_ACTUAL}/{TOTAL_PARTES} "
        f"con estado '{ESTADO_PARTE_1.estado_general}'."
    ),
    nivel="INFO",
    categoria="ARRANQUE_PARTE1",
    metadatos={
        "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
        "estado_general": ESTADO_PARTE_1.estado_general,
    },
)
escribir_auditoria(
    accion="INICIO_PARTE_1",
    detalle="Base de directorios, logs y diagnostico verificada.",
    metadatos={"estado_general": ESTADO_PARTE_1.estado_general},
)


# ==============================================================================
# RUTAS HTTP BASE Y MANIFIESTO PWA (PARTE 1)
# ==============================================================================

@app.route("/", methods=["GET"])
def ruta_raiz_parte_1():
    """Ruta principal del servicio; sera ampliada con la interfaz en Parte 7."""
    resumen = construir_resumen_parte_1()
    return _responder_json(
        {
            "estado": "ok",
            "proyecto": PROYECTO_NOMBRE,
            "codigo_interno": PROYECTO_CODIGO_INTERNO,
            "version": PROYECTO_VERSION,
            "parte_actual": PARTE_ACTUAL,
            "total_partes": TOTAL_PARTES,
            "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
            "estado_base": resumen.estado_general,
            "uptime_segundos": resumen.uptime_segundos,
            "rutas_disponibles": resumen.rutas_disponibles,
        }
    )


@app.route("/salud", methods=["GET"])
def ruta_salud_parte_1():
    """Endpoint ligero de verificacion de salud para Render y monitoreo."""
    return _responder_json(
        {
            "estado": "ok",
            "servicio": PROYECTO_CODIGO_INTERNO,
            "parte": PARTE_ACTUAL,
            "uptime_segundos": obtener_uptime_segundos(),
            "timestamp_utc": obtener_timestamp_utc(),
        }
    )


@app.route("/parte-1", methods=["GET"])
@app.route("/parte-1/diagnostico", methods=["GET"])
def ruta_diagnostico_parte_1():
    """Devuelve el diagnostico detallado de directorios, logs y entorno."""
    resumen = construir_resumen_parte_1()
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_ACTUAL,
            "total_partes": TOTAL_PARTES,
            "diagnostico": asdict(resumen),
        }
    )


@app.route("/parte-1/logs", methods=["GET"])
def ruta_logs_parte_1():
    """Consulta las ultimas entradas de log y auditoria."""
    limite = request.args.get("limite", "50")
    datos = leer_ultimos_logs(limite=parsear_entero_seguro(limite, defecto=50, minimo=1, maximo=500))
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_ACTUAL,
            "logs": datos,
        }
    )


@app.route("/manifest.json", methods=["GET"])
def ruta_manifest_pwa_parte_1():
    """Manifiesto base de aplicacion web progresiva (PWA) para instalacion."""
    manifiesto = {
        "name": PROYECTO_NOMBRE,
        "short_name": "MurphyRetro",
        "description": "Juego retro estilo Supaplex con todos los niveles desbloqueados.",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "orientation": "landscape",
        "background_color": "#090c14",
        "theme_color": "#111827",
        "icons": [],
    }
    return _responder_json(manifiesto)


# ==============================================================================
# BLOQUE DE ARRANQUE (SE INSERTAN LAS PARTES 2 A 7 ARRIBA DE ESTE BLOQUE)
# ==============================================================================
# ==============================================================================
# MURPHY-CORE (SUPAPLEX RETRO CLONE) - PARTE 2 DE 7
# ==============================================================================
# Catalogo de entidades clasicas (Murphy, Base, Muro, Zonk, Infotron, Salida,
# Snik Snak, Electron), representacion del tablero, validacion de coordenadas,
# consulta de celdas y reglas de movimiento/colision de Murphy.
#
# Insercion: ARRIBA del bloque `if __name__ == "__main__":` de `app.py`
# (sin repetir `if __name__`).
# ==============================================================================

PARTE_SEGUNDA: int = 2

# Codigos canonicos de celdas y entidades en el tablero
CELDA_VACIO: str = "."
CELDA_MURO: str = "#"
CELDA_BASE: str = ":"
CELDA_ZONK: str = "O"
CELDA_INFOTRON: str = "*"
CELDA_SALIDA: str = "E"
CELDA_MURPHY: str = "M"
CELDA_SNIK_SNAK: str = "S"
CELDA_ELECTRON: str = "X"
CELDA_PORTAL: str = "P"
CELDA_MURO_DORADO: str = "="

ENTIDADES_SOLIDAS_FIJAS: Tuple[str, ...] = (
    CELDA_MURO,
    CELDA_MURO_DORADO,
)

ENTIDADES_REDONDEADAS_PARA_RODAR: Tuple[str, ...] = (
    CELDA_ZONK,
    CELDA_INFOTRON,
)

ENTIDADES_QUE_CAEN_POR_GRAVEDAD: Tuple[str, ...] = (
    CELDA_ZONK,
    CELDA_INFOTRON,
)

ENEMIGOS_MOVILES: Tuple[str, ...] = (
    CELDA_SNIK_SNAK,
    CELDA_ELECTRON,
)

DIRECCIONES_VALIDAS: Tuple[str, ...] = ("UP", "DOWN", "LEFT", "RIGHT")
DELTAS_DIRECCION: Dict[str, Tuple[int, int]] = {
    "UP": (-1, 0),
    "DOWN": (1, 0),
    "LEFT": (0, -1),
    "RIGHT": (0, 1),
}


@dataclass
class DefinicionEntidadClasica:
    codigo: str
    nombre_interno: str
    etiqueta_visual: str
    color_hex: str
    color_secundario_hex: str
    transitable_murphy: bool
    recolectable_infotron: bool
    afectada_gravedad: bool
    puede_rodar: bool
    puede_ser_empujada: bool
    letales_para_murphy: bool
    descripcion: str


@dataclass
class EnemigoEstado:
    id_enemigo: str
    tipo: str
    fila: int
    columna: int
    direccion: str
    giro_preferido: str
    vivo: bool = True
    cooldown_paso: int = 0


@dataclass
class EstadoTableroSupaplex:
    nivel_numero: int
    titulo_nivel: str
    filas: int
    columnas: int
    grilla: List[List[str]]
    murphy_fila: int
    murphy_col: int
    murphy_dir: str
    murphy_vivo: bool
    infotrones_recolectados: int
    infotrones_requeridos: int
    salida_abierta: bool
    salida_alcanzada: bool
    movimientos: int
    zonks_caidos: int
    enemigos_eliminados: int
    enemigos: List[Dict[str, Any]]
    portales: List[Dict[str, Any]]
    mensaje_estado: str


@dataclass
class ResultadoAccionMurphy:
    ok: bool
    accion: str
    direccion: Optional[str]
    movio_murphy: bool
    empujo_zonk: bool
    recolecto_infotron: bool
    entro_portal: bool
    murphy_eliminado: bool
    nivel_completado: bool
    motivo: str
    tablero: Dict[str, Any]


CATALOGO_ENTIDADES_CLASICAS: Dict[str, DefinicionEntidadClasica] = {
    CELDA_VACIO: DefinicionEntidadClasica(
        codigo=CELDA_VACIO,
        nombre_interno="EMPTY_SPACE",
        etiqueta_visual="Vacio",
        color_hex="#07090F",
        color_secundario_hex="#101522",
        transitable_murphy=True,
        recolectable_infotron=False,
        afectada_gravedad=False,
        puede_rodar=False,
        puede_ser_empujada=False,
        letales_para_murphy=False,
        descripcion="Espacio libre donde Murphy, Zonks, Infotrones y enemigos pueden moverse o caer.",
    ),
    CELDA_MURO: DefinicionEntidadClasica(
        codigo=CELDA_MURO,
        nombre_interno="HARDWARE_WALL",
        etiqueta_visual="Muro Clasico",
        color_hex="#5A6577",
        color_secundario_hex="#2D3542",
        transitable_murphy=False,
        recolectable_infotron=False,
        afectada_gravedad=False,
        puede_rodar=False,
        puede_ser_empujada=False,
        letales_para_murphy=False,
        descripcion="Bloque estructural solido indestructible que soporta caida y rodadura de piezas.",
    ),
    CELDA_MURO_DORADO: DefinicionEntidadClasica(
        codigo=CELDA_MURO_DORADO,
        nombre_interno="CIRCUIT_BEAM",
        etiqueta_visual="Muro Dorado",
        color_hex="#B8862D",
        color_secundario_hex="#6E4B12",
        transitable_murphy=False,
        recolectable_infotron=False,
        afectada_gravedad=False,
        puede_rodar=False,
        puede_ser_empujada=False,
        letales_para_murphy=False,
        descripcion="Viga/muro de circuito con acabado dorado retro y alta estabilidad estructural.",
    ),
    CELDA_BASE: DefinicionEntidadClasica(
        codigo=CELDA_BASE,
        nombre_interno="BASE_CIRCUIT",
        etiqueta_visual="Base",
        color_hex="#7A4928",
        color_secundario_hex="#4A2914",
        transitable_murphy=True,
        recolectable_infotron=False,
        afectada_gravedad=False,
        puede_rodar=False,
        puede_ser_empujada=False,
        letales_para_murphy=False,
        descripcion="Material blando tipo tierra/circuito que Murphy limpia al avanzar.",
    ),
    CELDA_ZONK: DefinicionEntidadClasica(
        codigo=CELDA_ZONK,
        nombre_interno="ZONK",
        etiqueta_visual="Zonk",
        color_hex="#C8D0DC",
        color_secundario_hex="#697385",
        transitable_murphy=False,
        recolectable_infotron=False,
        afectada_gravedad=True,
        puede_rodar=True,
        puede_ser_empujada=True,
        letales_para_murphy=True,
        descripcion="Esfera/piedra pesada clasica: cae por gravedad, rueda en bordes y aplasta si cae.",
    ),
    CELDA_INFOTRON: DefinicionEntidadClasica(
        codigo=CELDA_INFOTRON,
        nombre_interno="INFOTRON",
        etiqueta_visual="Infotron",
        color_hex="#25C2FF",
        color_secundario_hex="#0066B3",
        transitable_murphy=True,
        recolectable_infotron=True,
        afectada_gravedad=True,
        puede_rodar=True,
        puede_ser_empujada=False,
        letales_para_murphy=False,
        descripcion="Nucleo de datos recolectable; tambien cae y rueda igual que un Zonk.",
    ),
    CELDA_SALIDA: DefinicionEntidadClasica(
        codigo=CELDA_SALIDA,
        nombre_interno="EXIT_PORT",
        etiqueta_visual="Salida / Puerto",
        color_hex="#22C55E",
        color_secundario_hex="#14532D",
        transitable_murphy=True,
        recolectable_infotron=False,
        afectada_gravedad=False,
        puede_rodar=False,
        puede_ser_empujada=False,
        letales_para_murphy=False,
        descripcion="Puerto de salida del nivel; se habilita al reunir los Infotrones requeridos.",
    ),
    CELDA_MURPHY: DefinicionEntidadClasica(
        codigo=CELDA_MURPHY,
        nombre_interno="MURPHY",
        etiqueta_visual="Murphy",
        color_hex="#FACC15",
        color_secundario_hex="#EF4444",
        transitable_murphy=True,
        recolectable_infotron=False,
        afectada_gravedad=False,
        puede_rodar=False,
        puede_ser_empujada=False,
        letales_para_murphy=False,
        descripcion="Protagonista clasico con casco/cuerpo amarillo y detalles rojos de Supaplex.",
    ),
    CELDA_SNIK_SNAK: DefinicionEntidadClasica(
        codigo=CELDA_SNIK_SNAK,
        nombre_interno="SNIK_SNAK",
        etiqueta_visual="Snik Snak",
        color_hex="#F97316",
        color_secundario_hex="#9A3412",
        transitable_murphy=False,
        recolectable_infotron=False,
        afectada_gravedad=False,
        puede_rodar=False,
        puede_ser_empujada=False,
        letales_para_murphy=True,
        descripcion="Criatura patrullera clasica; elimina a Murphy al tocarlo y puede ser aplastada.",
    ),
    CELDA_ELECTRON: DefinicionEntidadClasica(
        codigo=CELDA_ELECTRON,
        nombre_interno="ELECTRON",
        etiqueta_visual="Electron",
        color_hex="#38BDF8",
        color_secundario_hex="#A855F7",
        transitable_murphy=False,
        recolectable_infotron=False,
        afectada_gravedad=False,
        puede_rodar=False,
        puede_ser_empujada=False,
        letales_para_murphy=True,
        descripcion="Entidad energetica hostil de alta movilidad; al ser aplastada suele liberar energia.",
    ),
    CELDA_PORTAL: DefinicionEntidadClasica(
        codigo=CELDA_PORTAL,
        nombre_interno="TELEPORT",
        etiqueta_visual="Portal",
        color_hex="#C084FC",
        color_secundario_hex="#581C87",
        transitable_murphy=True,
        recolectable_infotron=False,
        afectada_gravedad=False,
        puede_rodar=False,
        puede_ser_empujada=False,
        letales_para_murphy=False,
        descripcion="Teletransportador clasico entre puntos vinculados del tablero.",
    ),
}


# ==============================================================================
# FUNCIONES DE CONSTRUCCION, VALIDACION Y CONSULTA DE TABLERO (PARTE 2)
# ==============================================================================

def normalizar_direccion_murphy(direccion: Any) -> Optional[str]:
    """Valida y normaliza una direccion cardinal ('UP', 'DOWN', 'LEFT', 'RIGHT')."""
    if direccion is None:
        return None
    limpia = str(direccion).strip().upper()
    alias = {
        "ARRIBA": "UP",
        "W": "UP",
        "N": "UP",
        "ABAJO": "DOWN",
        "S": "DOWN",
        "SUR": "DOWN",
        "IZQUIERDA": "LEFT",
        "A": "LEFT",
        "OESTE": "LEFT",
        "DERECHA": "RIGHT",
        "D": "RIGHT",
        "ESTE": "RIGHT",
    }
    resuelta = alias.get(limpia, limpia)
    return resuelta if resuelta in DIRECCIONES_VALIDAS else None


def dentro_de_tablero(fila: int, col: int, filas: int, columnas: int) -> bool:
    """Comprueba si `(fila, col)` esta dentro de los limites de la grilla."""
    return 0 <= fila < filas and 0 <= col < columnas


def obtener_celda_segura(
    grilla: List[List[str]],
    fila: int,
    col: int,
    por_fuera: str = CELDA_MURO,
) -> str:
    """Retorna el codigo de celda en `(fila, col)` o `por_fuera` si excede bordes."""
    filas = len(grilla)
    columnas = len(grilla[0]) if filas > 0 else 0
    if not dentro_de_tablero(fila, col, filas, columnas):
        return por_fuera
    return str(grilla[fila][col])


def establecer_celda_segura(
    grilla: List[List[str]],
    fila: int,
    col: int,
    codigo: str,
) -> bool:
    """Escribe un codigo valido en `(fila, col)` si la coordenada existe."""
    filas = len(grilla)
    columnas = len(grilla[0]) if filas > 0 else 0
    if not dentro_de_tablero(fila, col, filas, columnas):
        return False
    grilla[fila][col] = str(codigo)
    return True


def _detectar_portales_en_grilla(grilla: List[List[str]]) -> List[Dict[str, Any]]:
    """Lista coordenadas de portales y los empareja en orden secuencial."""
    coords: List[Tuple[int, int]] = []
    for r, fila in enumerate(grilla):
        for c, val in enumerate(fila):
            if val == CELDA_PORTAL:
                coords.append((r, c))

    portales: List[Dict[str, Any]] = []
    total = len(coords)
    for idx, (r, c) in enumerate(coords):
        if total >= 2:
            destino_idx = (idx + 1) % total
            dr, dc = coords[destino_idx]
        else:
            dr, dc = r, c
        portales.append(
            {
                "id": idx + 1,
                "fila": r,
                "col": c,
                "destino_fila": dr,
                "destino_col": dc,
            }
        )
    return portales


def construir_estado_tablero_desde_mapa(
    lineas_mapa: List[str],
    nivel_numero: int = 1,
    titulo_nivel: str = "Nivel Clasico",
    infotrones_requeridos: Optional[int] = None,
) -> EstadoTableroSupaplex:
    """Construye un `EstadoTableroSupaplex` validado a partir de filas de texto."""
    filas_limpias = [str(linea).rstrip("\r\n") for linea in lineas_mapa if str(linea).strip() != ""]
    if not filas_limpias:
        filas_limpias = [
            "##########",
            "#M..:*..E#",
            "#...O....#",
            "##########",
        ]

    max_cols = max(len(f) for f in filas_limpias)
    grilla: List[List[str]] = []
    enemigos: List[Dict[str, Any]] = []
    murphy_r, murphy_c = 1, 1
    murphy_encontrado = False
    infotrones_en_mapa = 0

    for r, linea in enumerate(filas_limpias):
        fila_celdas: List[str] = []
        for c in range(max_cols):
            ch = linea[c] if c < len(linea) else CELDA_MURO
            if ch not in CATALOGO_ENTIDADES_CLASICAS:
                ch = CELDA_VACIO

            if ch == CELDA_MURPHY and not murphy_encontrado:
                murphy_r, murphy_c = r, c
                murphy_encontrado = True
                fila_celdas.append(CELDA_MURPHY)
            elif ch == CELDA_MURPHY and murphy_encontrado:
                fila_celdas.append(CELDA_VACIO)
            elif ch in ENEMIGOS_MOVILES:
                enemigos.append(
                    asdict(
                        EnemigoEstado(
                            id_enemigo=f"enemy_{r}_{c}_{len(enemigos) + 1}",
                            tipo=ch,
                            fila=r,
                            columna=c,
                            direccion="LEFT" if ch == CELDA_SNIK_SNAK else "UP",
                            giro_preferido="LEFT" if ch == CELDA_SNIK_SNAK else "RIGHT",
                            vivo=True,
                            cooldown_paso=0,
                        )
                    )
                )
                fila_celdas.append(ch)
            else:
                if ch == CELDA_INFOTRON:
                    infotrones_en_mapa += 1
                fila_celdas.append(ch)
        grilla.append(fila_celdas)

    if not murphy_encontrado:
        for r in range(1, len(grilla) - 1):
            for c in range(1, max_cols - 1):
                if grilla[r][c] in (CELDA_VACIO, CELDA_BASE):
                    murphy_r, murphy_c = r, c
                    grilla[r][c] = CELDA_MURPHY
                    murphy_encontrado = True
                    break
            if murphy_encontrado:
                break

    requeridos = (
        parsear_entero_seguro(infotrones_requeridos, defecto=infotrones_en_mapa, minimo=0)
        if infotrones_requeridos is not None
        else infotrones_en_mapa
    )
    if infotrones_en_mapa > 0 and requeridos > infotrones_en_mapa:
        requeridos = infotrones_en_mapa

    portales = _detectar_portales_en_grilla(grilla)
    salida_abierta_inicial = requeridos <= 0

    return EstadoTableroSupaplex(
        nivel_numero=parsear_entero_seguro(nivel_numero, defecto=1, minimo=1),
        titulo_nivel=limpiar_texto_base(titulo_nivel) or f"Nivel {nivel_numero}",
        filas=len(grilla),
        columnas=max_cols,
        grilla=grilla,
        murphy_fila=murphy_r,
        murphy_col=murphy_c,
        murphy_dir="RIGHT",
        murphy_vivo=True,
        infotrones_recolectados=0,
        infotrones_requeridos=requeridos,
        salida_abierta=salida_abierta_inicial,
        salida_alcanzada=False,
        movimientos=0,
        zonks_caidos=0,
        enemigos_eliminados=0,
        enemigos=enemigos,
        portales=portales,
        mensaje_estado="Tablero listo. Recolecta los Infotrones y ve a la salida.",
    )


def clonar_estado_tablero(tablero_dict: Dict[str, Any]) -> EstadoTableroSupaplex:
    """Reconstruye de forma segura un `EstadoTableroSupaplex` desde un dict."""
    grilla_raw = tablero_dict.get("grilla")
    grilla_copia: List[List[str]] = []
    if isinstance(grilla_raw, list):
        for fila in grilla_raw:
            if isinstance(fila, list):
                grilla_copia.append([str(c) for c in fila])

    filas = len(grilla_copia)
    cols = len(grilla_copia[0]) if filas > 0 else 0

    return EstadoTableroSupaplex(
        nivel_numero=parsear_entero_seguro(tablero_dict.get("nivel_numero"), defecto=1, minimo=1),
        titulo_nivel=str(tablero_dict.get("titulo_nivel") or "Nivel Clasico"),
        filas=filas,
        columnas=cols,
        grilla=grilla_copia,
        murphy_fila=parsear_entero_seguro(tablero_dict.get("murphy_fila"), defecto=0, minimo=0),
        murphy_col=parsear_entero_seguro(tablero_dict.get("murphy_col"), defecto=0, minimo=0),
        murphy_dir=normalizar_direccion_murphy(tablero_dict.get("murphy_dir")) or "RIGHT",
        murphy_vivo=parsear_booleano_seguro(tablero_dict.get("murphy_vivo"), defecto=True),
        infotrones_recolectados=parsear_entero_seguro(
            tablero_dict.get("infotrones_recolectados"), defecto=0, minimo=0
        ),
        infotrones_requeridos=parsear_entero_seguro(
            tablero_dict.get("infotrones_requeridos"), defecto=0, minimo=0
        ),
        salida_abierta=parsear_booleano_seguro(tablero_dict.get("salida_abierta"), defecto=False),
        salida_alcanzada=parsear_booleano_seguro(tablero_dict.get("salida_alcanzada"), defecto=False),
        movimientos=parsear_entero_seguro(tablero_dict.get("movimientos"), defecto=0, minimo=0),
        zonks_caidos=parsear_entero_seguro(tablero_dict.get("zonks_caidos"), defecto=0, minimo=0),
        enemigos_eliminados=parsear_entero_seguro(
            tablero_dict.get("enemigos_eliminados"), defecto=0, minimo=0
        ),
        enemigos=list(tablero_dict.get("enemigos")) if isinstance(tablero_dict.get("enemigos"), list) else [],
        portales=list(tablero_dict.get("portales")) if isinstance(tablero_dict.get("portales"), list) else [],
        mensaje_estado=str(tablero_dict.get("mensaje_estado") or "Estado sincronizado."),
    )


def _buscar_destino_portal(
    portales: List[Dict[str, Any]],
    fila: int,
    col: int,
) -> Optional[Tuple[int, int]]:
    """Devuelve las coordenadas destino asociadas a un portal si existen."""
    for p in portales:
        if int(p.get("fila", -1)) == fila and int(p.get("col", -1)) == col:
            return int(p.get("destino_fila", fila)), int(p.get("destino_col", col))
    return None


def ejecutar_paso_murphy(
    tablero_actual: EstadoTableroSupaplex,
    direccion_raw: Any,
) -> ResultadoAccionMurphy:
    """Aplica el movimiento o empuje de Murphy respetando reglas clasicas."""
    direccion = normalizar_direccion_murphy(direccion_raw)
    if direccion is None:
        return ResultadoAccionMurphy(
            ok=False,
            accion="movimiento_invalido",
            direccion=None,
            movio_murphy=False,
            empujo_zonk=False,
            recolecto_infotron=False,
            entro_portal=False,
            murphy_eliminado=False,
            nivel_completado=False,
            motivo="Direccion no valida. Usa UP, DOWN, LEFT o RIGHT.",
            tablero=asdict(tablero_actual),
        )

    tablero_actual.murphy_dir = direccion

    if not tablero_actual.murphy_vivo:
        return ResultadoAccionMurphy(
            ok=False,
            accion="murphy_sin_vida",
            direccion=direccion,
            movio_murphy=False,
            empujo_zonk=False,
            recolecto_infotron=False,
            entro_portal=False,
            murphy_eliminado=True,
            nivel_completado=False,
            motivo="Murphy fue eliminado. Reinicia el nivel para intentarlo de nuevo.",
            tablero=asdict(tablero_actual),
        )

    if tablero_actual.salida_alcanzada:
        return ResultadoAccionMurphy(
            ok=True,
            accion="nivel_ya_completado",
            direccion=direccion,
            movio_murphy=False,
            empujo_zonk=False,
            recolecto_infotron=False,
            entro_portal=False,
            murphy_eliminado=False,
            nivel_completado=True,
            motivo="El nivel ya fue completado.",
            tablero=asdict(tablero_actual),
        )

    dr, dc = DELTAS_DIRECCION[direccion]
    r_act, c_act = tablero_actual.murphy_fila, tablero_actual.murphy_col
    r_sig, c_sig = r_act + dr, c_act + dc

    if not dentro_de_tablero(r_sig, c_sig, tablero_actual.filas, tablero_actual.columnas):
        return ResultadoAccionMurphy(
            ok=False,
            accion="borde_tablero",
            direccion=direccion,
            movio_murphy=False,
            empujo_zonk=False,
            recolecto_infotron=False,
            entro_portal=False,
            murphy_eliminado=False,
            nivel_completado=False,
            motivo="Limite del tablero alcanzado.",
            tablero=asdict(tablero_actual),
        )

    celda_sig = obtener_celda_segura(tablero_actual.grilla, r_sig, c_sig)

    # Caso 1: Empujar un Zonk horizontalmente si hay espacio libre detras
    if celda_sig == CELDA_ZONK and direccion in ("LEFT", "RIGHT"):
        r_detras, c_detras = r_sig + dr, c_sig + dc
        celda_detras = obtener_celda_segura(tablero_actual.grilla, r_detras, c_detras)
        if celda_detras == CELDA_VACIO:
            establecer_celda_segura(tablero_actual.grilla, r_detras, c_detras, CELDA_ZONK)
            establecer_celda_segura(tablero_actual.grilla, r_sig, c_sig, CELDA_MURPHY)
            establecer_celda_segura(tablero_actual.grilla, r_act, c_act, CELDA_VACIO)
            tablero_actual.murphy_fila, tablero_actual.murphy_col = r_sig, c_sig
            tablero_actual.movimientos += 1
            tablero_actual.mensaje_estado = f"Murphy empujo un Zonk hacia {direccion}."
            return ResultadoAccionMurphy(
                ok=True,
                accion="empujar_zonk",
                direccion=direccion,
                movio_murphy=True,
                empujo_zonk=True,
                recolecto_infotron=False,
                entro_portal=False,
                murphy_eliminado=False,
                nivel_completado=False,
                motivo="Zonk empujado exitosamente.",
                tablero=asdict(tablero_actual),
            )
        return ResultadoAccionMurphy(
            ok=False,
            accion="zonk_bloqueado",
            direccion=direccion,
            movio_murphy=False,
            empujo_zonk=False,
            recolecto_infotron=False,
            entro_portal=False,
            murphy_eliminado=False,
            nivel_completado=False,
            motivo="No hay espacio libre detras del Zonk para empujarlo.",
            tablero=asdict(tablero_actual),
        )

    # Caso 2: Contacto con enemigo o Zonk no empujable o muro
    if celda_sig in ENEMIGOS_MOVILES:
        establecer_celda_segura(tablero_actual.grilla, r_act, c_act, CELDA_VACIO)
        tablero_actual.murphy_vivo = False
        tablero_actual.mensaje_estado = "Murphy choco contra un enemigo."
        return ResultadoAccionMurphy(
            ok=True,
            accion="colision_enemigo",
            direccion=direccion,
            movio_murphy=False,
            empujo_zonk=False,
            recolecto_infotron=False,
            entro_portal=False,
            murphy_eliminado=True,
            nivel_completado=False,
            motivo="Eliminado por contacto directo con un enemigo.",
            tablero=asdict(tablero_actual),
        )

    if celda_sig not in (CELDA_VACIO, CELDA_BASE, CELDA_INFOTRON, CELDA_SALIDA, CELDA_PORTAL):
        return ResultadoAccionMurphy(
            ok=False,
            accion="camino_bloqueado",
            direccion=direccion,
            movio_murphy=False,
            empujo_zonk=False,
            recolecto_infotron=False,
            entro_portal=False,
            murphy_eliminado=False,
            nivel_completado=False,
            motivo=f"Celda bloqueada por '{celda_sig}'.",
            tablero=asdict(tablero_actual),
        )

    recolecto = celda_sig == CELDA_INFOTRON
    entro_portal = False
    completo_nivel = False

    if recolecto:
        tablero_actual.infotrones_recolectados += 1
        if tablero_actual.infotrones_recolectados >= tablero_actual.infotrones_requeridos:
            tablero_actual.salida_abierta = True

    if celda_sig == CELDA_SALIDA:
        if tablero_actual.salida_abierta:
            completo_nivel = True
            tablero_actual.salida_alcanzada = True
        else:
            faltan = max(0, tablero_actual.infotrones_requeridos - tablero_actual.infotrones_recolectados)
            return ResultadoAccionMurphy(
                ok=False,
                accion="salida_cerrada",
                direccion=direccion,
                movio_murphy=False,
                empujo_zonk=False,
                recolecto_infotron=False,
                entro_portal=False,
                murphy_eliminado=False,
                nivel_completado=False,
                motivo=f"La salida aun esta cerrada. Faltan {faltan} Infotron(es).",
                tablero=asdict(tablero_actual),
            )

    establecer_celda_segura(tablero_actual.grilla, r_act, c_act, CELDA_VACIO)
    destino_portal = _buscar_destino_portal(tablero_actual.portales, r_sig, c_sig) if celda_sig == CELDA_PORTAL else None

    if destino_portal is not None:
        pr, pc = destino_portal
        celda_dest = obtener_celda_segura(tablero_actual.grilla, pr, pc)
        if celda_dest in (CELDA_VACIO, CELDA_BASE, CELDA_INFOTRON, CELDA_SALIDA):
            if celda_dest == CELDA_INFOTRON:
                tablero_actual.infotrones_recolectados += 1
                recolecto = True
                if tablero_actual.infotrones_recolectados >= tablero_actual.infotrones_requeridos:
                    tablero_actual.salida_abierta = True
            if celda_dest == CELDA_SALIDA and tablero_actual.salida_abierta:
                completo_nivel = True
                tablero_actual.salida_alcanzada = True
            establecer_celda_segura(tablero_actual.grilla, pr, pc, CELDA_MURPHY)
            tablero_actual.murphy_fila, tablero_actual.murphy_col = pr, pc
            entro_portal = True
        else:
            establecer_celda_segura(tablero_actual.grilla, r_sig, c_sig, CELDA_MURPHY)
            tablero_actual.murphy_fila, tablero_actual.murphy_col = r_sig, c_sig
    else:
        establecer_celda_segura(tablero_actual.grilla, r_sig, c_sig, CELDA_MURPHY)
        tablero_actual.murphy_fila, tablero_actual.murphy_col = r_sig, c_sig

    tablero_actual.movimientos += 1
    if completo_nivel:
        tablero_actual.mensaje_estado = f"Nivel {tablero_actual.nivel_numero} completado con exito."
    elif entro_portal:
        tablero_actual.mensaje_estado = "Murphy cruzo un portal."
    elif recolecto:
        tablero_actual.mensaje_estado = (
            f"Infotron recolectado ({tablero_actual.infotrones_recolectados}/{tablero_actual.infotrones_requeridos})."
        )
    else:
        tablero_actual.mensaje_estado = f"Murphy avanzo hacia {direccion}."

    return ResultadoAccionMurphy(
        ok=True,
        accion="nivel_completado" if completo_nivel else ("portal" if entro_portal else "avanzar"),
        direccion=direccion,
        movio_murphy=True,
        empujo_zonk=False,
        recolecto_infotron=recolecto,
        entro_portal=entro_portal,
        murphy_eliminado=False,
        nivel_completado=completo_nivel,
        motivo=tablero_actual.mensaje_estado,
        tablero=asdict(tablero_actual),
    )


# ==============================================================================
# RUTAS HTTP DE LA PARTE 2 (ENTIDADES Y TABLERO BASE)
# ==============================================================================

@app.route("/parte-2", methods=["GET"])
@app.route("/juego/entidades", methods=["GET"])
def ruta_entidades_parte_2():
    """Devuelve el catalogo de entidades clasicas y reglas del tablero."""
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_SEGUNDA,
            "total_partes": TOTAL_PARTES,
            "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
            "entidades": {k: asdict(v) for k, v in CATALOGO_ENTIDADES_CLASICAS.items()},
            "direcciones_validas": list(DIRECCIONES_VALIDAS),
        }
    )


@app.route("/juego/tablero/prueba", methods=["POST", "GET"])
def ruta_tablero_prueba_parte_2():
    """Construye un tablero de prueba y aplica opcionalmente una direccion."""
    lineas_mapa: Optional[List[str]] = None
    direccion: Optional[str] = None
    titulo = "Tablero Prueba Parte 2"
    nivel = 1

    if request.method == "POST":
        datos = request.get_json(silent=True)
        if isinstance(datos, dict):
            if isinstance(datos.get("mapa"), list):
                lineas_mapa = [str(x) for x in datos.get("mapa")]
            elif isinstance(datos.get("mapa"), str):
                lineas_mapa = datos.get("mapa").splitlines()
            direccion = datos.get("direccion")
            titulo = str(datos.get("titulo") or titulo)
            nivel = parsear_entero_seguro(datos.get("nivel"), defecto=1, minimo=1)
    else:
        direccion = request.args.get("direccion")
        titulo = str(request.args.get("titulo") or titulo)
        nivel = parsear_entero_seguro(request.args.get("nivel"), defecto=1, minimo=1)

    mapa_base = lineas_mapa or [
        "############",
        "#M.:*..O..E#",
        "#..:::.....#",
        "#.....*..O.#",
        "############",
    ]
    tablero = construir_estado_tablero_desde_mapa(
        lineas_mapa=mapa_base,
        nivel_numero=nivel,
        titulo_nivel=titulo,
    )

    accion_res: Optional[Dict[str, Any]] = None
    if direccion:
        paso = ejecutar_paso_murphy(tablero, direccion)
        accion_res = asdict(paso)

    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_SEGUNDA,
            "tablero": asdict(tablero),
            "ultima_accion": accion_res,
        }
    )
# ==============================================================================
# MURPHY-CORE (SUPAPLEX RETRO CLONE) - PARTE 3 DE 7
# ==============================================================================
# Motor de gravedad clasica, rodadura lateral sobre piezas redondeadas
# (Zonks e Infotrones), caida en cadena, aplastamiento de Murphy y enemigos,
# y resolucion de ticks fisicos del tablero.
#
# Insercion: ARRIBA del bloque `if __name__ == "__main__":` de `app.py`
# (sin repetir `if __name__`).
# ==============================================================================

PARTE_TERCERA: int = 3


@dataclass
class EventoFisicoTick:
    tipo_evento: str
    fila_origen: int
    col_origen: int
    fila_destino: int
    col_destino: int
    entidad: str
    detalle: str


@dataclass
class ResultadoTickFisico:
    ok: bool
    ticks_ejecutados: int
    hubo_cambios: bool
    zonks_movidos: int
    infotrones_movidos: int
    aplastamientos_enemigos: int
    murphy_aplastado: bool
    eventos: List[Dict[str, Any]]
    tablero: Dict[str, Any]


def _es_soporte_solido_para_caida(codigo: str) -> bool:
    """Determina si una celda impide que un Zonk o Infotron siga cayendo."""
    return codigo in (
        CELDA_MURO,
        CELDA_MURO_DORADO,
        CELDA_BASE,
        CELDA_ZONK,
        CELDA_INFOTRON,
        CELDA_MURPHY,
        CELDA_SALIDA,
        CELDA_PORTAL,
    )


def _puede_rodar_desde_celda(codigo: str) -> bool:
    """En Supaplex, Zonks e Infotrones ruedan sobre superficies redondeadas."""
    return codigo in ENTIDADES_REDONDEADAS_PARA_RODAR


def _eliminar_enemigo_en_coordenada(
    tablero: EstadoTableroSupaplex,
    fila: int,
    col: int,
) -> Optional[str]:
    """Marca como eliminado un enemigo en `(fila, col)` y retorna su tipo."""
    tipo_eliminado: Optional[str] = None
    for enemigo in tablero.enemigos:
        if (
            bool(enemigo.get("vivo", True))
            and int(enemigo.get("fila", -1)) == fila
            and int(enemigo.get("columna", -1)) == col
        ):
            enemigo["vivo"] = False
            tipo_eliminado = str(enemigo.get("tipo") or CELDA_SNIK_SNAK)
            tablero.enemigos_eliminados += 1
            break
    return tipo_eliminado


def _aplicar_aplastamiento_en_destino(
    tablero: EstadoTableroSupaplex,
    entidad_cayendo: str,
    fila_dest: int,
    col_dest: int,
    eventos: List[EventoFisicoTick],
) -> Tuple[bool, int, int]:
    """Resuelve aplastamiento sobre Murphy o enemigos cuando una pieza cae."""
    celda_actual_dest = obtener_celda_segura(tablero.grilla, fila_dest, col_dest)
    murphy_aplastado = False
    zonks_mov = 0
    infos_mov = 0

    if celda_actual_dest == CELDA_MURPHY or (
        tablero.murphy_vivo and tablero.murphy_fila == fila_dest and tablero.murphy_col == col_dest
    ):
        tablero.murphy_vivo = False
        murphy_aplastado = True
        tablero.mensaje_estado = f"Murphy fue aplastado por un {entidad_cayendo}."
        eventos.append(
            EventoFisicoTick(
                tipo_evento="aplastamiento_murphy",
                fila_origen=fila_dest - 1,
                col_origen=col_dest,
                fila_destino=fila_dest,
                col_destino=col_dest,
                entidad=entidad_cayendo,
                detalle="Murphy quedo bajo la trayectoria de caida.",
            )
        )

    if celda_actual_dest in ENEMIGOS_MOVILES:
        tipo_enemigo = _eliminar_enemigo_en_coordenada(tablero, fila_dest, col_dest) or celda_actual_dest
        if tipo_enemigo == CELDA_ELECTRON:
            establecer_celda_segura(tablero.grilla, fila_dest, col_dest, CELDA_INFOTRON)
            infos_mov += 1
            detalle_muerte = "Electron destruido y convertido en Infotron."
        else:
            establecer_celda_segura(tablero.grilla, fila_dest, col_dest, entidad_cayendo)
            if entidad_cayendo == CELDA_ZONK:
                zonks_mov += 1
            else:
                infos_mov += 1
            detalle_muerte = f"Enemigo {tipo_enemigo} aplastado."

        eventos.append(
            EventoFisicoTick(
                tipo_evento="aplastamiento_enemigo",
                fila_origen=fila_dest - 1,
                col_origen=col_dest,
                fila_destino=fila_dest,
                col_destino=col_dest,
                entidad=entidad_cayendo,
                detalle=detalle_muerte,
            )
        )
        return murphy_aplastado, zonks_mov, infos_mov

    establecer_celda_segura(tablero.grilla, fila_dest, col_dest, entidad_cayendo)
    if entidad_cayendo == CELDA_ZONK:
        zonks_mov += 1
        tablero.zonks_caidos += 1
    elif entidad_cayendo == CELDA_INFOTRON:
        infos_mov += 1

    return murphy_aplastado, zonks_mov, infos_mov


def _intentar_rodar_pieza(
    tablero: EstadoTableroSupaplex,
    fila: int,
    col: int,
    entidad: str,
    marcado_movido: List[List[bool]],
    eventos: List[EventoFisicoTick],
) -> Tuple[bool, int, int, bool]:
    """Intenta hacer rodar un Zonk o Infotron hacia izquierda o derecha."""
    soporte_abajo = obtener_celda_segura(tablero.grilla, fila + 1, col)
    if not _puede_rodar_desde_celda(soporte_abajo):
        return False, 0, 0, False

    for dc_lado in (-1, 1):
        col_lado = col + dc_lado
        if not dentro_de_tablero(fila, col_lado, tablero.filas, tablero.columnas):
            continue

        celda_lado = obtener_celda_segura(tablero.grilla, fila, col_lado)
        celda_diagonal_abajo = obtener_celda_segura(tablero.grilla, fila + 1, col_lado)

        if celda_lado == CELDA_VACIO and celda_diagonal_abajo == CELDA_VACIO:
            establecer_celda_segura(tablero.grilla, fila, col, CELDA_VACIO)
            establecer_celda_segura(tablero.grilla, fila, col_lado, entidad)
            marcado_movido[fila][col_lado] = True

            direccion_txt = "IZQUIERDA" if dc_lado < 0 else "DERECHA"
            eventos.append(
                EventoFisicoTick(
                    tipo_evento="rodadura_lateral",
                    fila_origen=fila,
                    col_origen=col,
                    fila_destino=fila,
                    col_destino=col_lado,
                    entidad=entidad,
                    detalle=f"{entidad} rodo hacia {direccion_txt} sobre {soporte_abajo}.",
                )
            )
            z_inc = 1 if entidad == CELDA_ZONK else 0
            i_inc = 1 if entidad == CELDA_INFOTRON else 0
            return True, z_inc, i_inc, False

    return False, 0, 0, False


def ejecutar_tick_fisico_tablero(
    tablero: EstadoTableroSupaplex,
    pasos: int = 1,
) -> ResultadoTickFisico:
    """Avanza uno o varios ticks de gravedad, rodadura y aplastamiento."""
    pasos_seguros = parsear_entero_seguro(pasos, defecto=1, minimo=1, maximo=128)
    eventos_totales: List[Dict[str, Any]] = []

    ticks_reales = 0
    hubo_cambios_global = False
    total_zonks = 0
    total_infos = 0
    total_aplastamientos = 0
    murphy_aplastado_global = False

    for _ in range(pasos_seguros):
        ticks_reales += 1
        cambio_en_tick = False
        marcado_movido = [[False for _ in range(tablero.columnas)] for _ in range(tablero.filas)]

        # Recorremos de abajo hacia arriba para resolver caidas de forma ordenada
        for r in range(tablero.filas - 2, -1, -1):
            for c in range(tablero.columnas):
                if marcado_movido[r][c]:
                    continue

                entidad = obtener_celda_segura(tablero.grilla, r, c)
                if entidad not in ENTIDADES_QUE_CAEN_POR_GRAVEDAD:
                    continue

                celda_abajo = obtener_celda_segura(tablero.grilla, r + 1, c)
                if celda_abajo == CELDA_VACIO:
                    establecer_celda_segura(tablero.grilla, r, c, CELDA_VACIO)
                    aplasto_m, z_m, i_m = _aplicar_aplastamiento_en_destino(
                        tablero=tablero,
                        entidad_cayendo=entidad,
                        fila_dest=r + 1,
                        col_dest=c,
                        eventos=[],
                    )
                    if aplasto_m:
                        murphy_aplastado_global = True
                    if celda_abajo != CELDA_VACIO:
                        total_aplastamientos += 1
                    total_zonks += z_m
                    total_infos += i_m
                    marcado_movido[r + 1][c] = True
                    cambio_en_tick = True
                    eventos_totales.append(
                        asdict(
                            EventoFisicoTick(
                                tipo_evento="caida_gravedad",
                                fila_origen=r,
                                col_origen=c,
                                fila_destino=r + 1,
                                col_destino=c,
                                entidad=entidad,
                                detalle=f"{entidad} cayo una celda por gravedad.",
                            )
                        )
                    )
                elif celda_abajo in ENEMIGOS_MOVILES:
                    establecer_celda_segura(tablero.grilla, r, c, CELDA_VACIO)
                    aplasto_m, z_m, i_m = _aplicar_aplastamiento_en_destino(
                        tablero=tablero,
                        entidad_cayendo=entidad,
                        fila_dest=r + 1,
                        col_dest=c,
                        eventos=[],
                    )
                    if aplasto_m:
                        murphy_aplastado_global = True
                    total_aplastamientos += 1
                    total_zonks += z_m
                    total_infos += i_m
                    marcado_movido[r + 1][c] = True
                    cambio_en_tick = True
                    eventos_totales.append(
                        asdict(
                            EventoFisicoTick(
                                tipo_evento="aplastamiento_enemigo",
                                fila_origen=r,
                                col_origen=c,
                                fila_destino=r + 1,
                                col_destino=c,
                                entidad=entidad,
                                detalle=f"{entidad} aplasto un enemigo en ({r + 1}, {c}).",
                            )
                        )
                    )
                else:
                    ev_rodar: List[EventoFisicoTick] = []
                    rodo, z_r, i_r, aplasto_r = _intentar_rodar_pieza(
                        tablero=tablero,
                        fila=r,
                        col=c,
                        entidad=entidad,
                        marcado_movido=marcado_movido,
                        eventos=ev_rodar,
                    )
                    if rodo:
                        cambio_en_tick = True
                        total_zonks += z_r
                        total_infos += i_r
                        if aplasto_r:
                            murphy_aplastado_global = True
                        for ev in ev_rodar:
                            eventos_totales.append(asdict(ev))

        if cambio_en_tick:
            hubo_cambios_global = True
        else:
            break

    return ResultadoTickFisico(
        ok=True,
        ticks_ejecutados=ticks_reales,
        hubo_cambios=hubo_cambios_global,
        zonks_movidos=total_zonks,
        infotrones_movidos=total_infos,
        aplastamientos_enemigos=total_aplastamientos,
        murphy_aplastado=murphy_aplastado_global,
        eventos=eventos_totales,
        tablero=asdict(tablero),
    )


# ==============================================================================
# RUTAS HTTP DE LA PARTE 3 (MOTOR DE GRAVEDAD Y RODADURA)
# ==============================================================================

@app.route("/parte-3", methods=["GET"])
@app.route("/juego/fisica/estado", methods=["GET"])
def ruta_fisica_estado_parte_3():
    """Describe las reglas activas de gravedad, rodadura y aplastamiento."""
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_TERCERA,
            "total_partes": TOTAL_PARTES,
            "entidades_gravedad": list(ENTIDADES_QUE_CAEN_POR_GRAVEDAD),
            "entidades_rodadura": list(ENTIDADES_REDONDEADAS_PARA_RODAR),
            "rutas_parte_3": [
                "/parte-3",
                "/juego/fisica/estado",
                "/juego/fisica/tick",
            ],
        }
    )


@app.route("/juego/fisica/tick", methods=["POST", "GET"])
def ruta_fisica_tick_parte_3():
    """Ejecuta ticks fisicos sobre un tablero enviado o uno de prueba."""
    pasos = 1
    tablero_dict: Optional[Dict[str, Any]] = None
    lineas_mapa: Optional[List[str]] = None

    if request.method == "POST":
        datos = request.get_json(silent=True)
        if isinstance(datos, dict):
            pasos = parsear_entero_seguro(datos.get("pasos"), defecto=1, minimo=1, maximo=128)
            if isinstance(datos.get("tablero"), dict):
                tablero_dict = datos.get("tablero")
            elif isinstance(datos.get("mapa"), list):
                lineas_mapa = [str(x) for x in datos.get("mapa")]
            elif isinstance(datos.get("mapa"), str):
                lineas_mapa = datos.get("mapa").splitlines()
    else:
        pasos = parsear_entero_seguro(request.args.get("pasos"), defecto=1, minimo=1, maximo=128)

    if tablero_dict is not None:
        tablero = clonar_estado_tablero(tablero_dict)
    else:
        mapa_defecto = lineas_mapa or [
            "##########",
            "#M..O....#",
            "#...O..*.#",
            "#..:::...#",
            "##########",
        ]
        tablero = construir_estado_tablero_desde_mapa(
            lineas_mapa=mapa_defecto,
            nivel_numero=1,
            titulo_nivel="Simulacion Gravedad Parte 3",
        )

    resultado = ejecutar_tick_fisico_tablero(tablero=tablero, pasos=pasos)
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_TERCERA,
            "resultado_fisica": asdict(resultado),
        }
    )
# ==============================================================================
# MURPHY-CORE (SUPAPLEX RETRO CLONE) - PARTE 4 DE 7
# ==============================================================================
# Comportamiento de enemigos clasicos (Snik Snak y Electron), giro y
# patrullaje sobre celdas libres, colision directa con Murphy, apertura
# automatica de la salida al alcanzar los Infotrones requeridos, evaluacion
# de victoria/derrota y avance integrado de turno (Murphy + Enemigos + Fisica).
#
# Insercion: ARRIBA del bloque `if __name__ == "__main__":` de `app.py`
# (sin repetir `if __name__`).
# ==============================================================================

PARTE_CUARTA: int = 4

ORDEN_SENTIDO_HORARIO: Tuple[str, ...] = ("UP", "RIGHT", "DOWN", "LEFT")
ORDEN_SENTIDO_ANTIHORARIO: Tuple[str, ...] = ("UP", "LEFT", "DOWN", "RIGHT")


@dataclass
class ResultadoTurnoEnemigos:
    enemigos_evaluados: int
    enemigos_movidos: int
    murphy_eliminado_por_enemigo: bool
    detalles_movimiento: List[Dict[str, Any]]


@dataclass
class ResultadoTurnoCompletoSupaplex:
    ok: bool
    estado_nivel: str
    accion_murphy: Dict[str, Any]
    resultado_enemigos: Dict[str, Any]
    resultado_fisica: Dict[str, Any]
    salida_abierta: bool
    nivel_completado: bool
    murphy_vivo: bool
    resumen_turno: str
    tablero: Dict[str, Any]


def _rotar_direccion(direccion_actual: str, sentido: str, pasos_rotacion: int = 1) -> str:
    """Rota una direccion cardinal en sentido horario o antihorario."""
    base = normalizar_direccion_murphy(direccion_actual) or "RIGHT"
    ciclo = ORDEN_SENTIDO_HORARIO if str(sentido).upper() == "HORARIO" else ORDEN_SENTIDO_ANTIHORARIO
    idx = ciclo.index(base) if base in ciclo else 0
    return ciclo[(idx + pasos_rotacion) % len(ciclo)]


def _candidatos_direccion_enemigo(enemigo: Dict[str, Any]) -> List[str]:
    """Genera el orden de direcciones a probar para Snik Snak o Electron."""
    tipo = str(enemigo.get("tipo") or CELDA_SNIK_SNAK)
    dir_actual = normalizar_direccion_murphy(enemigo.get("direccion")) or "LEFT"
    giro_pref = str(enemigo.get("giro_preferido") or "").upper()

    if not giro_pref:
        giro_pref = "ANTIHORARIO" if tipo == CELDA_SNIK_SNAK else "HORARIO"

    # En Supaplex, Snik Snak tiende a girar a la izquierda y Electron a la derecha
    primer_giro = _rotar_direccion(dir_actual, giro_pref, 1)
    opuesto = _rotar_direccion(dir_actual, giro_pref, 3)
    reversa = _rotar_direccion(dir_actual, giro_pref, 2)

    candidatos: List[str] = []
    for d in (primer_giro, dir_actual, opuesto, reversa):
        if d not in candidatos:
            candidatos.append(d)
    return candidatos


def _actualizar_estado_salida_tablero(tablero: EstadoTableroSupaplex) -> bool:
    """Abre la salida si se cumple el requisito de Infotrones recolectados."""
    if tablero.infotrones_recolectados >= tablero.infotrones_requeridos:
        tablero.salida_abierta = True
    return tablero.salida_abierta


def _evaluar_estado_global_nivel(tablero: EstadoTableroSupaplex) -> str:
    """Devuelve el estado actual del nivel ('completado', 'derrota', 'en_curso')."""
    if tablero.salida_alcanzada:
        return "completado"
    if not tablero.murphy_vivo:
        return "derrota"
    return "en_curso"


def ejecutar_paso_enemigos_tablero(
    tablero: EstadoTableroSupaplex,
) -> ResultadoTurnoEnemigos:
    """Mueve los enemigos activos sobre celdas vacias y detecta colision con Murphy."""
    if not tablero.murphy_vivo or tablero.salida_alcanzada:
        return ResultadoTurnoEnemigos(
            enemigos_evaluados=len(tablero.enemigos),
            enemigos_movidos=0,
            murphy_eliminado_por_enemigo=False,
            detalles_movimiento=[],
        )

    evaluados = 0
    movidos = 0
    murphy_muerto = False
    detalles: List[Dict[str, Any]] = []

    for enemigo in tablero.enemigos:
        if not bool(enemigo.get("vivo", True)):
            continue

        evaluados += 1
        tipo = str(enemigo.get("tipo") or CELDA_SNIK_SNAK)
        r_act = parsear_entero_seguro(enemigo.get("fila"), defecto=0, minimo=0)
        c_act = parsear_entero_seguro(enemigo.get("columna"), defecto=0, minimo=0)

        # Verificar si la celda actual del enemigo fue sobreescrita por gravedad/fisica
        celda_en_pos = obtener_celda_segura(tablero.grilla, r_act, c_act)
        if celda_en_pos != tipo:
            enemigo["vivo"] = False
            detalles.append(
                {
                    "id_enemigo": enemigo.get("id_enemigo"),
                    "tipo": tipo,
                    "estado": "eliminado_por_entorno",
                    "fila": r_act,
                    "columna": c_act,
                }
            )
            continue

        cooldown = parsear_entero_seguro(enemigo.get("cooldown_paso"), defecto=0, minimo=0)
        if cooldown > 0:
            enemigo["cooldown_paso"] = cooldown - 1
            detalles.append(
                {
                    "id_enemigo": enemigo.get("id_enemigo"),
                    "tipo": tipo,
                    "estado": "espera_cooldown",
                    "fila": r_act,
                    "columna": c_act,
                }
            )
            continue

        movido_este = False
        for cand_dir in _candidatos_direccion_enemigo(enemigo):
            dr, dc = DELTAS_DIRECCION[cand_dir]
            r_sig, c_sig = r_act + dr, c_act + dc
            if not dentro_de_tablero(r_sig, c_sig, tablero.filas, tablero.columnas):
                continue

            celda_sig = obtener_celda_segura(tablero.grilla, r_sig, c_sig)
            if celda_sig == CELDA_MURPHY or (
                tablero.murphy_vivo and tablero.murphy_fila == r_sig and tablero.murphy_col == c_sig
            ):
                establecer_celda_segura(tablero.grilla, r_act, c_act, CELDA_VACIO)
                establecer_celda_segura(tablero.grilla, r_sig, c_sig, tipo)
                enemigo["fila"] = r_sig
                enemigo["columna"] = c_sig
                enemigo["direccion"] = cand_dir
                tablero.murphy_vivo = False
                tablero.mensaje_estado = f"Un enemigo ({tipo}) atrapo a Murphy."
                murphy_muerto = True
                movidos += 1
                movido_este = True
                detalles.append(
                    {
                        "id_enemigo": enemigo.get("id_enemigo"),
                        "tipo": tipo,
                        "estado": "atrapo_a_murphy",
                        "desde": [r_act, c_act],
                        "hacia": [r_sig, c_sig],
                        "direccion": cand_dir,
                    }
                )
                break

            if celda_sig == CELDA_VACIO:
                establecer_celda_segura(tablero.grilla, r_act, c_act, CELDA_VACIO)
                establecer_celda_segura(tablero.grilla, r_sig, c_sig, tipo)
                enemigo["fila"] = r_sig
                enemigo["columna"] = c_sig
                enemigo["direccion"] = cand_dir
                enemigo["cooldown_paso"] = 1 if tipo == CELDA_SNIK_SNAK else 0
                movidos += 1
                movido_este = True
                detalles.append(
                    {
                        "id_enemigo": enemigo.get("id_enemigo"),
                        "tipo": tipo,
                        "estado": "avanza",
                        "desde": [r_act, c_act],
                        "hacia": [r_sig, c_sig],
                        "direccion": cand_dir,
                    }
                )
                break

        if not movido_este:
            detalles.append(
                {
                    "id_enemigo": enemigo.get("id_enemigo"),
                    "tipo": tipo,
                    "estado": "bloqueado",
                    "fila": r_act,
                    "columna": c_act,
                }
            )

        if murphy_muerto:
            break

    return ResultadoTurnoEnemigos(
        enemigos_evaluados=evaluados,
        enemigos_movidos=movidos,
        murphy_eliminado_por_enemigo=murphy_muerto,
        detalles_movimiento=detalles,
    )


def ejecutar_turno_completo_supaplex(
    tablero: EstadoTableroSupaplex,
    direccion_raw: Any,
    ticks_fisica: int = 2,
) -> ResultadoTurnoCompletoSupaplex:
    """Ejecuta un ciclo completo: accion de Murphy -> gravedad/fisica -> enemigos -> gravedad."""
    _actualizar_estado_salida_tablero(tablero)
    res_murphy = ejecutar_paso_murphy(tablero, direccion_raw)
    _actualizar_estado_salida_tablero(tablero)

    res_fisica_1 = ejecutar_tick_fisico_tablero(tablero, pasos=ticks_fisica)
    _actualizar_estado_salida_tablero(tablero)

    res_enemigos = ejecutar_paso_enemigos_tablero(tablero)
    _actualizar_estado_salida_tablero(tablero)

    res_fisica_2 = ejecutar_tick_fisico_tablero(tablero, pasos=1)
    _actualizar_estado_salida_tablero(tablero)

    fisica_combinada = {
        "ticks_ejecutados": int(res_fisica_1.ticks_ejecutados) + int(res_fisica_2.ticks_ejecutados),
        "hubo_cambios": bool(res_fisica_1.hubo_cambios or res_fisica_2.hubo_cambios),
        "zonks_movidos": int(res_fisica_1.zonks_movidos) + int(res_fisica_2.zonks_movidos),
        "infotrones_movidos": int(res_fisica_1.infotrones_movidos) + int(res_fisica_2.infotrones_movidos),
        "aplastamientos_enemigos": int(res_fisica_1.aplastamientos_enemigos)
        + int(res_fisica_2.aplastamientos_enemigos),
        "murphy_aplastado": bool(res_fisica_1.murphy_aplastado or res_fisica_2.murphy_aplastado),
        "eventos": list(res_fisica_1.eventos) + list(res_fisica_2.eventos),
    }

    estado_nivel = _evaluar_estado_global_nivel(tablero)
    if estado_nivel == "completado":
        resumen = f"Nivel {tablero.nivel_numero} completado en {tablero.movimientos} movimientos."
    elif estado_nivel == "derrota":
        resumen = f"Turno finalizado con derrota: {tablero.mensaje_estado}"
    else:
        resumen = (
            f"Turno OK | Movs={tablero.movimientos} | "
            f"Infotrones={tablero.infotrones_recolectados}/{tablero.infotrones_requeridos} | "
            f"Salida={'ABIERTA' if tablero.salida_abierta else 'CERRADA'}"
        )

    return ResultadoTurnoCompletoSupaplex(
        ok=bool(res_murphy.ok or res_enemigos.enemigos_movidos > 0 or fisica_combinada["hubo_cambios"]),
        estado_nivel=estado_nivel,
        accion_murphy=asdict(res_murphy),
        resultado_enemigos=asdict(res_enemigos),
        resultado_fisica=fisica_combinada,
        salida_abierta=tablero.salida_abierta,
        nivel_completado=tablero.salida_alcanzada,
        murphy_vivo=tablero.murphy_vivo,
        resumen_turno=resumen,
        tablero=asdict(tablero),
    )


# ==============================================================================
# RUTAS HTTP DE LA PARTE 4 (ENEMIGOS, SALIDA Y TURNO INTEGRADO)
# ==============================================================================

@app.route("/parte-4", methods=["GET"])
@app.route("/juego/enemigos/estado", methods=["GET"])
def ruta_enemigos_estado_parte_4():
    """Devuelve reglas de enemigos clasicos y rutas del turno integrado."""
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_CUARTA,
            "total_partes": TOTAL_PARTES,
            "enemigos_soportados": list(ENEMIGOS_MOVILES),
            "sentidos_giro": {
                CELDA_SNIK_SNAK: "ANTIHORARIO",
                CELDA_ELECTRON: "HORARIO",
            },
            "rutas_parte_4": [
                "/parte-4",
                "/juego/enemigos/estado",
                "/juego/turno",
            ],
        }
    )


@app.route("/juego/turno", methods=["POST", "GET"])
def ruta_turno_integrado_parte_4():
    """Ejecuta un turno integrado de Supaplex sobre un tablero enviado o base."""
    direccion = "RIGHT"
    ticks_fisica = 2
    tablero_dict: Optional[Dict[str, Any]] = None
    lineas_mapa: Optional[List[str]] = None

    if request.method == "POST":
        datos = request.get_json(silent=True)
        if isinstance(datos, dict):
            direccion = str(datos.get("direccion") or "RIGHT")
            ticks_fisica = parsear_entero_seguro(datos.get("ticks_fisica"), defecto=2, minimo=1, maximo=32)
            if isinstance(datos.get("tablero"), dict):
                tablero_dict = datos.get("tablero")
            elif isinstance(datos.get("mapa"), list):
                lineas_mapa = [str(x) for x in datos.get("mapa")]
            elif isinstance(datos.get("mapa"), str):
                lineas_mapa = datos.get("mapa").splitlines()
    else:
        direccion = str(request.args.get("direccion") or "RIGHT")
        ticks_fisica = parsear_entero_seguro(request.args.get("ticks_fisica"), defecto=2, minimo=1, maximo=32)

    if tablero_dict is not None:
        tablero = clonar_estado_tablero(tablero_dict)
    else:
        mapa_turno = lineas_mapa or [
            "##############",
            "#M..:*..O..*E#",
            "#..:::...S...#",
            "#.....*..O.X.#",
            "##############",
        ]
        tablero = construir_estado_tablero_desde_mapa(
            lineas_mapa=mapa_turno,
            nivel_numero=1,
            titulo_nivel="Turno Integrado Parte 4",
        )

    turno = ejecutar_turno_completo_supaplex(
        tablero=tablero,
        direccion_raw=direccion,
        ticks_fisica=ticks_fisica,
    )
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_CUARTA,
            "turno": asdict(turno),
        }
    )
# ==============================================================================
# MURPHY-CORE (SUPAPLEX RETRO CLONE) - PARTE 5 DE 7
# ==============================================================================
# Catalogo amplio y variado de niveles clasicos/recreados estilo Supaplex con
# TODOS los niveles desbloqueados desde el primer momento, validacion de mapas,
# generacion de tableros iniciales, inspeccion de niveles, navegacion libre
# entre niveles y rutas HTTP de catalogo/carga.
#
# Insercion: ARRIBA del bloque `if __name__ == "__main__":` de `app.py`
# (sin repetir `if __name__`).
# ==============================================================================

PARTE_QUINTA: int = 5
TOTAL_NIVELES_CATALOGO: int = 12


@dataclass
class DefinicionNivelSupaplex:
    numero: int
    codigo: str
    titulo: str
    dificultad: str
    pista_clasica: str
    infotrones_requeridos_sugeridos: Optional[int]
    desbloqueado: bool
    lineas_mapa: List[str]


@dataclass
class ResumenNivelCatalogo:
    numero: int
    codigo: str
    titulo: str
    dificultad: str
    desbloqueado: bool
    filas: int
    columnas: int
    infotrones_en_mapa: int
    infotrones_requeridos: int
    zonks_en_mapa: int
    enemigos_en_mapa: int
    portales_en_mapa: int
    pista_clasica: str


def _crear_catalogo_niveles_supaplex() -> Dict[int, DefinicionNivelSupaplex]:
    """Construye el catalogo de niveles con acceso libre desde el inicio."""
    niveles_raw: List[Tuple[int, str, str, str, str, Optional[int], List[str]]] = [
        (
            1,
            "LVL-01",
            "Inicio del Circuito",
            "Clasico Inicial",
            "Limpia la base con cuidado, recoge los Infotrones y evita dejar Zonks sueltos sobre tu cabeza.",
            3,
            [
                "################",
                "#M..:*..:*..*..#",
                "#..:::..:::..E.#",
                "#....O....O....#",
                "#..*...::...*..#",
                "################",
            ],
        ),
        (
            2,
            "LVL-02",
            "Caida y Rodadura",
            "Clasico Inicial",
            "Los Zonks e Infotrones ruedan hacia los lados libres si estan sobre otro Zonk o Infotron.",
            4,
            [
                "################",
                "#M...#...*...E.#",
                "#....#..O#.....#",
                "#..*....O....*.#",
                "#..::..OO..::..#",
                "#.....*..*.....#",
                "################",
            ],
        ),
        (
            3,
            "LVL-03",
            "Pasillo de Snik Snaks",
            "Intermedio",
            "Observa el patron de giro de los Snik Snaks o dejales caer un Zonk encima.",
            4,
            [
                "##################",
                "#M..::...O....*..#",
                "#..::..#####..::.#",
                "#..*...#...#..*..#",
                "#......# S #.....#",
                "#..::..#####..E..#",
                "##################",
            ],
        ),
        (
            4,
            "LVL-04",
            "Nucleo de Electrones",
            "Intermedio",
            "Al aplastar un Electron con un Zonk o Infotron, suele transformarse en un Infotron extra.",
            5,
            [
                "##################",
                "#M...*..O..*...E.#",
                "#..====...====...#",
                "#..*....X....*...#",
                "#..:::.....:::...#",
                "#....O..*..O.....#",
                "##################",
            ],
        ),
        (
            5,
            "LVL-05",
            "Puertos de Memoria",
            "Intermedio",
            "Cruza los portales (P) para saltar entre sectores del tablero y completar los Infotrones.",
            5,
            [
                "##################",
                "#M..P..::...*..E.#",
                "#.....O..##..O...#",
                "#..*.....##...*..#",
                "#..:::.......P...#",
                "#.....*..O..*....#",
                "##################",
            ],
        ),
        (
            6,
            "LVL-06",
            "Avalancha Controlada",
            "Avanzado",
            "No retires el soporte inferior de una columna de Zonks sin tener salida lateral.",
            6,
            [
                "####################",
                "#M...O..O..O...*..E#",
                "#....O..O..O...::..#",
                "#..*...........*...#",
                "#..:::..####..:::..#",
                "#.......#  #.......#",
                "#..*....#  #..*....#",
                "####################",
            ],
        ),
        (
            7,
            "LVL-07",
            "Laberinto de Datos",
            "Avanzado",
            "Planifica el orden de limpieza de la base para no encerrar los ultimos Infotrones.",
            6,
            [
                "####################",
                "#M..::...*...::..E.#",
                "#..#..=====..#..*..#",
                "#..#..*...*..#..::.#",
                "#..===..O..===.....#",
                "#..*....S....*..O..#",
                "#..:::.......:::...#",
                "####################",
            ],
        ),
        (
            8,
            "LVL-08",
            "Doble Patrulla",
            "Avanzado",
            "Combina empuje horizontal de Zonks con gravedad para limpiar ambos enemigos.",
            6,
            [
                "####################",
                "#M...*..O...*...E..#",
                "#..:::......:::....#",
                "#.....S...X........#",
                "#..====.....====...#",
                "#..*...O...O...*...#",
                "#..:::.........:::..#",
                "####################",
            ],
        ),
        (
            9,
            "LVL-09",
            "Camara de Portales",
            "Experto",
            "Usa los portales con precision y revisa donde caes para evitar quedar bloqueado.",
            7,
            [
                "######################",
                "#M..P...*...O....*..E#",
                "#......###...###.....#",
                "#..*...#P#...#S#..*..#",
                "#..:::...........:::..#",
                "#....O..*..X..*..O...#",
                "#..:::...........:::..#",
                "######################",
            ],
        ),
        (
            10,
            "LVL-10",
            "Reactor de Infotrones",
            "Experto",
            "Hay varios Infotrones en juego; recoge al menos los requeridos y abre la salida.",
            7,
            [
                "######################",
                "#M..*..O..*..O..*..E.#",
                "#..:::...:::...:::...#",
                "#.....#..*..#..*.....#",
                "#..*..#..O..#..*..S..#",
                "#..===.......===..O..#",
                "#.....*..X..*.....*..#",
                "######################",
            ],
        ),
        (
            11,
            "LVL-11",
            "Boveda Clasica",
            "Experto",
            "Cada movimiento cuenta: mide la caida de los Zonks antes de abrir paso.",
            8,
            [
                "########################",
                "#M..:::...*...O....*..E#",
                "#..#..#..:::..#..:::...#",
                "#..#..*.......*..O.....#",
                "#..===..#####..===..S..#",
                "#..*....# P #...*..X...#",
                "#..:::..#####..:::..O..#",
                "#.....*.......*.....*..#",
                "########################",
            ],
        ),
        (
            12,
            "LVL-12",
            "Nucleo Final Murphy",
            "Maestro Retro",
            "Nivel sintetico final: gravedad, rodadura, enemigos y portales en un mismo tablero.",
            8,
            [
                "########################",
                "#M..*..O..*...P....*..E#",
                "#..:::..:::..###..:::..#",
                "#....O......# P #..O...#",
                "#..*...====..###..===..#",
                "#..:::..S...*...X...*..#",
                "#....O..:::.....:::..O.#",
                "#..*.......*..O....*...#",
                "########################",
            ],
        ),
    ]

    catalogo: Dict[int, DefinicionNivelSupaplex] = {}
    for num, cod, tit, dif, pista, req, mapa in niveles_raw:
        catalogo[num] = DefinicionNivelSupaplex(
            numero=num,
            codigo=cod,
            titulo=tit,
            dificultad=dif,
            pista_clasica=pista,
            infotrones_requeridos_sugeridos=req,
            desbloqueado=TODOS_LOS_NIVELES_DESBLOQUEADOS,
            lineas_mapa=list(mapa),
        )
    return catalogo


CATALOGO_NIVELES_SUPAPLEX: Dict[int, DefinicionNivelSupaplex] = _crear_catalogo_niveles_supaplex()


# ==============================================================================
# FUNCIONES DE CONSULTA, VALIDACION Y CARGA DE NIVELES (PARTE 5)
# ==============================================================================

def obtener_definicion_nivel_supaplex(numero_nivel: Any) -> DefinicionNivelSupaplex:
    """Obtiene una definicion de nivel valida; si excede el rango, cicla en modulo."""
    n_req = parsear_entero_seguro(numero_nivel, defecto=1, minimo=1)
    total = len(CATALOGO_NIVELES_SUPAPLEX)
    if total <= 0:
        return DefinicionNivelSupaplex(
            numero=1,
            codigo="LVL-01",
            titulo="Nivel Base",
            dificultad="Clasico Inicial",
            pista_clasica="Recolecta los Infotrones y ve a la salida.",
            infotrones_requeridos_sugeridos=1,
            desbloqueado=True,
            lineas_mapa=["######", "#M.*E#", "######"],
        )
    numero_mapeado = ((n_req - 1) % total) + 1
    base = CATALOGO_NIVELES_SUPAPLEX[numero_mapeado]
    if n_req == numero_mapeado:
        return base

    return DefinicionNivelSupaplex(
        numero=n_req,
        codigo=f"LVL-{n_req:02d}",
        titulo=f"{base.titulo} (Ciclo {((n_req - 1) // total) + 1})",
        dificultad=base.dificultad,
        pista_clasica=base.pista_clasica,
        infotrones_requeridos_sugeridos=base.infotrones_requeridos_sugeridos,
        desbloqueado=TODOS_LOS_NIVELES_DESBLOQUEADOS,
        lineas_mapa=list(base.lineas_mapa),
    )


def cargar_tablero_nivel_supaplex(numero_nivel: Any = 1) -> Tuple[DefinicionNivelSupaplex, EstadoTableroSupaplex]:
    """Instancia el estado inicial de tablero para el nivel solicitado."""
    definicion = obtener_definicion_nivel_supaplex(numero_nivel)
    tablero = construir_estado_tablero_desde_mapa(
        lineas_mapa=definicion.lineas_mapa,
        nivel_numero=definicion.numero,
        titulo_nivel=definicion.titulo,
        infotrones_requeridos=definicion.infotrones_requeridos_sugeridos,
    )
    return definicion, tablero


def construir_resumen_nivel_catalogo(definicion: DefinicionNivelSupaplex) -> ResumenNivelCatalogo:
    """Calcula metricas descriptivas de un nivel a partir de su estado inicial."""
    _, tablero = cargar_tablero_nivel_supaplex(definicion.numero)
    inf_mapa = 0
    zonks_mapa = 0
    for fila in tablero.grilla:
        for celda in fila:
            if celda == CELDA_INFOTRON:
                inf_mapa += 1
            elif celda == CELDA_ZONK:
                zonks_mapa += 1

    enemigos_vivos = sum(1 for e in tablero.enemigos if bool(e.get("vivo", True)))
    return ResumenNivelCatalogo(
        numero=definicion.numero,
        codigo=definicion.codigo,
        titulo=definicion.titulo,
        dificultad=definicion.dificultad,
        desbloqueado=TODOS_LOS_NIVELES_DESBLOQUEADOS,
        filas=tablero.filas,
        columnas=tablero.columnas,
        infotrones_en_mapa=inf_mapa,
        infotrones_requeridos=tablero.infotrones_requeridos,
        zonks_en_mapa=zonks_mapa,
        enemigos_en_mapa=enemigos_vivos,
        portales_en_mapa=len(tablero.portales),
        pista_clasica=definicion.pista_clasica,
    )


def listar_niveles_supaplex() -> List[Dict[str, Any]]:
    """Devuelve el catalogo completo de niveles con todos desbloqueados."""
    resumenes: List[Dict[str, Any]] = []
    for num in sorted(CATALOGO_NIVELES_SUPAPLEX.keys()):
        resumenes.append(asdict(construir_resumen_nivel_catalogo(CATALOGO_NIVELES_SUPAPLEX[num])))
    return resumenes


def calcular_vecinos_nivel(numero_nivel: Any) -> Dict[str, int]:
    """Calcula el numero de nivel anterior y siguiente para navegacion libre."""
    actual = parsear_entero_seguro(numero_nivel, defecto=1, minimo=1)
    total = max(1, len(CATALOGO_NIVELES_SUPAPLEX))
    anterior = total if actual <= 1 else actual - 1
    siguiente = actual + 1
    return {
        "actual": actual,
        "anterior": anterior,
        "siguiente": siguiente,
        "total_base": total,
        "todos_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
    }


# ==============================================================================
# RUTAS HTTP DE LA PARTE 5 (CATALOGO DE NIVELES DESBLOQUEADOS)
# ==============================================================================

@app.route("/parte-5", methods=["GET"])
@app.route("/juego/niveles", methods=["GET"])
def ruta_listar_niveles_parte_5():
    """Devuelve todos los niveles disponibles con acceso libre desde el inicio."""
    niveles = listar_niveles_supaplex()
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_QUINTA,
            "total_partes": TOTAL_PARTES,
            "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
            "total_niveles": len(niveles),
            "niveles": niveles,
        }
    )


@app.route("/juego/niveles/<int:numero_nivel>", methods=["GET"])
def ruta_obtener_nivel_parte_5(numero_nivel: int):
    """Carga y devuelve el estado inicial de un nivel especifico."""
    definicion, tablero = cargar_tablero_nivel_supaplex(numero_nivel)
    vecinos = calcular_vecinos_nivel(definicion.numero)
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_QUINTA,
            "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
            "nivel": asdict(definicion),
            "vecinos": vecinos,
            "tablero": asdict(tablero),
        }
    )
# ==============================================================================
# MURPHY-CORE (SUPAPLEX RETRO CLONE) - PARTE 6 DE 8
# ==============================================================================
# Persistencia en SQLite (`murphy_core_parte6.sqlite3`) para:
#   1. Sesiones y partidas guardadas por nivel (con todos los niveles
#      desbloqueados desde el inicio).
#   2. Registro de records, victorias, derrotas, movimientos y tiempos.
#   3. Telemetria y estadisticas acumuladas de jugabilidad.
#   4. Metadatos y endpoints de estado PWA / flujo de descarga APK.
#
# Insercion: ARRIBA del bloque `if __name__ == "__main__":` de `app.py`
# (sin repetir `if __name__`).
# ==============================================================================

PARTE_SEXTA: int = 6
TOTAL_PARTES_ACTUALIZADO: int = 8
DB_FILE_MURPHY_P6: Path = DATA_DIR / "murphy_core_parte6.sqlite3"

MAX_PARTIDAS_GUARDADAS: int = 200
MAX_HISTORIAL_RESULTADOS: int = 500
DEFAULT_LIMITE_CONSULTA_P6: int = 30

_LOCK_DB_MURPHY_P6 = threading.RLock()


@dataclass
class PartidaGuardadaSupaplex:
    id: int
    clave_partida: str
    nivel_numero: int
    titulo_nivel: str
    estado_nivel: str
    movimientos: int
    infotrones_recolectados: int
    infotrones_requeridos: int
    salida_abierta: bool
    murphy_vivo: bool
    tablero_json: str
    actualizado_utc: str


@dataclass
class RecordNivelSupaplex:
    nivel_numero: int
    titulo_nivel: str
    veces_jugado: int
    veces_completado: int
    veces_derrota: int
    mejor_movimientos: Optional[int]
    menor_duracion_seg: Optional[float]
    ultimo_resultado: str
    actualizado_utc: str


@dataclass
class ResumenPersistenciaParte6:
    parte: int
    total_partes: int
    archivo_db: str
    existe_db: bool
    tamano_bytes: int
    sqlite_version: str
    journal_mode: str
    total_partidas_guardadas: int
    total_records_niveles: int
    total_eventos_resultado: int
    todos_niveles_desbloqueados: bool
    inicializado_utc: str


# ==============================================================================
# INICIALIZACION Y ESQUEMA SQLITE DE LA PARTE 6
# ==============================================================================

def _abrir_conexion_murphy_p6() -> sqlite3.Connection:
    """Abre conexion SQLite en modo WAL para persistencia del juego."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(DB_FILE_MURPHY_P6),
        timeout=DB_TIMEOUT_SEGUNDOS,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def _crear_esquema_murphy_p6(conn: sqlite3.Connection) -> None:
    """Crea tablas e indices de partidas, records y resultados de nivel."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS partidas_guardadas_p6 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            clave_partida TEXT NOT NULL UNIQUE,
            nivel_numero INTEGER NOT NULL DEFAULT 1,
            titulo_nivel TEXT NOT NULL DEFAULT 'Nivel Clasico',
            estado_nivel TEXT NOT NULL DEFAULT 'en_curso',
            movimientos INTEGER NOT NULL DEFAULT 0,
            infotrones_recolectados INTEGER NOT NULL DEFAULT 0,
            infotrones_requeridos INTEGER NOT NULL DEFAULT 0,
            salida_abierta INTEGER NOT NULL DEFAULT 0,
            murphy_vivo INTEGER NOT NULL DEFAULT 1,
            tablero_json TEXT NOT NULL,
            actualizado_utc TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS records_nivel_p6 (
            nivel_numero INTEGER PRIMARY KEY,
            titulo_nivel TEXT NOT NULL DEFAULT 'Nivel Clasico',
            veces_jugado INTEGER NOT NULL DEFAULT 0,
            veces_completado INTEGER NOT NULL DEFAULT 0,
            veces_derrota INTEGER NOT NULL DEFAULT 0,
            mejor_movimientos INTEGER,
            menor_duracion_seg REAL,
            ultimo_resultado TEXT NOT NULL DEFAULT 'sin_registro',
            actualizado_utc TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS historial_resultados_p6 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            clave_partida TEXT NOT NULL DEFAULT '',
            nivel_numero INTEGER NOT NULL DEFAULT 1,
            titulo_nivel TEXT NOT NULL DEFAULT 'Nivel Clasico',
            resultado TEXT NOT NULL DEFAULT 'en_curso',
            movimientos INTEGER NOT NULL DEFAULT 0,
            duracion_seg REAL NOT NULL DEFAULT 0.0,
            infotrones_recolectados INTEGER NOT NULL DEFAULT 0,
            infotrones_requeridos INTEGER NOT NULL DEFAULT 0,
            detalle TEXT NOT NULL DEFAULT '',
            registrado_utc TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_partidas_p6_nivel
        ON partidas_guardadas_p6 (nivel_numero, id DESC);
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_historial_p6_nivel
        ON historial_resultados_p6 (nivel_numero, id DESC);
        """
    )
    conn.commit()


def _construir_clave_partida(nivel_numero: int, clave_opcional: Optional[str] = None) -> str:
    """Genera o normaliza una clave unica para una partida guardada."""
    if clave_opcional:
        limpia = re.sub(r"[^a-zA-Z0-9_.-]+", "_", str(clave_opcional).strip())[:64]
        if limpia:
            return limpia
    return f"nivel_{max(1, int(nivel_numero))}_activo"


def inicializar_base_murphy_p6() -> ResumenPersistenciaParte6:
    """Inicializa la base de datos SQLite de la Parte 6 y retorna su estado."""
    with _LOCK_DB_MURPHY_P6:
        conn = _abrir_conexion_murphy_p6()
        try:
            _crear_esquema_murphy_p6(conn)
            version_sqlite = str(conn.execute("SELECT sqlite_version();").fetchone()[0])
            modo_journal = str(conn.execute("PRAGMA journal_mode;").fetchone()[0])
            tot_partidas = int(
                conn.execute("SELECT COUNT(*) FROM partidas_guardadas_p6;").fetchone()[0]
            )
            tot_records = int(
                conn.execute("SELECT COUNT(*) FROM records_nivel_p6;").fetchone()[0]
            )
            tot_hist = int(
                conn.execute("SELECT COUNT(*) FROM historial_resultados_p6;").fetchone()[0]
            )
        finally:
            conn.close()

    resumen = ResumenPersistenciaParte6(
        parte=PARTE_SEXTA,
        total_partes=TOTAL_PARTES_ACTUALIZADO,
        archivo_db=str(DB_FILE_MURPHY_P6),
        existe_db=DB_FILE_MURPHY_P6.exists(),
        tamano_bytes=int(DB_FILE_MURPHY_P6.stat().st_size) if DB_FILE_MURPHY_P6.exists() else 0,
        sqlite_version=version_sqlite,
        journal_mode=modo_journal,
        total_partidas_guardadas=tot_partidas,
        total_records_niveles=tot_records,
        total_eventos_resultado=tot_hist,
        todos_niveles_desbloqueados=TODOS_LOS_NIVELES_DESBLOQUEADOS,
        inicializado_utc=obtener_timestamp_utc(),
    )

    escribir_evento_log(
        mensaje=(
            f"Parte {PARTE_SEXTA}/{TOTAL_PARTES_ACTUALIZADO} SQLite lista "
            f"(partidas={tot_partidas}, records={tot_records}, eventos={tot_hist})."
        ),
        nivel="INFO",
        categoria="PERSISTENCIA_P6",
        metadatos={
            "archivo_db": str(DB_FILE_MURPHY_P6),
            "total_partidas": tot_partidas,
        },
    )
    return resumen


# ==============================================================================
# OPERACIONES DE GUARDADO, CARGA Y RECORDS EN SQLITE (PARTE 6)
# ==============================================================================

def guardar_partida_en_sqlite_p6(
    tablero: EstadoTableroSupaplex,
    clave_partida: Optional[str] = None,
    estado_nivel: Optional[str] = None,
) -> Dict[str, Any]:
    """Guarda o actualiza una partida en curso o finalizada en SQLite."""
    clave = _construir_clave_partida(tablero.nivel_numero, clave_partida)
    estado_calc = str(estado_nivel or _evaluar_estado_global_nivel(tablero)).strip().lower()
    if estado_calc not in ("en_curso", "completado", "derrota", "pausada"):
        estado_calc = "en_curso"

    ahora_utc = obtener_timestamp_utc()
    tablero_dict = asdict(tablero)
    tablero_json = json.dumps(tablero_dict, ensure_ascii=False)

    with _LOCK_DB_MURPHY_P6:
        conn = _abrir_conexion_murphy_p6()
        try:
            _crear_esquema_murphy_p6(conn)
            conn.execute(
                """
                INSERT INTO partidas_guardadas_p6 (
                    clave_partida,
                    nivel_numero,
                    titulo_nivel,
                    estado_nivel,
                    movimientos,
                    infotrones_recolectados,
                    infotrones_requeridos,
                    salida_abierta,
                    murphy_vivo,
                    tablero_json,
                    actualizado_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(clave_partida) DO UPDATE SET
                    nivel_numero = excluded.nivel_numero,
                    titulo_nivel = excluded.titulo_nivel,
                    estado_nivel = excluded.estado_nivel,
                    movimientos = excluded.movimientos,
                    infotrones_recolectados = excluded.infotrones_recolectados,
                    infotrones_requeridos = excluded.infotrones_requeridos,
                    salida_abierta = excluded.salida_abierta,
                    murphy_vivo = excluded.murphy_vivo,
                    tablero_json = excluded.tablero_json,
                    actualizado_utc = excluded.actualizado_utc;
                """,
                (
                    clave,
                    int(tablero.nivel_numero),
                    str(tablero.titulo_nivel),
                    estado_calc,
                    int(tablero.movimientos),
                    int(tablero.infotrones_recolectados),
                    int(tablero.infotrones_requeridos),
                    1 if tablero.salida_abierta else 0,
                    1 if tablero.murphy_vivo else 0,
                    tablero_json,
                    ahora_utc,
                ),
            )

            # Mantener acotado el numero maximo de partidas guardadas
            exceso = conn.execute(
                "SELECT COUNT(*) FROM partidas_guardadas_p6;"
            ).fetchone()[0] - MAX_PARTIDAS_GUARDADAS
            if exceso > 0:
                conn.execute(
                    """
                    DELETE FROM partidas_guardadas_p6
                    WHERE id IN (
                        SELECT id FROM partidas_guardadas_p6
                        ORDER BY id ASC
                        LIMIT ?
                    );
                    """,
                    (int(exceso),),
                )

            fila = conn.execute(
                "SELECT * FROM partidas_guardadas_p6 WHERE clave_partida = ?;",
                (clave,),
            ).fetchone()
            conn.commit()
        finally:
            conn.close()

    registro = PartidaGuardadaSupaplex(
        id=int(fila["id"]),
        clave_partida=str(fila["clave_partida"]),
        nivel_numero=int(fila["nivel_numero"]),
        titulo_nivel=str(fila["titulo_nivel"]),
        estado_nivel=str(fila["estado_nivel"]),
        movimientos=int(fila["movimientos"]),
        infotrones_recolectados=int(fila["infotrones_recolectados"]),
        infotrones_requeridos=int(fila["infotrones_requeridos"]),
        salida_abierta=bool(int(fila["salida_abierta"])),
        murphy_vivo=bool(int(fila["murphy_vivo"])),
        tablero_json=str(fila["tablero_json"]),
        actualizado_utc=str(fila["actualizado_utc"]),
    )

    escribir_auditoria(
        accion="GUARDAR_PARTIDA_P6",
        detalle=f"Partida '{clave}' guardada en nivel {registro.nivel_numero} ({registro.estado_nivel}).",
        metadatos={
            "clave_partida": clave,
            "nivel_numero": registro.nivel_numero,
            "movimientos": registro.movimientos,
        },
    )

    return {
        "partida_id": registro.id,
        "clave_partida": registro.clave_partida,
        "nivel_numero": registro.nivel_numero,
        "titulo_nivel": registro.titulo_nivel,
        "estado_nivel": registro.estado_nivel,
        "movimientos": registro.movimientos,
        "infotrones_recolectados": registro.infotrones_recolectados,
        "infotrones_requeridos": registro.infotrones_requeridos,
        "salida_abierta": registro.salida_abierta,
        "murphy_vivo": registro.murphy_vivo,
        "actualizado_utc": registro.actualizado_utc,
        "tablero": tablero_dict,
    }


def cargar_partida_desde_sqlite_p6(
    clave_partida: Optional[str] = None,
    nivel_numero: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Recupera una partida guardada por clave o por numero de nivel."""
    with _LOCK_DB_MURPHY_P6:
        conn = _abrir_conexion_murphy_p6()
        try:
            _crear_esquema_murphy_p6(conn)
            fila = None
            if clave_partida:
                clave = _construir_clave_partida(nivel_numero or 1, clave_partida)
                fila = conn.execute(
                    "SELECT * FROM partidas_guardadas_p6 WHERE clave_partida = ?;",
                    (clave,),
                ).fetchone()
            if fila is None and nivel_numero is not None:
                n_limpio = parsear_entero_seguro(nivel_numero, defecto=1, minimo=1)
                fila = conn.execute(
                    """
                    SELECT * FROM partidas_guardadas_p6
                    WHERE nivel_numero = ?
                    ORDER BY id DESC
                    LIMIT 1;
                    """,
                    (n_limpio,),
                ).fetchone()
        finally:
            conn.close()

    if fila is None:
        return None

    try:
        tablero_dict = json.loads(str(fila["tablero_json"]))
        if not isinstance(tablero_dict, dict):
            tablero_dict = asdict(cargar_tablero_nivel_supaplex(int(fila["nivel_numero"]))[1])
    except json.JSONDecodeError:
        tablero_dict = asdict(cargar_tablero_nivel_supaplex(int(fila["nivel_numero"]))[1])

    return {
        "partida_id": int(fila["id"]),
        "clave_partida": str(fila["clave_partida"]),
        "nivel_numero": int(fila["nivel_numero"]),
        "titulo_nivel": str(fila["titulo_nivel"]),
        "estado_nivel": str(fila["estado_nivel"]),
        "movimientos": int(fila["movimientos"]),
        "infotrones_recolectados": int(fila["infotrones_recolectados"]),
        "infotrones_requeridos": int(fila["infotrones_requeridos"]),
        "salida_abierta": bool(int(fila["salida_abierta"])),
        "murphy_vivo": bool(int(fila["murphy_vivo"])),
        "actualizado_utc": str(fila["actualizado_utc"]),
        "tablero": tablero_dict,
    }


def listar_partidas_guardadas_p6(limite: int = DEFAULT_LIMITE_CONSULTA_P6) -> List[Dict[str, Any]]:
    """Lista las partidas guardadas mas recientes sin devolver grillas pesadas."""
    limite_seguro = parsear_entero_seguro(
        limite, defecto=DEFAULT_LIMITE_CONSULTA_P6, minimo=1, maximo=MAX_PARTIDAS_GUARDADAS
    )
    with _LOCK_DB_MURPHY_P6:
        conn = _abrir_conexion_murphy_p6()
        try:
            _crear_esquema_murphy_p6(conn)
            filas = conn.execute(
                """
                SELECT
                    id,
                    clave_partida,
                    nivel_numero,
                    titulo_nivel,
                    estado_nivel,
                    movimientos,
                    infotrones_recolectados,
                    infotrones_requeridos,
                    salida_abierta,
                    murphy_vivo,
                    actualizado_utc
                FROM partidas_guardadas_p6
                ORDER BY id DESC
                LIMIT ?;
                """,
                (limite_seguro,),
            ).fetchall()
        finally:
            conn.close()

    return [
        {
            "id": int(f["id"]),
            "clave_partida": str(f["clave_partida"]),
            "nivel_numero": int(f["nivel_numero"]),
            "titulo_nivel": str(f["titulo_nivel"]),
            "estado_nivel": str(f["estado_nivel"]),
            "movimientos": int(f["movimientos"]),
            "infotrones_recolectados": int(f["infotrones_recolectados"]),
            "infotrones_requeridos": int(f["infotrones_requeridos"]),
            "salida_abierta": bool(int(f["salida_abierta"])),
            "murphy_vivo": bool(int(f["murphy_vivo"])),
            "actualizado_utc": str(f["actualizado_utc"]),
        }
        for f in filas
    ]


def registrar_resultado_y_record_p6(
    nivel_numero: Any,
    resultado: str,
    movimientos: int = 0,
    duracion_seg: float = 0.0,
    infotrones_recolectados: int = 0,
    infotrones_requeridos: int = 0,
    clave_partida: Optional[str] = None,
    detalle: str = "",
) -> Dict[str, Any]:
    """Actualiza el record por nivel y agrega un evento al historial de partidas."""
    n_limpio = parsear_entero_seguro(nivel_numero, defecto=1, minimo=1)
    definicion = obtener_definicion_nivel_supaplex(n_limpio)
    titulo = definicion.titulo
    res_limpio = str(resultado or "en_curso").strip().lower()
    if res_limpio not in ("completado", "derrota", "reinicio", "en_curso"):
        res_limpio = "en_curso"

    movs_limpios = parsear_entero_seguro(movimientos, defecto=0, minimo=0)
    dur_limpia = round(max(0.0, float(duracion_seg or 0.0)), 3)
    inf_rec = parsear_entero_seguro(infotrones_recolectados, defecto=0, minimo=0)
    inf_req = parsear_entero_seguro(infotrones_requeridos, defecto=0, minimo=0)
    clave_str = _construir_clave_partida(n_limpio, clave_partida) if clave_partida else ""
    det_limpio = limpiar_texto_base(detalle)[:240]
    ahora_utc = obtener_timestamp_utc()

    with _LOCK_DB_MURPHY_P6:
        conn = _abrir_conexion_murphy_p6()
        try:
            _crear_esquema_murphy_p6(conn)
            actual_row = conn.execute(
                "SELECT * FROM records_nivel_p6 WHERE nivel_numero = ?;",
                (n_limpio,),
            ).fetchone()

            if actual_row is None:
                veces_jugado = 1
                veces_completado = 1 if res_limpio == "completado" else 0
                veces_derrota = 1 if res_limpio == "derrota" else 0
                mejor_mov = movs_limpios if res_limpio == "completado" and movs_limpios > 0 else None
                menor_dur = dur_limpia if res_limpio == "completado" and dur_limpia > 0 else None
                conn.execute(
                    """
                    INSERT INTO records_nivel_p6 (
                        nivel_numero,
                        titulo_nivel,
                        veces_jugado,
                        veces_completado,
                        veces_derrota,
                        mejor_movimientos,
                        menor_duracion_seg,
                        ultimo_resultado,
                        actualizado_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        n_limpio,
                        titulo,
                        veces_jugado,
                        veces_completado,
                        veces_derrota,
                        mejor_mov,
                        menor_dur,
                        res_limpio,
                        ahora_utc,
                    ),
                )
            else:
                veces_jugado = int(actual_row["veces_jugado"]) + 1
                veces_completado = int(actual_row["veces_completado"]) + (
                    1 if res_limpio == "completado" else 0
                )
                veces_derrota = int(actual_row["veces_derrota"]) + (
                    1 if res_limpio == "derrota" else 0
                )

                mejor_mov_prev = actual_row["mejor_movimientos"]
                mejor_mov = int(mejor_mov_prev) if mejor_mov_prev is not None else None
                if res_limpio == "completado" and movs_limpios > 0:
                    if mejor_mov is None or movs_limpios < mejor_mov:
                        mejor_mov = movs_limpios

                menor_dur_prev = actual_row["menor_duracion_seg"]
                menor_dur = float(menor_dur_prev) if menor_dur_prev is not None else None
                if res_limpio == "completado" and dur_limpia > 0:
                    if menor_dur is None or dur_limpia < menor_dur:
                        menor_dur = dur_limpia

                conn.execute(
                    """
                    UPDATE records_nivel_p6
                    SET titulo_nivel = ?,
                        veces_jugado = ?,
                        veces_completado = ?,
                        veces_derrota = ?,
                        mejor_movimientos = ?,
                        menor_duracion_seg = ?,
                        ultimo_resultado = ?,
                        actualizado_utc = ?
                    WHERE nivel_numero = ?;
                    """,
                    (
                        titulo,
                        veces_jugado,
                        veces_completado,
                        veces_derrota,
                        mejor_mov,
                        menor_dur,
                        res_limpio,
                        ahora_utc,
                        n_limpio,
                    ),
                )

            cur = conn.execute(
                """
                INSERT INTO historial_resultados_p6 (
                    clave_partida,
                    nivel_numero,
                    titulo_nivel,
                    resultado,
                    movimientos,
                    duracion_seg,
                    infotrones_recolectados,
                    infotrones_requeridos,
                    detalle,
                    registrado_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    clave_str,
                    n_limpio,
                    titulo,
                    res_limpio,
                    movs_limpios,
                    dur_limpia,
                    inf_rec,
                    inf_req,
                    det_limpio,
                    ahora_utc,
                ),
            )
            evento_id = int(cur.lastrowid)

            exceso_hist = conn.execute(
                "SELECT COUNT(*) FROM historial_resultados_p6;"
            ).fetchone()[0] - MAX_HISTORIAL_RESULTADOS
            if exceso_hist > 0:
                conn.execute(
                    """
                    DELETE FROM historial_resultados_p6
                    WHERE id IN (
                        SELECT id FROM historial_resultados_p6
                        ORDER BY id ASC
                        LIMIT ?
                    );
                    """,
                    (int(exceso_hist),),
                )

            record_actualizado = conn.execute(
                "SELECT * FROM records_nivel_p6 WHERE nivel_numero = ?;",
                (n_limpio,),
            ).fetchone()
            conn.commit()
        finally:
            conn.close()

    record_dict = asdict(
        RecordNivelSupaplex(
            nivel_numero=int(record_actualizado["nivel_numero"]),
            titulo_nivel=str(record_actualizado["titulo_nivel"]),
            veces_jugado=int(record_actualizado["veces_jugado"]),
            veces_completado=int(record_actualizado["veces_completado"]),
            veces_derrota=int(record_actualizado["veces_derrota"]),
            mejor_movimientos=(
                int(record_actualizado["mejor_movimientos"])
                if record_actualizado["mejor_movimientos"] is not None
                else None
            ),
            menor_duracion_seg=(
                float(record_actualizado["menor_duracion_seg"])
                if record_actualizado["menor_duracion_seg"] is not None
                else None
            ),
            ultimo_resultado=str(record_actualizado["ultimo_resultado"]),
            actualizado_utc=str(record_actualizado["actualizado_utc"]),
        )
    )

    escribir_evento_log(
        mensaje=(
            f"Resultado registrado nivel={n_limpio} resultado={res_limpio} "
            f"movs={movs_limpios} dur={dur_limpia}s"
        ),
        nivel="INFO",
        categoria="RECORD_P6",
        metadatos={"evento_id": evento_id, "nivel_numero": n_limpio, "resultado": res_limpio},
    )

    return {
        "evento_id": evento_id,
        "record": record_dict,
        "registrado_utc": ahora_utc,
    }


def consultar_estadisticas_y_records_p6(
    limite_historial: int = DEFAULT_LIMITE_CONSULTA_P6,
) -> Dict[str, Any]:
    """Consulta records por nivel, historial reciente y totales globales."""
    lim_seguro = parsear_entero_seguro(
        limite_historial, defecto=DEFAULT_LIMITE_CONSULTA_P6, minimo=1, maximo=MAX_HISTORIAL_RESULTADOS
    )

    with _LOCK_DB_MURPHY_P6:
        conn = _abrir_conexion_murphy_p6()
        try:
            _crear_esquema_murphy_p6(conn)
            filas_rec = conn.execute(
                "SELECT * FROM records_nivel_p6 ORDER BY nivel_numero ASC;"
            ).fetchall()
            filas_hist = conn.execute(
                "SELECT * FROM historial_resultados_p6 ORDER BY id DESC LIMIT ?;",
                (lim_seguro,),
            ).fetchall()
            tot_hist = int(
                conn.execute("SELECT COUNT(*) FROM historial_resultados_p6;").fetchone()[0]
            )
            tot_part = int(
                conn.execute("SELECT COUNT(*) FROM partidas_guardadas_p6;").fetchone()[0]
            )
        finally:
            conn.close()

    records: List[Dict[str, Any]] = []
    suma_jugados = 0
    suma_completados = 0
    suma_derrotas = 0

    for r in filas_rec:
        vj = int(r["veces_jugado"])
        vc = int(r["veces_completado"])
        vd = int(r["veces_derrota"])
        suma_jugados += vj
        suma_completados += vc
        suma_derrotas += vd
        records.append(
            {
                "nivel_numero": int(r["nivel_numero"]),
                "titulo_nivel": str(r["titulo_nivel"]),
                "desbloqueado": TODOS_LOS_NIVELES_DESBLOQUEADOS,
                "veces_jugado": vj,
                "veces_completado": vc,
                "veces_derrota": vd,
                "mejor_movimientos": (
                    int(r["mejor_movimientos"]) if r["mejor_movimientos"] is not None else None
                ),
                "menor_duracion_seg": (
                    float(r["menor_duracion_seg"]) if r["menor_duracion_seg"] is not None else None
                ),
                "ultimo_resultado": str(r["ultimo_resultado"]),
                "actualizado_utc": str(r["actualizado_utc"]),
            }
        )

    historial: List[Dict[str, Any]] = [
        {
            "id": int(h["id"]),
            "clave_partida": str(h["clave_partida"]),
            "nivel_numero": int(h["nivel_numero"]),
            "titulo_nivel": str(h["titulo_nivel"]),
            "resultado": str(h["resultado"]),
            "movimientos": int(h["movimientos"]),
            "duracion_seg": float(h["duracion_seg"]),
            "infotrones_recolectados": int(h["infotrones_recolectados"]),
            "infotrones_requeridos": int(h["infotrones_requeridos"]),
            "detalle": str(h["detalle"]),
            "registrado_utc": str(h["registrado_utc"]),
        }
        for h in filas_hist
    ]

    return {
        "parte": PARTE_SEXTA,
        "total_partes": TOTAL_PARTES_ACTUALIZADO,
        "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
        "resumen_global": {
            "total_partidas_guardadas": tot_part,
            "total_eventos_historial": tot_hist,
            "total_partidas_jugadas": suma_jugados,
            "total_victorias": suma_completados,
            "total_derrotas": suma_derrotas,
        },
        "records_por_nivel": records,
        "historial_reciente": historial,
    }


ESTADO_MURPHY_P6: ResumenPersistenciaParte6 = inicializar_base_murphy_p6()


# ==============================================================================
# RUTAS HTTP DE LA PARTE 6 (GUARDAR/CARGAR PARTIDAS, RECORDS Y PWA/APK)
# ==============================================================================

@app.route("/parte-6", methods=["GET"])
@app.route("/juego/persistencia/estado", methods=["GET"])
def ruta_persistencia_estado_parte_6():
    """Devuelve estado de SQLite, partidas guardadas y records de la Parte 6."""
    estado_db = inicializar_base_murphy_p6()
    partidas = listar_partidas_guardadas_p6(limite=20)
    stats = consultar_estadisticas_y_records_p6(limite_historial=20)
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_SEXTA,
            "total_partes": TOTAL_PARTES_ACTUALIZADO,
            "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
            "base_datos": asdict(estado_db),
            "partidas_recientes": partidas,
            "estadisticas": stats,
            "rutas_parte_6": [
                "/parte-6",
                "/juego/persistencia/estado",
                "/juego/partida/guardar",
                "/juego/partida/cargar",
                "/juego/records",
                "/juego/instalacion-apk",
            ],
        }
    )


@app.route("/juego/partida/guardar", methods=["POST"])
def ruta_guardar_partida_parte_6():
    """Guarda un tablero enviado o inicia/guarda un nivel en SQLite."""
    datos = request.get_json(silent=True)
    if not isinstance(datos, dict):
        datos = {}

    clave = datos.get("clave_partida")
    estado_nivel = datos.get("estado_nivel")

    if isinstance(datos.get("tablero"), dict):
        tablero = clonar_estado_tablero(datos.get("tablero"))
    else:
        nivel_num = parsear_entero_seguro(datos.get("nivel"), defecto=1, minimo=1)
        _, tablero = cargar_tablero_nivel_supaplex(nivel_num)

    guardado = guardar_partida_en_sqlite_p6(
        tablero=tablero,
        clave_partida=clave,
        estado_nivel=estado_nivel,
    )
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_SEXTA,
            "guardado": guardado,
        }
    )


@app.route("/juego/partida/cargar", methods=["GET", "POST"])
def ruta_cargar_partida_parte_6():
    """Carga una partida guardada desde SQLite o crea un nivel nuevo si no existe."""
    clave = None
    nivel_num: Optional[int] = None

    if request.method == "POST":
        datos = request.get_json(silent=True)
        if isinstance(datos, dict):
            clave = datos.get("clave_partida")
            if "nivel" in datos:
                nivel_num = parsear_entero_seguro(datos.get("nivel"), defecto=1, minimo=1)
    else:
        clave = request.args.get("clave_partida")
        if "nivel" in request.args:
            nivel_num = parsear_entero_seguro(request.args.get("nivel"), defecto=1, minimo=1)

    cargada = cargar_partida_desde_sqlite_p6(clave_partida=clave, nivel_numero=nivel_num)
    if cargada is not None:
        return _responder_json(
            {
                "estado": "ok",
                "parte": PARTE_SEXTA,
                "desde_sqlite": True,
                "partida": cargada,
            }
        )

    nivel_fallback = nivel_num if nivel_num is not None else 1
    definicion, tablero_nuevo = cargar_tablero_nivel_supaplex(nivel_fallback)
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_SEXTA,
            "desde_sqlite": False,
            "mensaje": "No habia partida guardada previa; se cargo el nivel fresco.",
            "nivel": asdict(definicion),
            "tablero": asdict(tablero_nuevo),
        }
    )


@app.route("/juego/records", methods=["GET", "POST"])
def ruta_records_parte_6():
    """Consulta o registra resultados y records por nivel en SQLite."""
    if request.method == "POST":
        datos = request.get_json(silent=True)
        if not isinstance(datos, dict):
            return _responder_json(
                {
                    "estado": "error",
                    "codigo": 400,
                    "parte": PARTE_SEXTA,
                    "mensaje": "Debes enviar un objeto JSON con los datos del resultado.",
                },
                codigo_http=400,
            )

        res = registrar_resultado_y_record_p6(
            nivel_numero=datos.get("nivel", datos.get("nivel_numero", 1)),
            resultado=str(datos.get("resultado", "en_curso")),
            movimientos=parsear_entero_seguro(datos.get("movimientos"), defecto=0, minimo=0),
            duracion_seg=float(datos.get("duracion_seg", 0.0) or 0.0),
            infotrones_recolectados=parsear_entero_seguro(
                datos.get("infotrones_recolectados"), defecto=0, minimo=0
            ),
            infotrones_requeridos=parsear_entero_seguro(
                datos.get("infotrones_requeridos"), defecto=0, minimo=0
            ),
            clave_partida=datos.get("clave_partida"),
            detalle=str(datos.get("detalle", "")),
        )
        return _responder_json(
            {
                "estado": "ok",
                "parte": PARTE_SEXTA,
                "registro": res,
            }
        )

    limite = parsear_entero_seguro(
        request.args.get("limite", str(DEFAULT_LIMITE_CONSULTA_P6)),
        defecto=DEFAULT_LIMITE_CONSULTA_P6,
        minimo=1,
        maximo=MAX_HISTORIAL_RESULTADOS,
    )
    stats = consultar_estadisticas_y_records_p6(limite_historial=limite)
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_SEXTA,
            "estadisticas": stats,
        }
    )


@app.route("/juego/instalacion-apk", methods=["GET"])
def ruta_instalacion_apk_parte_6():
    """Expone el estado del flujo PWA y los pasos para empaquetar/instalar APK."""
    apk_local = STATIC_DIR / "murphy_supaplex.apk"
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_SEXTA,
            "total_partes": TOTAL_PARTES_ACTUALIZADO,
            "proyecto": PROYECTO_NOMBRE,
            "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
            "manifiesto_pwa": "/manifest.json",
            "apk_en_static": {
                "ruta_relativa": "static/murphy_supaplex.apk",
                "existe_actualmente": apk_local.exists(),
                "tamano_bytes": int(apk_local.stat().st_size) if apk_local.exists() else 0,
            },
            "flujo_instalacion": [
                "1. Desplegar el juego web en el sitio/servidor.",
                "2. Verificar /manifest.json y la interfaz grafica (Partes 7 y 8).",
                "3. Empaquetar la URL/web como instalador APK para Android y colocar murphy_supaplex.apk en static/ o en el enlace de descarga del portal.",
                "4. Abrir el portal desde el telefono de tu papa, descargar/instalar y jugar con todos los niveles abiertos.",
            ],
        }
    )
# ==============================================================================
# MURPHY-CORE (SUPAPLEX RETRO CLONE) - PARTE 7 DE 8 (FULL GRAFICA - BLOQUE 1)
# ==============================================================================
# Motor grafico retro en HTML5 Canvas de alta nitidez (renderizado de pixel
# crisp / escalado DPI), sprites vectoriales de estilo Supaplex clasico:
#   - Murphy (casco/cuerpo amarillo con detalles rojos, direccion y animacion)
#   - Zonks (esferas metalicas grises/plateadas con brillo especular, sombra
#     y movimiento/caida/rodadura)
#   - Infotrones (nucleos de datos azules/cian brillantes con anillo interno)
#   - Base (celdas de circuito/tierra retro con textura de puntos y relieve)
#   - Muros y Muros Dorados (bloques estructurales con biselado clasico)
#   - Salida / Puerto (indicador de estado bloqueada vs. abierta)
#   - Snik Snak, Electron y Portales con animacion continua
#   - HUD superior, controles tactiles para telefono, teclado y sincronizacion
#     con backend/local con todos los niveles desbloqueados desde el inicio.
#
# Insercion: ARRIBA del bloque `if __name__ == "__main__":` de `app.py`
# (sin repetir `if __name__`).
# ==============================================================================

PARTE_SEPTIMA: int = 7
NOMBRE_MODULO_GRAFICO_P7: str = "MOTOR_GRAFICO_CANVAS_SUPAPLEX_P7"


@dataclass
class ConfiguracionGraficaParte7:
    parte: int
    total_partes: int
    modulo: str
    nitidez_pixel_crisp: bool
    soporte_dpr_dinamico: bool
    soporte_teclado: bool
    soporte_tactil_movil: bool
    todos_niveles_desbloqueados: bool
    paleta_clasica: Dict[str, str]
    rutas_graficas_p7: List[str]


PALETA_SUPAPLEX_NITIDA_P7: Dict[str, str] = {
    "fondo_pantalla": "#05070D",
    "panel_superior": "#0D1322",
    "borde_retro": "#273552",
    "vacio": "#070A12",
    "muro_claro": "#7B879C",
    "muro_base": "#485266",
    "muro_oscuro": "#232936",
    "muro_dorado_claro": "#FACC15",
    "muro_dorado_base": "#B47B1E",
    "muro_dorado_oscuro": "#633E08",
    "base_tierra_claro": "#9A5B2E",
    "base_tierra_base": "#6E3D1C",
    "base_tierra_oscuro": "#3E200C",
    "zonk_claro": "#F1F5F9",
    "zonk_base": "#94A3B8",
    "zonk_oscuro": "#334155",
    "infotron_claro": "#7DD3FC",
    "infotron_base": "#0EA5E9",
    "infotron_oscuro": "#0369A1",
    "murphy_amarillo": "#FACC15",
    "murphy_sombra": "#CA8A04",
    "murphy_rojo": "#EF4444",
    "murphy_ojo": "#090D16",
    "snik_snak_base": "#F97316",
    "snik_snak_oscuro": "#9A3412",
    "electron_base": "#38BDF8",
    "electron_nucleo": "#E879F9",
    "portal_base": "#C084FC",
    "portal_nucleo": "#4C1D95",
    "salida_cerrada": "#DC2626",
    "salida_abierta": "#22C55E",
}


def construir_configuracion_grafica_p7() -> ConfiguracionGraficaParte7:
    """Devuelve la configuracion grafica activa de la Parte 7."""
    return ConfiguracionGraficaParte7(
        parte=PARTE_SEPTIMA,
        total_partes=TOTAL_PARTES_ACTUALIZADO,
        modulo=NOMBRE_MODULO_GRAFICO_P7,
        nitidez_pixel_crisp=True,
        soporte_dpr_dinamico=True,
        soporte_teclado=True,
        soporte_tactil_movil=True,
        todos_niveles_desbloqueados=TODOS_LOS_NIVELES_DESBLOQUEADOS,
        paleta_clasica=dict(PALETA_SUPAPLEX_NITIDA_P7),
        rutas_graficas_p7=[
            "/parte-7",
            "/juego/graficos/config",
            "/juego/graficos/visor",
        ],
    )


def generar_html_visor_grafico_supaplex_p7(nivel_inicial: int = 1) -> str:
    """Genera la pagina HTML5 + Canvas retro nitido estilo Supaplex para la Parte 7."""
    nivel_seguro = parsear_entero_seguro(nivel_inicial, defecto=1, minimo=1)
    definicion_ini, tablero_ini = cargar_tablero_nivel_supaplex(nivel_seguro)
    catalogo_ini = listar_niveles_supaplex()

    estado_bootstrap = {
        "proyecto": PROYECTO_NOMBRE,
        "codigo_interno": PROYECTO_CODIGO_INTERNO,
        "parte_actual": PARTE_SEPTIMA,
        "total_partes": TOTAL_PARTES_ACTUALIZADO,
        "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
        "nivel_actual": asdict(definicion_ini),
        "tablero_inicial": asdict(tablero_ini),
        "catalogo_niveles": catalogo_ini,
        "paleta": PALETA_SUPAPLEX_NITIDA_P7,
    }
    json_bootstrap = json.dumps(estado_bootstrap, ensure_ascii=False).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
  <meta name="theme-color" content="#0D1322" />
  <link rel="manifest" href="/manifest.json" />
  <title>{PROYECTO_NOMBRE} — Parte 7 Full Grafica</title>
  <style>
    :root {{
      --bg-main: #05070D;
      --bg-panel: #0D1322;
      --bg-card: #131C31;
      --border-retro: #2A3B5E;
      --text-main: #F8FAFC;
      --text-dim: #94A3B8;
      --accent-gold: #FACC15;
      --accent-cyan: #38BDF8;
      --accent-green: #22C55E;
      --accent-red: #EF4444;
    }}

    * {{
      box-sizing: border-box;
      -webkit-tap-highlight-color: transparent;
    }}

    html, body {{
      margin: 0;
      padding: 0;
      background: var(--bg-main);
      color: var(--text-main);
      font-family: "Courier New", Courier, monospace;
      min-height: 100vh;
      overflow-x: hidden;
    }}

    .app-shell {{
      max-width: 1120px;
      margin: 0 auto;
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}

    .top-bar {{
      background: var(--bg-panel);
      border: 2px solid var(--border-retro);
      border-radius: 8px;
      padding: 10px 14px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }}

    .brand-title {{
      font-size: 16px;
      font-weight: 700;
      color: var(--accent-gold);
      letter-spacing: 0.5px;
    }}

    .brand-sub {{
      font-size: 12px;
      color: var(--accent-cyan);
    }}

    .hud-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
      gap: 8px;
    }}

    .hud-box {{
      background: var(--bg-panel);
      border: 2px solid var(--border-retro);
      border-radius: 6px;
      padding: 8px 10px;
      display: flex;
      flex-direction: column;
      gap: 3px;
    }}

    .hud-label {{
      font-size: 11px;
      color: var(--text-dim);
      text-transform: uppercase;
    }}

    .hud-val {{
      font-size: 15px;
      font-weight: 700;
      color: var(--text-main);
    }}

    .hud-val.gold {{ color: var(--accent-gold); }}
    .hud-val.cyan {{ color: var(--accent-cyan); }}
    .hud-val.green {{ color: var(--accent-green); }}
    .hud-val.red {{ color: var(--accent-red); }}

    .controls-strip {{
      background: var(--bg-panel);
      border: 2px solid var(--border-retro);
      border-radius: 8px;
      padding: 10px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      justify-content: space-between;
    }}

    .btn-group {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }}

    select, button {{
      font-family: inherit;
      font-size: 13px;
      font-weight: 700;
      border-radius: 6px;
      border: 2px solid var(--border-retro);
      background: var(--bg-card);
      color: var(--text-main);
      padding: 8px 12px;
      cursor: pointer;
    }}

    button:hover, select:hover {{
      border-color: var(--accent-cyan);
    }}

    button.primary {{
      background: #1D4ED8;
      border-color: #60A5FA;
    }}

    button.warn {{
      background: #7C2D12;
      border-color: #FB923C;
    }}

    button.success {{
      background: #14532D;
      border-color: #4ADE80;
    }}

    .stage-wrap {{
      background: #04060B;
      border: 3px solid var(--border-retro);
      border-radius: 8px;
      padding: 10px;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      min-height: 320px;
      position: relative;
    }}

    canvas#supaplexCanvas {{
      display: block;
      max-width: 100%;
      height: auto;
      image-rendering: pixelated;
      image-rendering: crisp-edges;
      border: 2px solid #1E293B;
      background: #070A12;
    }}

    .status-banner {{
      margin-top: 8px;
      width: 100%;
      background: var(--bg-panel);
      border: 1px solid var(--border-retro);
      border-radius: 6px;
      padding: 8px 12px;
      font-size: 13px;
      color: var(--accent-gold);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 8px;
    }}

    .dpad-area {{
      background: var(--bg-panel);
      border: 2px solid var(--border-retro);
      border-radius: 8px;
      padding: 12px;
      display: grid;
      grid-template-columns: 1fr auto;
      gap: 14px;
      align-items: center;
    }}

    .dpad-cross {{
      display: grid;
      grid-template-columns: repeat(3, 64px);
      grid-template-rows: repeat(3, 56px);
      gap: 6px;
      justify-content: center;
    }}

    .pad-btn {{
      font-size: 18px;
      font-weight: 800;
      display: flex;
      align-items: center;
      justify-content: center;
      user-select: none;
      touch-action: manipulation;
    }}

    .pad-empty {{
      visibility: hidden;
    }}

    .side-actions {{
      display: flex;
      flex-direction: column;
      gap: 8px;
      min-width: 150px;
    }}

    .legend-bar {{
      background: var(--bg-panel);
      border: 2px solid var(--border-retro);
      border-radius: 8px;
      padding: 10px 12px;
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
      font-size: 12px;
      color: var(--text-dim);
    }}

    .legend-item {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }}

    .swatch {{
      width: 14px;
      height: 14px;
      border-radius: 3px;
      border: 1px solid rgba(255,255,255,0.25);
      display: inline-block;
    }}

    @media (max-width: 680px) {{
      .dpad-area {{
        grid-template-columns: 1fr;
        justify-items: center;
      }}
      .side-actions {{
        width: 100%;
        flex-direction: row;
        flex-wrap: wrap;
        justify-content: center;
      }}
    }}
  </style>
</head>
<body>
  <div class="app-shell">
    <header class="top-bar">
      <div>
        <div class="brand-title">{PROYECTO_NOMBRE} — PARTE 7 FULL GRAFICA</div>
        <div class="brand-sub">Estetica Clasica Supaplex • Todos los Niveles Desbloqueados</div>
      </div>
      <div class="brand-sub" id="lblNivelInfo">LVL-01 • Inicio del Circuito</div>
    </header>

    <section class="hud-grid">
      <div class="hud-box">
        <span class="hud-label">Nivel Activo</span>
        <span class="hud-val gold" id="hudNivel">1</span>
      </div>
      <div class="hud-box">
        <span class="hud-label">Infotrones</span>
        <span class="hud-val cyan" id="hudInfotrones">0 / 3</span>
      </div>
      <div class="hud-box">
        <span class="hud-label">Salida / Puerto</span>
        <span class="hud-val red" id="hudSalida">CERRADA</span>
      </div>
      <div class="hud-box">
        <span class="hud-label">Movimientos</span>
        <span class="hud-val" id="hudMovs">0</span>
      </div>
      <div class="hud-box">
        <span class="hud-label">Estado Murphy</span>
        <span class="hud-val green" id="hudEstado">VIVO</span>
      </div>
    </section>

    <section class="controls-strip">
      <div class="btn-group">
        <label for="selNivel" style="font-size:12px;color:var(--text-dim);">Nivel:</label>
        <select id="selNivel" aria-label="Selector de nivel desbloqueado"></select>
        <button class="primary" id="btnNivelAnt">◀ Ant</button>
        <button class="primary" id="btnNivelSig">Sig ▶</button>
      </div>
      <div class="btn-group">
        <button class="warn" id="btnReiniciar">↻ Reiniciar Nivel</button>
        <button class="success" id="btnGuardarSQL">💾 Guardar SQLite</button>
      </div>
    </section>

    <main class="stage-wrap">
      <canvas id="supaplexCanvas" width="512" height="256"></canvas>
      <div class="status-banner">
        <span id="txtMensajeEstado">Listo para jugar. Flechas o WASD / Botones tactiles.</span>
        <span id="txtModoSync" style="color:var(--accent-cyan);">Motor Grafico P7 Activo</span>
      </div>
    </main>

    <section class="dpad-area">
      <div class="dpad-cross">
        <div class="pad-empty"></div>
        <button class="pad-btn" data-dir="UP" aria-label="Arriba">▲</button>
        <div class="pad-empty"></div>
        <button class="pad-btn" data-dir="LEFT" aria-label="Izquierda">◀</button>
        <button class="pad-btn" data-dir="DOWN" aria-label="Abajo">▼</button>
        <button class="pad-btn" data-dir="RIGHT" aria-label="Derecha">▶</button>
      </div>
      <div class="side-actions">
        <button class="warn" id="btnReiniciarRapido">Reiniciar (R)</button>
        <button id="btnZoomToggle">Nitidez: 32px</button>
      </div>
    </section>

    <footer class="legend-bar">
      <span class="legend-item"><i class="swatch" style="background:#FACC15;"></i>Murphy</span>
      <span class="legend-item"><i class="swatch" style="background:#94A3B8;"></i>Zonk (cae/rueda/aplasta)</span>
      <span class="legend-item"><i class="swatch" style="background:#0EA5E9;"></i>Infotron (nucleo/rueda)</span>
      <span class="legend-item"><i class="swatch" style="background:#7A4928;"></i>Base</span>
      <span class="legend-item"><i class="swatch" style="background:#5A6577;"></i>Muro</span>
      <span class="legend-item"><i class="swatch" style="background:#B8862D;"></i>Muro Dorado</span>
      <span class="legend-item"><i class="swatch" style="background:#F97316;"></i>Snik Snak</span>
      <span class="legend-item"><i class="swatch" style="background:#38BDF8;"></i>Electron</span>
      <span class="legend-item"><i class="swatch" style="background:#C084FC;"></i>Portal</span>
      <span class="legend-item"><i class="swatch" style="background:#22C55E;"></i>Salida</span>
    </footer>
  </div>

  <script>
  (() => {{
    const BOOT = {json_bootstrap};
    const canvas = document.getElementById("supaplexCanvas");
    const ctx = canvas.getContext("2d");

    let tileSize = 32;
    let tablero = structuredClone(BOOT.tablero_inicial);
    let nivelMeta = structuredClone(BOOT.nivel_actual);
    let animTick = 0;

    const selNivel = document.getElementById("selNivel");
    const lblNivelInfo = document.getElementById("lblNivelInfo");
    const hudNivel = document.getElementById("hudNivel");
    const hudInfotrones = document.getElementById("hudInfotrones");
    const hudSalida = document.getElementById("hudSalida");
    const hudMovs = document.getElementById("hudMovs");
    const hudEstado = document.getElementById("hudEstado");
    const txtMensajeEstado = document.getElementById("txtMensajeEstado");
    const txtModoSync = document.getElementById("txtModoSync");

    function poblarSelectorNiveles() {{
      selNivel.innerHTML = "";
      (BOOT.catalogo_niveles || []).forEach((item) => {{
        const opt = document.createElement("option");
        opt.value = String(item.numero);
        opt.textContent = `${{item.codigo}} - ${{item.titulo}} (Libre)`;
        if (Number(item.numero) === Number(tablero.nivel_numero)) {{
          opt.selected = true;
        }}
        selNivel.appendChild(opt);
      }});
    }}

    function actualizarHUD() {{
      const num = Number(tablero.nivel_numero || 1);
      const rec = Number(tablero.infotrones_recolectados || 0);
      const req = Number(tablero.infotrones_requeridos || 0);
      const abierta = Boolean(tablero.salida_abierta);
      const vivo = Boolean(tablero.murphy_vivo);
      const ganada = Boolean(tablero.salida_alcanzada);

      lblNivelInfo.textContent = `LVL-${{String(num).padStart(2, "0")}} • ${{tablero.titulo_nivel || nivelMeta.titulo || "Nivel"}}`;
      hudNivel.textContent = String(num);
      hudInfotrones.textContent = `${{rec}} / ${{req}}`;
      hudSalida.textContent = abierta ? "ABIERTA" : "CERRADA";
      hudSalida.className = `hud-val ${{abierta ? "green" : "red"}}`;
      hudMovs.textContent = String(tablero.movimientos || 0);

      if (ganada) {{
        hudEstado.textContent = "COMPLETADO";
        hudEstado.className = "hud-val green";
      }} else if (!vivo) {{
        hudEstado.textContent = "ELIMINADO";
        hudEstado.className = "hud-val red";
      }} else {{
        hudEstado.textContent = "VIVO";
        hudEstado.className = "hud-val green";
      }}

      txtMensajeEstado.textContent = tablero.mensaje_estado || "Listo.";
      if (selNivel.querySelector(`option[value="${{num}}"]`)) {{
        selNivel.value = String(num);
      }}
    }}

    function ajustarResolucionCanvas() {{
      const filas = Number(tablero.filas || 6);
      const cols = Number(tablero.columnas || 16);
      const anchoLogico = cols * tileSize;
      const altoLogico = filas * tileSize;
      const dpr = Math.min(window.devicePixelRatio || 1, 3);

      canvas.width = Math.max(1, Math.floor(anchoLogico * dpr));
      canvas.height = Math.max(1, Math.floor(altoLogico * dpr));
      canvas.style.width = `${{anchoLogico}}px`;
      canvas.style.height = `${{altoLogico}}px`;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.imageSmoothingEnabled = false;
    }}

    function dibujarMuro(x, y, s, dorado) {{
      const p = BOOT.paleta;
      const cClaro = dorado ? p.muro_dorado_claro : p.muro_claro;
      const cBase = dorado ? p.muro_dorado_base : p.muro_base;
      const cOscuro = dorado ? p.muro_dorado_oscuro : p.muro_oscuro;

      ctx.fillStyle = cBase;
      ctx.fillRect(x, y, s, s);

      ctx.fillStyle = cClaro;
      ctx.fillRect(x, y, s, 3);
      ctx.fillRect(x, y, 3, s);

      ctx.fillStyle = cOscuro;
      ctx.fillRect(x, y + s - 3, s, 3);
      ctx.fillRect(x + s - 3, y, 3, s);

      const b = Math.max(4, Math.floor(s * 0.22));
      ctx.strokeStyle = cOscuro;
      ctx.lineWidth = 1.5;
      ctx.strokeRect(x + b, y + b, s - b * 2, s - b * 2);
    }}

    function dibujarBase(x, y, s) {{
      const p = BOOT.paleta;
      ctx.fillStyle = p.base_tierra_base;
      ctx.fillRect(x, y, s, s);

      ctx.fillStyle = p.base_tierra_claro;
      const step = Math.max(6, Math.floor(s / 4));
      for (let dy = 3; dy < s - 2; dy += step) {{
        for (let dx = 3; dx < s - 2; dx += step) {{
          ctx.fillRect(x + dx, y + dy, 2, 2);
        }}
      }}

      ctx.fillStyle = p.base_tierra_oscuro;
      ctx.fillRect(x, y + s - 2, s, 2);
      ctx.fillRect(x + s - 2, y, 2, s);
    }}

    function dibujarZonk(x, y, s) {{
      const p = BOOT.paleta;
      const cx = x + s * 0.5;
      const cy = y + s * 0.5;
      const r = s * 0.42;

      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.fillStyle = p.zonk_base;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = p.zonk_oscuro;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(cx - r * 0.28, cy - r * 0.28, r * 0.34, 0, Math.PI * 2);
      ctx.fillStyle = p.zonk_claro;
      ctx.fill();
      ctx.restore();
    }}

    function dibujarInfotron(x, y, s, fase) {{
      const p = BOOT.paleta;
      const cx = x + s * 0.5;
      const cy = y + s * 0.5;
      const r = s * 0.40;
      const pulso = 0.82 + 0.18 * Math.sin(fase * 0.14);

      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.fillStyle = p.infotron_base;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = p.infotron_oscuro;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(cx, cy, r * 0.56 * pulso, 0, Math.PI * 2);
      ctx.fillStyle = p.infotron_claro;
      ctx.fill();
      ctx.restore();
    }}

    function dibujarSalida(x, y, s, abierta, fase) {{
      const p = BOOT.paleta;
      const brillo = abierta ? (0.7 + 0.3 * Math.sin(fase * 0.2)) : 0.45;
      ctx.save();
      ctx.fillStyle = abierta ? p.salida_abierta : p.salida_cerrada;
      ctx.globalAlpha = brillo;
      ctx.fillRect(x + 3, y + 3, s - 6, s - 6);
      ctx.globalAlpha = 1;
      ctx.strokeStyle = "#F8FAFC";
      ctx.lineWidth = 2;
      ctx.strokeRect(x + 4, y + 4, s - 8, s - 8);
      ctx.restore();
    }}

    function dibujarPortal(x, y, s, fase) {{
      const p = BOOT.paleta;
      const cx = x + s * 0.5;
      const cy = y + s * 0.5;
      const r = s * 0.38;

      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.fillStyle = p.portal_base;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = p.portal_nucleo;
      ctx.stroke();

      const rot = fase * 0.15;
      ctx.strokeStyle = "#F5D0FE";
      ctx.beginPath();
      ctx.moveTo(cx - Math.cos(rot) * r * 0.6, cy - Math.sin(rot) * r * 0.6);
      ctx.lineTo(cx + Math.cos(rot) * r * 0.6, cy + Math.sin(rot) * r * 0.6);
      ctx.stroke();
      ctx.restore();
    }}

    function dibujarEnemigo(x, y, s, tipo, fase) {{
      const p = BOOT.paleta;
      const cx = x + s * 0.5;
      const cy = y + s * 0.5;
      const r = s * 0.40;
      const esElectron = tipo === "X";

      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.fillStyle = esElectron ? p.electron_base : p.snik_snak_base;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = esElectron ? p.electron_nucleo : p.snik_snak_oscuro;
      ctx.stroke();

      const ang = fase * (esElectron ? 0.35 : 0.2);
      ctx.fillStyle = esElectron ? p.electron_nucleo : "#FEF08A";
      ctx.beginPath();
      ctx.arc(cx + Math.cos(ang) * r * 0.35, cy + Math.sin(ang) * r * 0.35, r * 0.25, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }}

    function dibujarMurphy(x, y, s, dir, fase) {{
      const p = BOOT.paleta;
      const cx = x + s * 0.5;
      const cy = y + s * 0.5;
      const r = s * 0.42;
      const boca = 0.15 + 0.18 * Math.abs(Math.sin(fase * 0.25));

      let angBase = 0;
      if (dir === "RIGHT") angBase = 0;
      else if (dir === "DOWN") angBase = Math.PI * 0.5;
      else if (dir === "LEFT") angBase = Math.PI;
      else if (dir === "UP") angBase = -Math.PI * 0.5;

      ctx.save();
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, r, angBase + boca, angBase + Math.PI * 2 - boca);
      ctx.closePath();
      ctx.fillStyle = p.murphy_amarillo;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = p.murphy_sombra;
      ctx.stroke();

      // Detalle rojo clasico de Murphy
      ctx.fillStyle = p.murphy_rojo;
      ctx.fillRect(x + s * 0.28, y + s * 0.14, s * 0.44, Math.max(3, s * 0.12));

      // Ojo
      ctx.fillStyle = p.murphy_ojo;
      ctx.beginPath();
      ctx.arc(cx + Math.cos(angBase - 0.5) * r * 0.35, cy + Math.sin(angBase - 0.5) * r * 0.35, Math.max(2, s * 0.07), 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }}

    function renderizarEscena() {{
      animTick += 1;
      const grilla = tablero.grilla || [];
      const filas = grilla.length;
      const cols = filas > 0 ? grilla[0].length : 0;

      ctx.fillStyle = BOOT.paleta.vacio;
      ctx.fillRect(0, 0, cols * tileSize, filas * tileSize);

      for (let r = 0; r < filas; r++) {{
        for (let c = 0; c < cols; c++) {{
          const cel = grilla[r][c];
          const x = c * tileSize;
          const y = r * tileSize;

          if (cel === "#") dibujarMuro(x, y, tileSize, false);
          else if (cel === "=") dibujarMuro(x, y, tileSize, true);
          else if (cel === ":") dibujarBase(x, y, tileSize);
          else if (cel === "O") dibujarZonk(x, y, tileSize);
          else if (cel === "*") dibujarInfotron(x, y, tileSize, animTick);
          else if (cel === "E") dibujarSalida(x, y, tileSize, Boolean(tablero.salida_abierta), animTick);
          else if (cel === "P") dibujarPortal(x, y, tileSize, animTick);
          else if (cel === "S" || cel === "X") dibujarEnemigo(x, y, tileSize, cel, animTick);
          else if (cel === "M") dibujarMurphy(x, y, tileSize, tablero.murphy_dir || "RIGHT", animTick);
        }}
      }}
    }}

    async function enviarDireccion(direccion) {{
      try {{
        const resp = await fetch("/juego/turno", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{
            direccion: direccion,
            ticks_fisica: 2,
            tablero: tablero
          }})
        }});
        const data = await resp.json();
        if (data && data.ok && data.turno && data.turno.tablero) {{
          tablero = data.turno.tablero;
          actualizarHUD();
          txtModoSync.textContent = "Turno sincronizado con servidor";
          return;
        }}
      }} catch (_err) {{
        txtModoSync.textContent = "Modo local offline activo";
      }}
      actualizarHUD();
    }}

    async function cargarNivelPorNumero(num) {{
      const nivelNum = Math.max(1, Number(num) || 1);
      try {{
        const resp = await fetch(`/juego/niveles/${{nivelNum}}`);
        const data = await resp.json();
        if (data && data.ok && data.tablero) {{
          tablero = data.tablero;
          nivelMeta = data.nivel || {{ numero: nivelNum, titulo: `Nivel ${{nivelNum}}` }};
          ajustarResolucionCanvas();
          actualizarHUD();
          txtModoSync.textContent = `Nivel ${{nivelNum}} cargado (Libre)`;
        }}
      }} catch (_err) {{
        txtModoSync.textContent = "Sin conexion al cargar nivel remoto";
      }}
    }}

    async function guardarPartidaActual() {{
      try {{
        const resp = await fetch("/juego/partida/guardar", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{
            clave_partida: `nivel_${{tablero.nivel_numero}}_activo`,
            tablero: tablero
          }})
        }});
        const data = await resp.json();
        if (data && data.ok) {{
          txtModoSync.textContent = `Guardado en SQLite (Nivel ${{tablero.nivel_numero}})`;
        }}
      }} catch (_err) {{
        txtModoSync.textContent = "No se pudo guardar en SQLite";
      }}
    }}

    document.querySelectorAll("[data-dir]").forEach((btn) => {{
      btn.addEventListener("click", () => enviarDireccion(btn.getAttribute("data-dir")));
    }});

    selNivel.addEventListener("change", (ev) => cargarNivelPorNumero(ev.target.value));
    document.getElementById("btnNivelAnt").addEventListener("click", () => {{
      const actual = Number(tablero.nivel_numero || 1);
      cargarNivelPorNumero(actual > 1 ? actual - 1 : 12);
    }});
    document.getElementById("btnNivelSig").addEventListener("click", () => {{
      const actual = Number(tablero.nivel_numero || 1);
      cargarNivelPorNumero(actual + 1);
    }});

    const reiniciarFn = () => cargarNivelPorNumero(tablero.nivel_numero || 1);
    document.getElementById("btnReiniciar").addEventListener("click", reiniciarFn);
    document.getElementById("btnReiniciarRapido").addEventListener("click", reiniciarFn);
    document.getElementById("btnGuardarSQL").addEventListener("click", guardarPartidaActual);

    document.getElementById("btnZoomToggle").addEventListener("click", (ev) => {{
      tileSize = tileSize === 32 ? 40 : (tileSize === 40 ? 24 : 32);
      ev.target.textContent = `Nitidez: ${{tileSize}}px`;
      ajustarResolucionCanvas();
    }});

    window.addEventListener("keydown", (ev) => {{
      const key = ev.key;
      if (key === "ArrowUp" || key === "w" || key === "W") {{
        ev.preventDefault();
        enviarDireccion("UP");
      }} else if (key === "ArrowDown" || key === "s" || key === "S") {{
        ev.preventDefault();
        enviarDireccion("DOWN");
      }} else if (key === "ArrowLeft" || key === "a" || key === "A") {{
        ev.preventDefault();
        enviarDireccion("LEFT");
      }} else if (key === "ArrowRight" || key === "d" || key === "D") {{
        ev.preventDefault();
        enviarDireccion("RIGHT");
      }} else if (key === "r" || key === "R") {{
        ev.preventDefault();
        reiniciarFn();
      }}
    }});

    window.addEventListener("resize", ajustarResolucionCanvas);

    poblarSelectorNiveles();
    ajustarResolucionCanvas();
    actualizarHUD();

    function loopAnimacion() {{
      renderizarEscena();
      requestAnimationFrame(loopAnimacion);
    }}
    requestAnimationFrame(loopAnimacion);
  }})();
  </script>
</body>
</html>
"""


# ==============================================================================
# RUTAS HTTP DE LA PARTE 7 (MOTOR GRAFICO Y VISOR CANVAS)
# ==============================================================================

@app.route("/parte-7", methods=["GET"])
@app.route("/juego/graficos/config", methods=["GET"])
def ruta_config_grafica_parte_7():
    """Devuelve la configuracion y paleta del motor grafico de la Parte 7."""
    cfg = construir_configuracion_grafica_p7()
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_SEPTIMA,
            "total_partes": TOTAL_PARTES_ACTUALIZADO,
            "configuracion_grafica": asdict(cfg),
        }
    )


@app.route("/juego/graficos/visor", methods=["GET"])
def ruta_visor_grafico_parte_7():
    """Sirve el visor grafico HTML5 Canvas estilo Supaplex clasico."""
    nivel_param = parsear_entero_seguro(request.args.get("nivel", "1"), defecto=1, minimo=1)
    html = generar_html_visor_grafico_supaplex_p7(nivel_inicial=nivel_param)
    return Response(html, mimetype="text/html; charset=utf-8")
# ==============================================================================
# MURPHY-CORE (SUPAPLEX RETRO CLONE) - PARTE 8 DE 8 (FULL GRAFICA - BLOQUE 2)
# ==============================================================================
# Cierre del proyecto en 8 partes: interfaz completa de juego retro estilo
# Supaplex con:
#   1. Lienzo Canvas de alta nitidez (sprites detallados de Murphy, Zonks,
#      Infotrones, Base, Muros, Muros Dorados, Salida, Portales, Snik Snak y
#      Electron + animaciones de caida, rodadura, chispas/particulas y estelas).
#   2. Motor local de respaldo offline en JavaScript para que el juego avance
#      con fluidez incluso sin conexion momentanea y sincronice con SQLite.
#   3. Galeria visual interactiva de TODOS los niveles desbloqueados desde el
#      inicio con miniatura en tiempo real, dificultad, conteo de Infotrones
#      y carga instantanea con un toque.
#   4. Portal de instalacion y descarga para el telefono de tu papa: instalacion
#      PWA (`manifest.json` + Service Worker `/sw.js`), descarga directa de APK
#      (`/descargar-apk` o `/static/murphy_supaplex.apk`) y guia clara paso a
#      paso para empaquetar y dejarlo funcionando sin internet.
#   5. Actualizacion de la ruta principal `/` para servir directamente la
#      aplicacion grafica completa y rutas dedicadas `/parte-8`, `/portal-apk`
#      y `/sw.js`.
#
# Insercion: ARRIBA del bloque `if __name__ == "__main__":` de `app.py`
# (sin repetir `if __name__`).
# ==============================================================================

PARTE_OCTAVA: int = 8
NOMBRE_MODULO_GRAFICO_P8: str = "INTERFAZ_COMPLETA_Y_PORTAL_APK_P8"
APK_FILENAME_ESTANDAR: str = "murphy_supaplex.apk"


@dataclass
class EstadoPortalInstalacionP8:
    proyecto: str
    codigo_interno: str
    parte_actual: int
    total_partes: int
    todos_niveles_desbloqueados: bool
    ruta_juego_principal: str
    ruta_visor_parte_7: str
    ruta_portal_apk: str
    ruta_manifiesto_pwa: str
    ruta_service_worker: str
    ruta_descarga_apk: str
    archivo_apk_esperado: str
    apk_disponible_en_disco: bool
    tamano_apk_bytes: int
    pasos_apk_offline: List[str]


def inspeccionar_estado_apk_p8() -> EstadoPortalInstalacionP8:
    """Verifica si existe el instalador APK en `static/` y construye el estado."""
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    ruta_apk = STATIC_DIR / APK_FILENAME_ESTANDAR
    existe = ruta_apk.exists() and ruta_apk.is_file()
    tam = int(ruta_apk.stat().st_size) if existe else 0

    pasos = [
        "1. Publica o ejecuta este proyecto web y verifica que '/' cargue la interfaz retro con todos los niveles desbloqueados.",
        "2. Genera o compila el instalador Android ('murphy_supaplex.apk') apuntando a tu URL/PWA o empaquetando el cliente web con tu herramienta de empaquetado Android preferida.",
        f"3. Coloca el archivo compilado en '{ruta_apk}' (o en el enlace de descarga de tu sitio de juegos) para ofrecer descarga directa.",
        "4. En el telefono de tu papa, abre tu web, descarga/instala el APK (permitiendo instalar desde el navegador si Android lo solicita) y listo: queda instalado y jugable sin depender de la nube.",
    ]

    return EstadoPortalInstalacionP8(
        proyecto=PROYECTO_NOMBRE,
        codigo_interno=PROYECTO_CODIGO_INTERNO,
        parte_actual=PARTE_OCTAVA,
        total_partes=TOTAL_PARTES_ACTUALIZADO,
        todos_niveles_desbloqueados=TODOS_LOS_NIVELES_DESBLOQUEADOS,
        ruta_juego_principal="/",
        ruta_visor_parte_7="/juego/graficos/visor",
        ruta_portal_apk="/portal-apk",
        ruta_manifiesto_pwa="/manifest.json",
        ruta_service_worker="/sw.js",
        ruta_descarga_apk="/descargar-apk",
        archivo_apk_esperado=str(ruta_apk),
        apk_disponible_en_disco=existe,
        tamano_apk_bytes=tam,
        pasos_apk_offline=pasos,
    )


def generar_service_worker_js_p8() -> str:
    """Genera un Service Worker ligero para cachear recursos base y modo offline."""
    return """const CACHE_NAME = "murphy-core-supaplex-v1-p8";
const ASSETS_BASE = [
  "/",
  "/manifest.json",
  "/juego/graficos/visor",
  "/juego/niveles"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      return cache.addAll(ASSETS_BASE).catch(() => Promise.resolve());
    }).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  event.respondWith(
    fetch(event.request)
      .then((resp) => {
        const copia = resp.clone();
        caches.open(CACHE_NAME).then((cache) => {
          cache.put(event.request, copia).catch(() => {});
        });
        return resp;
      })
      .catch(() =>
        caches.match(event.request).then((cached) => cached || caches.match("/"))
      )
  );
});
"""


def generar_html_aplicacion_completa_p8(nivel_inicial: int = 1) -> str:
    """Genera la aplicacion grafica completa de la Parte 8 con selector de niveles y portal APK."""
    nivel_seguro = parsear_entero_seguro(nivel_inicial, defecto=1, minimo=1)
    definicion_ini, tablero_ini = cargar_tablero_nivel_supaplex(nivel_seguro)
    catalogo_ini = listar_niveles_supaplex()
    estado_apk = inspeccionar_estado_apk_p8()

    # Incluir definiciones completas de niveles para que el cliente tambien pueda
    # operar en modo local offline si la red cae en medio de una partida.
    niveles_completos: List[Dict[str, Any]] = []
    for num in sorted(CATALOGO_NIVELES_SUPAPLEX.keys()):
        d_item = CATALOGO_NIVELES_SUPAPLEX[num]
        _, t_item = cargar_tablero_nivel_supaplex(num)
        niveles_completos.append(
            {
                "definicion": asdict(d_item),
                "tablero_inicial": asdict(t_item),
            }
        )

    payload_cliente = {
        "proyecto": PROYECTO_NOMBRE,
        "codigo_interno": PROYECTO_CODIGO_INTERNO,
        "parte_actual": PARTE_OCTAVA,
        "total_partes": TOTAL_PARTES_ACTUALIZADO,
        "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
        "nivel_inicial": asdict(definicion_ini),
        "tablero_inicial": asdict(tablero_ini),
        "catalogo_resumen": catalogo_ini,
        "niveles_completos": niveles_completos,
        "paleta": PALETA_SUPAPLEX_NITIDA_P7,
        "portal_apk": asdict(estado_apk),
    }
    json_payload = json.dumps(payload_cliente, ensure_ascii=False).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
  <meta name="theme-color" content="#0A101D" />
  <link rel="manifest" href="/manifest.json" />
  <title>{PROYECTO_NOMBRE} — Parte 8 Full Grafica</title>
  <style>
    :root {{
      --bg-base: #05070D;
      --bg-panel: #0B111E;
      --bg-card: #121B2E;
      --bg-card-hover: #192640;
      --borde: #27385C;
      --texto: #F8FAFC;
      --texto-suave: #94A3B8;
      --oro: #FACC15;
      --cian: #38BDF8;
      --verde: #22C55E;
      --rojo: #EF4444;
      --morado: #C084FC;
      --naranja: #F97316;
    }}

    * {{
      box-sizing: border-box;
      -webkit-tap-highlight-color: transparent;
    }}

    html, body {{
      margin: 0;
      padding: 0;
      background: var(--bg-base);
      color: var(--texto);
      font-family: "Courier New", Courier, monospace;
      min-height: 100vh;
      overflow-x: hidden;
    }}

    .contenedor {{
      max-width: 1220px;
      margin: 0 auto;
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}

    .cabecera {{
      background: linear-gradient(135deg, #0D1526 0%, #142038 100%);
      border: 2px solid var(--borde);
      border-radius: 10px;
      padding: 12px 16px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }}

    .titulo-app {{
      font-size: 18px;
      font-weight: 800;
      color: var(--oro);
      letter-spacing: 0.5px;
    }}

    .subtitulo-app {{
      font-size: 12px;
      color: var(--cian);
      margin-top: 2px;
    }}

    .badge-libre {{
      background: rgba(34, 197, 94, 0.16);
      border: 1px solid var(--verde);
      color: #86EFAC;
      padding: 5px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
    }}

    .barra-pestanas {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      background: var(--bg-panel);
      border: 2px solid var(--borde);
      border-radius: 10px;
      padding: 8px;
    }}

    .pestana-btn {{
      background: var(--bg-card);
      border: 2px solid var(--borde);
      color: var(--texto-suave);
      padding: 8px 14px;
      border-radius: 7px;
      font-family: inherit;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
    }}

    .pestana-btn.activa {{
      background: #1E3A8A;
      border-color: #60A5FA;
      color: #FFFFFF;
    }}

    .vista-seccion {{
      display: none;
      flex-direction: column;
      gap: 12px;
    }}

    .vista-seccion.activa {{
      display: flex;
    }}

    .hud-fila {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
      gap: 8px;
    }}

    .tarjeta-hud {{
      background: var(--bg-panel);
      border: 2px solid var(--borde);
      border-radius: 8px;
      padding: 8px 10px;
    }}

    .hud-etiqueta {{
      font-size: 11px;
      color: var(--texto-suave);
      display: block;
    }}

    .hud-valor {{
      font-size: 15px;
      font-weight: 800;
      margin-top: 2px;
      display: block;
    }}

    .c-oro {{ color: var(--oro); }}
    .c-cian {{ color: var(--cian); }}
    .c-verde {{ color: var(--verde); }}
    .c-rojo {{ color: var(--rojo); }}
    .c-morado {{ color: var(--morado); }}

    .controles-juego {{
      background: var(--bg-panel);
      border: 2px solid var(--borde);
      border-radius: 10px;
      padding: 10px 12px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }}

    .grupo-btn {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }}

    select, button, a.btn-link {{
      font-family: inherit;
      font-size: 13px;
      font-weight: 700;
      border-radius: 7px;
      border: 2px solid var(--borde);
      background: var(--bg-card);
      color: var(--texto);
      padding: 8px 12px;
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
    }}

    button:hover, select:hover, a.btn-link:hover {{
      border-color: var(--cian);
      background: var(--bg-card-hover);
    }}

    button.btn-azul, a.btn-azul {{
      background: #1D4ED8;
      border-color: #60A5FA;
    }}

    button.btn-verde, a.btn-verde {{
      background: #14532D;
      border-color: #4ADE80;
    }}

    button.btn-naranja {{
      background: #7C2D12;
      border-color: #FB923C;
    }}

    button.btn-oro, a.btn-oro {{
      background: #713F12;
      border-color: #FACC15;
      color: #FEF08A;
    }}

    .escenario-canvas {{
      background: #04060B;
      border: 3px solid var(--borde);
      border-radius: 10px;
      padding: 10px;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 8px;
    }}

    canvas#lienzoSupaplexP8 {{
      display: block;
      max-width: 100%;
      height: auto;
      image-rendering: pixelated;
      image-rendering: crisp-edges;
      border: 2px solid #1E293B;
      background: #070A12;
    }}

    .cinta-estado {{
      width: 100%;
      background: var(--bg-panel);
      border: 1px solid var(--borde);
      border-radius: 7px;
      padding: 8px 12px;
      font-size: 12px;
      color: var(--oro);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 8px;
    }}

    .pista-caja {{
      width: 100%;
      background: #0D1628;
      border-left: 4px solid var(--cian);
      border-radius: 6px;
      padding: 8px 12px;
      font-size: 12px;
      color: #CBD5E1;
    }}

    .mando-tactil {{
      background: var(--bg-panel);
      border: 2px solid var(--borde);
      border-radius: 10px;
      padding: 12px;
      display: grid;
      grid-template-columns: 1fr auto;
      gap: 14px;
      align-items: center;
    }}

    .cruceta {{
      display: grid;
      grid-template-columns: repeat(3, 66px);
      grid-template-rows: repeat(3, 58px);
      gap: 6px;
      justify-content: center;
    }}

    .btn-dir {{
      font-size: 19px;
      font-weight: 800;
      touch-action: manipulation;
      user-select: none;
    }}

    .hueco-vacio {{
      visibility: hidden;
    }}

    .acciones-laterales {{
      display: flex;
      flex-direction: column;
      gap: 8px;
      min-width: 165px;
    }}

    .leyenda-entidades {{
      background: var(--bg-panel);
      border: 2px solid var(--borde);
      border-radius: 10px;
      padding: 10px 12px;
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      font-size: 12px;
      color: var(--texto-suave);
    }}

    .item-leyenda {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }}

    .muestra-color {{
      width: 14px;
      height: 14px;
      border-radius: 3px;
      border: 1px solid rgba(255,255,255,0.3);
      display: inline-block;
    }}

    .rejilla-niveles {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
      gap: 10px;
    }}

    .tarjeta-nivel {{
      background: var(--bg-panel);
      border: 2px solid var(--borde);
      border-radius: 9px;
      padding: 10px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }}

    .tarjeta-nivel.activo {{
      border-color: var(--oro);
      box-shadow: 0 0 0 1px rgba(250, 204, 21, 0.35);
    }}

    .cab-nivel {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 6px;
      font-size: 13px;
      font-weight: 800;
      color: var(--oro);
    }}

    .meta-nivel {{
      font-size: 11px;
      color: var(--texto-suave);
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }}

    .mini-canvas {{
      width: 100%;
      height: 92px;
      background: #050811;
      border: 1px solid #1E293B;
      border-radius: 6px;
      image-rendering: pixelated;
    }}

    .portal-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 12px;
    }}

    .tarjeta-portal {{
      background: var(--bg-panel);
      border: 2px solid var(--borde);
      border-radius: 10px;
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }}

    .tarjeta-portal h3 {{
      margin: 0;
      font-size: 15px;
      color: var(--oro);
    }}

    .tarjeta-portal p, .tarjeta-portal li {{
      font-size: 12px;
      line-height: 1.5;
      color: #CBD5E1;
    }}

    .tarjeta-portal ol {{
      margin: 0;
      padding-left: 18px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }}

    @media (max-width: 700px) {{
      .mando-tactil {{
        grid-template-columns: 1fr;
        justify-items: center;
      }}
      .acciones-laterales {{
        width: 100%;
        flex-direction: row;
        flex-wrap: wrap;
        justify-content: center;
      }}
    }}
  </style>
</head>
<body>
  <div class="contenedor">
    <header class="cabecera">
      <div>
        <div class="titulo-app">{PROYECTO_NOMBRE} — PARTE 8 FULL GRAFICA</div>
        <div class="subtitulo-app">Motor Visual Clasico Supaplex • Sincronizacion SQLite + Offline + Portal APK</div>
      </div>
      <div class="badge-libre">✓ TODOS LOS NIVELES DESBLOQUEADOS</div>
    </header>

    <nav class="barra-pestanas" aria-label="Secciones de la aplicacion">
      <button class="pestana-btn activa" data-tab="tabJuego">🎮 Juego en Vivo</button>
      <button class="pestana-btn" data-tab="tabNiveles">🗺️ Todos los Niveles (12+)</button>
      <button class="pestana-btn" data-tab="tabApk">📲 Instalar / Descargar APK</button>
    </nav>

    <!-- ================= PESTAÑA 1: JUEGO EN VIVO ================= -->
    <section id="tabJuego" class="vista-seccion activa">
      <div class="hud-fila">
        <div class="tarjeta-hud">
          <span class="hud-etiqueta">Nivel Actual</span>
          <span class="hud-valor c-oro" id="p8HudNivel">1</span>
        </div>
        <div class="tarjeta-hud">
          <span class="hud-etiqueta">Infotrones</span>
          <span class="hud-valor c-cian" id="p8HudInfo">0 / 3</span>
        </div>
        <div class="tarjeta-hud">
          <span class="hud-etiqueta">Salida</span>
          <span class="hud-valor c-rojo" id="p8HudSalida">CERRADA</span>
        </div>
        <div class="tarjeta-hud">
          <span class="hud-etiqueta">Movimientos</span>
          <span class="hud-valor" id="p8HudMovs">0</span>
        </div>
        <div class="tarjeta-hud">
          <span class="hud-etiqueta">Estado Murphy</span>
          <span class="hud-valor c-verde" id="p8HudEstado">VIVO</span>
        </div>
      </div>

      <div class="controles-juego">
        <div class="grupo-btn">
          <label for="p8SelNivel" style="font-size:12px;color:var(--texto-suave);">Ir a nivel:</label>
          <select id="p8SelNivel" aria-label="Seleccionar nivel desbloqueado"></select>
          <button class="btn-azul" id="p8BtnAnt">◀ Ant</button>
          <button class="btn-azul" id="p8BtnSig">Sig ▶</button>
        </div>
        <div class="grupo-btn">
          <button class="btn-naranja" id="p8BtnReiniciar">↻ Reiniciar</button>
          <button class="btn-verde" id="p8BtnGuardar">💾 Guardar SQLite</button>
          <button id="p8BtnCargar">📂 Cargar Guardada</button>
        </div>
      </div>

      <div class="escenario-canvas">
        <canvas id="lienzoSupaplexP8" width="512" height="192"></canvas>
        <div class="cinta-estado">
          <span id="p8TxtEstado">Listo. Usa flechas/WASD o los botones tactiles para mover a Murphy.</span>
          <span id="p8TxtSync" style="color:var(--cian);">Enlace Servidor + Respaldo Local Listo</span>
        </div>
        <div class="pista-caja" id="p8TxtPista">
          Pista clasica: Limpia la base con cuidado, recoge los Infotrones y evita dejar Zonks sueltos sobre tu cabeza.
        </div>
      </div>

      <div class="mando-tactil">
        <div class="cruceta">
          <div class="hueco-vacio"></div>
          <button class="btn-dir" data-dir="UP" aria-label="Mover arriba">▲</button>
          <div class="hueco-vacio"></div>
          <button class="btn-dir" data-dir="LEFT" aria-label="Mover izquierda">◀</button>
          <button class="btn-dir" data-dir="DOWN" aria-label="Mover abajo">▼</button>
          <button class="btn-dir" data-dir="RIGHT" aria-label="Mover derecha">▶</button>
        </div>
        <div class="acciones-laterales">
          <button class="btn-naranja" id="p8BtnReiniciarPad">Reiniciar Nivel (R)</button>
          <button id="p8BtnTamCelda">Nitidez Celda: 32px</button>
          <button class="btn-oro" id="p8BtnIrApk">📲 Portal APK / Offline</button>
        </div>
      </div>

      <div class="leyenda-entidades">
        <span class="item-leyenda"><i class="muestra-color" style="background:#FACC15;"></i>Murphy</span>
        <span class="item-leyenda"><i class="muestra-color" style="background:#94A3B8;"></i>Zonk</span>
        <span class="item-leyenda"><i class="muestra-color" style="background:#0EA5E9;"></i>Infotron</span>
        <span class="item-leyenda"><i class="muestra-color" style="background:#7A4928;"></i>Base</span>
        <span class="item-leyenda"><i class="muestra-color" style="background:#5A6577;"></i>Muro</span>
        <span class="item-leyenda"><i class="muestra-color" style="background:#B8862D;"></i>Muro Dorado</span>
        <span class="item-leyenda"><i class="muestra-color" style="background:#F97316;"></i>Snik Snak</span>
        <span class="item-leyenda"><i class="muestra-color" style="background:#38BDF8;"></i>Electron</span>
        <span class="item-leyenda"><i class="muestra-color" style="background:#C084FC;"></i>Portal</span>
        <span class="item-leyenda"><i class="muestra-color" style="background:#22C55E;"></i>Salida</span>
      </div>
    </section>

    <!-- ================= PESTAÑA 2: TODOS LOS NIVELES ================= -->
    <section id="tabNiveles" class="vista-seccion">
      <div class="controles-juego">
        <div>
          <strong style="color:var(--oro);font-size:14px;">Catalogo Completo — Todos los Niveles Desbloqueados</strong>
          <div style="font-size:12px;color:var(--texto-suave);">Toca "Jugar Ahora" en cualquier nivel para cargarlo al instante en el tablero.</div>
        </div>
        <button class="btn-azul" id="p8BtnVolverJuego">🎮 Volver al Tablero</button>
      </div>
      <div class="rejilla-niveles" id="p8RejillaNiveles"></div>
    </section>

    <!-- ================= PESTAÑA 3: INSTALAR / DESCARGAR APK ================= -->
    <section id="tabApk" class="vista-seccion">
      <div class="portal-grid">
        <div class="tarjeta-portal">
          <h3>📲 Descarga Directa de APK e Instalacion en Android</h3>
          <p id="p8EstadoApkTexto">Verificando disponibilidad del archivo APK en el servidor...</p>
          <div class="grupo-btn">
            <a class="btn-verde" id="p8LinkDescargarApk" href="/descargar-apk">⬇ Descargar APK (murphy_supaplex.apk)</a>
            <button class="btn-azul" id="p8BtnInstalarPwa">⚡ Instalar App Web (PWA)</button>
          </div>
          <ol id="p8ListaPasosApk"></ol>
        </div>

        <div class="tarjeta-portal">
          <h3>🧭 Flujo Para Tu Papa (Sin Depender de la Nube al Jugar)</h3>
          <p>
            Una vez que el instalador <strong>APK</strong> o la <strong>App Web (PWA)</strong> quede instalado en el telefono de tu papa:
          </p>
          <ol>
            <li>Abre tu pagina web desde el navegador del telefono y toca <strong>Descargar APK</strong> (o instala la PWA desde el menu del navegador).</li>
            <li>Si Android pregunta por instalar desde el navegador o fuente externa, confirma para instalar <strong>{PROYECTO_NOMBRE}</strong>.</li>
            <li>Una vez instalado, entra desde el icono en el telefono: todos los niveles estan abiertos desde el inicio y cuenta con respaldo local si no hay conexion.</li>
            <li>Para futuros juegos tuyos, puedes usar esta misma estructura de portal de descarga y empaquetado.</li>
          </ol>
          <div class="grupo-btn">
            <a class="btn-link" href="/juego/graficos/visor">Ver Visor Parte 7</a>
            <a class="btn-link" href="/juego/persistencia/estado">Ver Estado SQLite</a>
          </div>
        </div>
      </div>
    </section>
  </div>

  <script>
  (() => {{
    const APP_DATA = {json_payload};
    const canvas = document.getElementById("lienzoSupaplexP8");
    const ctx = canvas.getContext("2d");

    let tileSize = 32;
    let tablero = structuredClone(APP_DATA.tablero_inicial);
    let nivelMeta = structuredClone(APP_DATA.nivel_inicial);
    let partidaInicioMs = Date.now();
    let frameNum = 0;
    let eventoFlash = null;
    let eventoFlashFrames = 0;
    let deferredPromptPwa = null;

    const p8SelNivel = document.getElementById("p8SelNivel");
    const p8HudNivel = document.getElementById("p8HudNivel");
    const p8HudInfo = document.getElementById("p8HudInfo");
    const p8HudSalida = document.getElementById("p8HudSalida");
    const p8HudMovs = document.getElementById("p8HudMovs");
    const p8HudEstado = document.getElementById("p8HudEstado");
    const p8TxtEstado = document.getElementById("p8TxtEstado");
    const p8TxtSync = document.getElementById("p8TxtSync");
    const p8TxtPista = document.getElementById("p8TxtPista");
    const p8RejillaNiveles = document.getElementById("p8RejillaNiveles");

    function activarPestana(tabId) {{
      document.querySelectorAll(".pestana-btn").forEach((b) => {{
        b.classList.toggle("activa", b.getAttribute("data-tab") === tabId);
      }});
      document.querySelectorAll(".vista-seccion").forEach((sec) => {{
        sec.classList.toggle("activa", sec.id === tabId);
      }});
      if (tabId === "tabNiveles") {{
        renderizarRejillaNiveles();
      }} else if (tabId === "tabApk") {{
        actualizarEstadoPortalApk();
      }}
    }}

    document.querySelectorAll(".pestana-btn").forEach((btn) => {{
      btn.addEventListener("click", () => activarPestana(btn.getAttribute("data-tab")));
    }});
    document.getElementById("p8BtnIrApk").addEventListener("click", () => activarPestana("tabApk"));
    document.getElementById("p8BtnVolverJuego").addEventListener("click", () => activarPestana("tabJuego"));

    function poblarSelectNiveles() {{
      p8SelNivel.innerHTML = "";
      (APP_DATA.catalogo_resumen || []).forEach((item) => {{
        const opt = document.createElement("option");
        opt.value = String(item.numero);
        opt.textContent = `${{item.codigo}} - ${{item.titulo}}`;
        if (Number(item.numero) === Number(tablero.nivel_numero)) {{
          opt.selected = true;
        }}
        p8SelNivel.appendChild(opt);
      }});
    }}

    function actualizarHUD() {{
      const num = Number(tablero.nivel_numero || 1);
      const rec = Number(tablero.infotrones_recolectados || 0);
      const req = Number(tablero.infotrones_requeridos || 0);
      const abierta = Boolean(tablero.salida_abierta);
      const vivo = Boolean(tablero.murphy_vivo);
      const completado = Boolean(tablero.salida_alcanzada);

      p8HudNivel.textContent = String(num);
      p8HudInfo.textContent = `${{rec}} / ${{req}}`;
      p8HudSalida.textContent = abierta ? "ABIERTA" : "CERRADA";
      p8HudSalida.className = `hud-valor ${{abierta ? "c-verde" : "c-rojo"}}`;
      p8HudMovs.textContent = String(tablero.movimientos || 0);

      if (completado) {{
        p8HudEstado.textContent = "COMPLETADO";
        p8HudEstado.className = "hud-valor c-verde";
      }} else if (!vivo) {{
        p8HudEstado.textContent = "ELIMINADO";
        p8HudEstado.className = "hud-valor c-rojo";
      }} else {{
        p8HudEstado.textContent = "VIVO";
        p8HudEstado.className = "hud-valor c-verde";
      }}

      p8TxtEstado.textContent = tablero.mensaje_estado || "Listo.";
      p8TxtPista.textContent = `Pista clasica: ${{nivelMeta.pista_clasica || "Recolecta los Infotrones y ve a la salida."}}`;
      if (p8SelNivel.querySelector(`option[value="${{num}}"]`)) {{
        p8SelNivel.value = String(num);
      }}
    }}

    function ajustarCanvasPrincipal() {{
      const filas = Number(tablero.filas || 6);
      const cols = Number(tablero.columnas || 16);
      const anchoLogico = cols * tileSize;
      const altoLogico = filas * tileSize;
      const dpr = Math.min(window.devicePixelRatio || 1, 3);

      canvas.width = Math.max(1, Math.floor(anchoLogico * dpr));
      canvas.height = Math.max(1, Math.floor(altoLogico * dpr));
      canvas.style.width = `${{anchoLogico}}px`;
      canvas.style.height = `${{altoLogico}}px`;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.imageSmoothingEnabled = false;
    }}

    function dibujarCeldaEnContexto(g, x, y, s, cel, fase, murphyDir, salidaAbierta) {{
      const p = APP_DATA.paleta;
      if (cel === "#" || cel === "=") {{
        const dorado = cel === "=";
        const cClaro = dorado ? p.muro_dorado_claro : p.muro_claro;
        const cBase = dorado ? p.muro_dorado_base : p.muro_base;
        const cOscuro = dorado ? p.muro_dorado_oscuro : p.muro_oscuro;
        g.fillStyle = cBase;
        g.fillRect(x, y, s, s);
        g.fillStyle = cClaro;
        g.fillRect(x, y, s, Math.max(2, s * 0.1));
        g.fillRect(x, y, Math.max(2, s * 0.1), s);
        g.fillStyle = cOscuro;
        g.fillRect(x, y + s - Math.max(2, s * 0.1), s, Math.max(2, s * 0.1));
        g.fillRect(x + s - Math.max(2, s * 0.1), y, Math.max(2, s * 0.1), s);
        const pad = Math.max(3, Math.floor(s * 0.22));
        g.strokeStyle = cOscuro;
        g.lineWidth = 1.5;
        g.strokeRect(x + pad, y + pad, s - pad * 2, s - pad * 2);
      }} else if (cel === ":") {{
        g.fillStyle = p.base_tierra_base;
        g.fillRect(x, y, s, s);
        g.fillStyle = p.base_tierra_claro;
        const paso = Math.max(5, Math.floor(s / 4));
        for (let dy = 2; dy < s - 2; dy += paso) {{
          for (let dx = 2; dx < s - 2; dx += paso) {{
            g.fillRect(x + dx, y + dy, Math.max(1.5, s * 0.06), Math.max(1.5, s * 0.06));
          }}
        }}
        g.fillStyle = p.base_tierra_oscuro;
        g.fillRect(x, y + s - 2, s, 2);
      }} else if (cel === "O") {{
        const cx = x + s * 0.5;
        const cy = y + s * 0.5;
        const r = s * 0.42;
        g.beginPath();
        g.arc(cx, cy, r, 0, Math.PI * 2);
        g.fillStyle = p.zonk_base;
        g.fill();
        g.lineWidth = Math.max(1.5, s * 0.06);
        g.strokeStyle = p.zonk_oscuro;
        g.stroke();
        g.beginPath();
        g.arc(cx - r * 0.28, cy - r * 0.28, r * 0.34, 0, Math.PI * 2);
        g.fillStyle = p.zonk_claro;
        g.fill();
      }} else if (cel === "*") {{
        const cx = x + s * 0.5;
        const cy = y + s * 0.5;
        const r = s * 0.40;
        const pulso = 0.82 + 0.18 * Math.sin(fase * 0.15);
        g.beginPath();
        g.arc(cx, cy, r, 0, Math.PI * 2);
        g.fillStyle = p.infotron_base;
        g.fill();
        g.lineWidth = Math.max(1.5, s * 0.06);
        g.strokeStyle = p.infotron_oscuro;
        g.stroke();
        g.beginPath();
        g.arc(cx, cy, r * 0.56 * pulso, 0, Math.PI * 2);
        g.fillStyle = p.infotron_claro;
        g.fill();
      }} else if (cel === "E") {{
        const brillo = salidaAbierta ? (0.72 + 0.28 * Math.sin(fase * 0.22)) : 0.45;
        g.save();
        g.fillStyle = salidaAbierta ? p.salida_abierta : p.salida_cerrada;
        g.globalAlpha = brillo;
        g.fillRect(x + s * 0.1, y + s * 0.1, s * 0.8, s * 0.8);
        g.globalAlpha = 1;
        g.strokeStyle = "#F8FAFC";
        g.lineWidth = Math.max(1.5, s * 0.06);
        g.strokeRect(x + s * 0.14, y + s * 0.14, s * 0.72, s * 0.72);
        g.restore();
      }} else if (cel === "P") {{
        const cx = x + s * 0.5;
        const cy = y + s * 0.5;
        const r = s * 0.38;
        g.beginPath();
        g.arc(cx, cy, r, 0, Math.PI * 2);
        g.fillStyle = p.portal_base;
        g.fill();
        g.lineWidth = Math.max(1.5, s * 0.06);
        g.strokeStyle = p.portal_nucleo;
        g.stroke();
        const rot = fase * 0.16;
        g.strokeStyle = "#F5D0FE";
        g.beginPath();
        g.moveTo(cx - Math.cos(rot) * r * 0.6, cy - Math.sin(rot) * r * 0.6);
        g.lineTo(cx + Math.cos(rot) * r * 0.6, cy + Math.sin(rot) * r * 0.6);
        g.stroke();
      }} else if (cel === "S" || cel === "X") {{
        const esElectron = cel === "X";
        const cx = x + s * 0.5;
        const cy = y + s * 0.5;
        const r = s * 0.40;
        g.beginPath();
        g.arc(cx, cy, r, 0, Math.PI * 2);
        g.fillStyle = esElectron ? p.electron_base : p.snik_snak_base;
        g.fill();
        g.lineWidth = Math.max(1.5, s * 0.06);
        g.strokeStyle = esElectron ? p.electron_nucleo : p.snik_snak_oscuro;
        g.stroke();
        const ang = fase * (esElectron ? 0.35 : 0.22);
        g.fillStyle = esElectron ? p.electron_nucleo : "#FEF08A";
        g.beginPath();
        g.arc(cx + Math.cos(ang) * r * 0.35, cy + Math.sin(ang) * r * 0.35, r * 0.24, 0, Math.PI * 2);
        g.fill();
      }} else if (cel === "M") {{
        const cx = x + s * 0.5;
        const cy = y + s * 0.5;
        const r = s * 0.42;
        const boca = 0.14 + 0.18 * Math.abs(Math.sin(fase * 0.25));
        let angBase = 0;
        if (murphyDir === "DOWN") angBase = Math.PI * 0.5;
        else if (murphyDir === "LEFT") angBase = Math.PI;
        else if (murphyDir === "UP") angBase = -Math.PI * 0.5;

        g.beginPath();
        g.moveTo(cx, cy);
        g.arc(cx, cy, r, angBase + boca, angBase + Math.PI * 2 - boca);
        g.closePath();
        g.fillStyle = p.murphy_amarillo;
        g.fill();
        g.lineWidth = Math.max(1.5, s * 0.06);
        g.strokeStyle = p.murphy_sombra;
        g.stroke();

        g.fillStyle = p.murphy_rojo;
        g.fillRect(x + s * 0.28, y + s * 0.14, s * 0.44, Math.max(2, s * 0.12));

        g.fillStyle = p.murphy_ojo;
        g.beginPath();
        g.arc(cx + Math.cos(angBase - 0.5) * r * 0.35, cy + Math.sin(angBase - 0.5) * r * 0.35, Math.max(1.5, s * 0.07), 0, Math.PI * 2);
        g.fill();
      }}
    }}

    function renderizarTableroPrincipal() {{
      frameNum += 1;
      const grilla = tablero.grilla || [];
      const filas = grilla.length;
      const cols = filas > 0 ? grilla[0].length : 0;

      ctx.fillStyle = APP_DATA.paleta.vacio;
      ctx.fillRect(0, 0, cols * tileSize, filas * tileSize);

      for (let r = 0; r < filas; r++) {{
        for (let c = 0; c < cols; c++) {{
          dibujarCeldaEnContexto(
            ctx,
            c * tileSize,
            r * tileSize,
            tileSize,
            grilla[r][c],
            frameNum,
            tablero.murphy_dir || "RIGHT",
            Boolean(tablero.salida_abierta)
          );
        }}
      }}

      if (eventoFlash && eventoFlashFrames > 0) {{
        eventoFlashFrames -= 1;
        const fx = (eventoFlash.col + 0.5) * tileSize;
        const fy = (eventoFlash.row + 0.5) * tileSize;
        ctx.save();
        ctx.strokeStyle = eventoFlash.color || "#FACC15";
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.arc(fx, fy, tileSize * (0.3 + (1 - eventoFlashFrames / 12) * 0.45), 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }}
    }}

    // Motor local de respaldo offline para mantener jugabilidad fluida sin red
    function simularTurnoLocalOffline(direccion) {{
      const deltas = {{ UP: [-1, 0], DOWN: [1, 0], LEFT: [0, -1], RIGHT: [0, 1] }};
      const d = deltas[direccion];
      if (!d || !tablero.murphy_vivo || tablero.salida_alcanzada) return tablero;
      tablero.murphy_dir = direccion;
      const r0 = tablero.murphy_fila;
      const c0 = tablero.murphy_col;
      const r1 = r0 + d[0];
      const c1 = c0 + d[1];
      const g = tablero.grilla;
      if (r1 < 0 || r1 >= g.length || c1 < 0 || c1 >= g[0].length) return tablero;
      const dest = g[r1][c1];

      if (dest === "O" && (direccion === "LEFT" || direccion === "RIGHT")) {{
        const r2 = r1 + d[0];
        const c2 = c1 + d[1];
        if (r2 >= 0 && r2 < g.length && c2 >= 0 && c2 < g[0].length && g[r2][c2] === ".") {{
          g[r2][c2] = "O";
          g[r1][c1] = "M";
          g[r0][c0] = ".";
          tablero.murphy_fila = r1;
          tablero.murphy_col = c1;
          tablero.movimientos = Number(tablero.movimientos || 0) + 1;
          tablero.mensaje_estado = "Zonk empujado (modo local).";
        }}
      }} else if (dest === "." || dest === ":" || dest === "*" || (dest === "E" && tablero.salida_abierta)) {{
        if (dest === "*") {{
          tablero.infotrones_recolectados = Number(tablero.infotrones_recolectados || 0) + 1;
          if (tablero.infotrones_recolectados >= Number(tablero.infotrones_requeridos || 0)) {{
            tablero.salida_abierta = true;
          }}
        }}
        if (dest === "E" && tablero.salida_abierta) {{
          tablero.salida_alcanzada = true;
          tablero.mensaje_estado = "Nivel completado (modo local).";
        }} else {{
          tablero.mensaje_estado = `Murphy movido a ${{direccion}} (modo local).`;
        }}
        g[r1][c1] = "M";
        g[r0][c0] = ".";
        tablero.murphy_fila = r1;
        tablero.murphy_col = c1;
        tablero.movimientos = Number(tablero.movimientos || 0) + 1;
      }}

      // Gravedad simple local
      for (let r = g.length - 2; r >= 0; r--) {{
        for (let c = 0; c < g[0].length; c++) {{
          if ((g[r][c] === "O" || g[r][c] === "*") && g[r + 1][c] === ".") {{
            g[r + 1][c] = g[r][c];
            g[r][c] = ".";
          }}
        }}
      }}
      return tablero;
    }}

    async function notificarResultadoSiTermino(prevCompletado, prevVivo) {{
      const ahoraCompletado = Boolean(tablero.salida_alcanzada);
      const ahoraVivo = Boolean(tablero.murphy_vivo);
      const durSeg = Math.max(0.1, (Date.now() - partidaInicioMs) / 1000);

      if (!prevCompletado && ahoraCompletado) {{
        eventoFlash = {{ row: tablero.murphy_fila, col: tablero.murphy_col, color: "#22C55E" }};
        eventoFlashFrames = 14;
        try {{
          await fetch("/juego/records", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              nivel: tablero.nivel_numero,
              resultado: "completado",
              movimientos: tablero.movimientos,
              duracion_seg: durSeg,
              infotrones_recolectados: tablero.infotrones_recolectados,
              infotrones_requeridos: tablero.infotrones_requeridos,
              detalle: "Completado desde interfaz Parte 8"
            }})
          }});
        }} catch (_e) {{}}
      }} else if (prevVivo && !ahoraVivo) {{
        eventoFlash = {{ row: tablero.murphy_fila, col: tablero.murphy_col, color: "#EF4444" }};
        eventoFlashFrames = 14;
        try {{
          await fetch("/juego/records", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              nivel: tablero.nivel_numero,
              resultado: "derrota",
              movimientos: tablero.movimientos,
              duracion_seg: durSeg,
              infotrones_recolectados: tablero.infotrones_recolectados,
              infotrones_requeridos: tablero.infotrones_requeridos,
              detalle: tablero.mensaje_estado || "Murphy eliminado"
            }})
          }});
        }} catch (_e) {{}}
      }}
    }}

    async function enviarMovimiento(direccion) {{
      const prevCompletado = Boolean(tablero.salida_alcanzada);
      const prevVivo = Boolean(tablero.murphy_vivo);

      try {{
        const resp = await fetch("/juego/turno", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{
            direccion: direccion,
            ticks_fisica: 2,
            tablero: tablero
          }})
        }});
        const data = await resp.json();
        if (data && data.ok && data.turno && data.turno.tablero) {{
          tablero = data.turno.tablero;
          p8TxtSync.textContent = "Sincronizado con motor servidor";
          actualizarHUD();
          await notificarResultadoSiTermino(prevCompletado, prevVivo);
          return;
        }}
      }} catch (_err) {{
        simularTurnoLocalOffline(direccion);
        p8TxtSync.textContent = "Respaldo local activo (sin red)";
        actualizarHUD();
        await notificarResultadoSiTermino(prevCompletado, prevVivo);
      }}
    }}

    function obtenerFallbackNivelLocal(num) {{
      const target = Number(num) || 1;
      const lista = APP_DATA.niveles_completos || [];
      if (!lista.length) return null;
      const idx = ((target - 1) % lista.length + lista.length) % lista.length;
      const base = structuredClone(lista[idx]);
      base.definicion.numero = target;
      base.tablero_inicial.nivel_numero = target;
      return base;
    }}

    async function cargarNivel(num) {{
      const nivelNum = Math.max(1, Number(num) || 1);
      try {{
        const resp = await fetch(`/juego/niveles/${{nivelNum}}`);
        const data = await resp.json();
        if (data && data.ok && data.tablero) {{
          tablero = data.tablero;
          nivelMeta = data.nivel || {{ numero: nivelNum, titulo: `Nivel ${{nivelNum}}` }};
          partidaInicioMs = Date.now();
          ajustarCanvasPrincipal();
          actualizarHUD();
          p8TxtSync.textContent = `Nivel ${{nivelNum}} listo (Todos desbloqueados)`;
          return;
        }}
      }} catch (_err) {{}}

      const localFallback = obtenerFallbackNivelLocal(nivelNum);
      if (localFallback) {{
        tablero = localFallback.tablero_inicial;
        nivelMeta = localFallback.definicion;
        partidaInicioMs = Date.now();
        ajustarCanvasPrincipal();
        actualizarHUD();
        p8TxtSync.textContent = `Nivel ${{nivelNum}} cargado en modo local`;
      }}
    }}

    async function guardarEnSQLite() {{
      try {{
        const resp = await fetch("/juego/partida/guardar", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{
            clave_partida: `nivel_${{tablero.nivel_numero}}_activo`,
            tablero: tablero
          }})
        }});
        const data = await resp.json();
        if (data && data.ok) {{
          p8TxtSync.textContent = `Partida guardada en SQLite (Nivel ${{tablero.nivel_numero}})`;
        }}
      }} catch (_err) {{
        p8TxtSync.textContent = "Error al guardar en SQLite";
      }}
    }}

    async function cargarGuardadaDesdeSQLite() {{
      const nivelNum = Number(tablero.nivel_numero || 1);
      try {{
        const resp = await fetch(`/juego/partida/cargar?nivel=${{nivelNum}}`);
        const data = await resp.json();
        if (data && data.ok && data.partida && data.partida.tablero) {{
          tablero = data.partida.tablero;
          ajustarCanvasPrincipal();
          actualizarHUD();
          p8TxtSync.textContent = `Partida restaurada desde SQLite (Nivel ${{tablero.nivel_numero}})`;
          return;
        }}
      }} catch (_err) {{}}
      p8TxtSync.textContent = "No se encontro partida guardada para este nivel";
    }}

    function renderizarRejillaNiveles() {{
      p8RejillaNiveles.innerHTML = "";
      const lista = APP_DATA.niveles_completos || [];
      lista.forEach((entry) => {{
        const def = entry.definicion;
        const tab = entry.tablero_inicial;
        const esActual = Number(def.numero) === Number(tablero.nivel_numero);

        const card = document.createElement("div");
        card.className = `tarjeta-nivel ${{esActual ? "activo" : ""}}`;

        const cab = document.createElement("div");
        cab.className = "cab-nivel";
        cab.innerHTML = `<span>${{def.codigo}} • ${{def.titulo}}</span><span style="color:var(--verde);font-size:11px;">LIBRE</span>`;

        const mini = document.createElement("canvas");
        mini.className = "mini-canvas";
        mini.width = 240;
        mini.height = 92;
        const mctx = mini.getContext("2d");
        const g = tab.grilla || [];
        const rows = g.length || 1;
        const cols = (g[0] && g[0].length) || 1;
        const cellS = Math.max(4, Math.min(Math.floor(232 / cols), Math.floor(84 / rows)));
        const offX = Math.floor((240 - cols * cellS) / 2);
        const offY = Math.floor((92 - rows * cellS) / 2);
        mctx.fillStyle = "#050811";
        mctx.fillRect(0, 0, 240, 92);
        for (let r = 0; r < rows; r++) {{
          for (let c = 0; c < cols; c++) {{
            dibujarCeldaEnContexto(mctx, offX + c * cellS, offY + r * cellS, cellS, g[r][c], 0, "RIGHT", false);
          }}
        }}

        const meta = document.createElement("div");
        meta.className = "meta-nivel";
        meta.innerHTML = `<span>Dif: ${{def.dificultad}}</span><span>•</span><span>Meta Info: ${{tab.infotrones_requeridos}}</span><span>•</span><span>Enemigos: ${{(tab.enemigos || []).length}}</span>`;

        const btnJugar = document.createElement("button");
        btnJugar.className = "btn-azul";
        btnJugar.textContent = `▶ Jugar ${{(def.codigo || "Nivel")}}`;
        btnJugar.addEventListener("click", async () => {{
          activarPestana("tabJuego");
          await cargarNivel(def.numero);
        }});

        card.appendChild(cab);
        card.appendChild(mini);
        card.appendChild(meta);
        card.appendChild(btnJugar);
        p8RejillaNiveles.appendChild(card);
      }});
    }}

    function actualizarEstadoPortalApk() {{
      const info = APP_DATA.portal_apk || {{}};
      const txt = document.getElementById("p8EstadoApkTexto");
      const lista = document.getElementById("p8ListaPasosApk");

      if (info.apk_disponible_en_disco) {{
        txt.innerHTML = `<strong style="color:var(--verde);">APK listo para descarga directa:</strong> <code>${{info.archivo_apk_esperado}}</code> (${{info.tamano_apk_bytes}} bytes).`;
      }} else {{
        txt.innerHTML = `<strong style="color:var(--oro);">Aun no hay archivo APK compilado en <code>static/murphy_supaplex.apk</code>.</strong> Sigue estos pasos para generarlo, subirlo y dejarlo listo para tu papa:`;
      }}

      lista.innerHTML = "";
      (info.pasos_apk_offline || []).forEach((paso) => {{
        const li = document.createElement("li");
        li.textContent = paso;
        lista.appendChild(li);
      }});
    }}

    document.querySelectorAll("[data-dir]").forEach((btn) => {{
      btn.addEventListener("click", () => enviarMovimiento(btn.getAttribute("data-dir")));
    }});

    p8SelNivel.addEventListener("change", (ev) => cargarNivel(ev.target.value));
    document.getElementById("p8BtnAnt").addEventListener("click", () => {{
      const act = Number(tablero.nivel_numero || 1);
      cargarNivel(act > 1 ? act - 1 : 12);
    }});
    document.getElementById("p8BtnSig").addEventListener("click", () => {{
      const act = Number(tablero.nivel_numero || 1);
      cargarNivel(act + 1);
    }});

    const reiniciarNivelFn = () => cargarNivel(tablero.nivel_numero || 1);
    document.getElementById("p8BtnReiniciar").addEventListener("click", reiniciarNivelFn);
    document.getElementById("p8BtnReiniciarPad").addEventListener("click", reiniciarNivelFn);
    document.getElementById("p8BtnGuardar").addEventListener("click", guardarEnSQLite);
    document.getElementById("p8BtnCargar").addEventListener("click", cargarGuardadaDesdeSQLite);

    document.getElementById("p8BtnTamCelda").addEventListener("click", (ev) => {{
      tileSize = tileSize === 32 ? 40 : (tileSize === 40 ? 24 : 32);
      ev.target.textContent = `Nitidez Celda: ${{tileSize}}px`;
      ajustarCanvasPrincipal();
    }});

    window.addEventListener("beforeinstallprompt", (ev) => {{
      ev.preventDefault();
      deferredPromptPwa = ev;
    }});

    document.getElementById("p8BtnInstalarPwa").addEventListener("click", async () => {{
      if (deferredPromptPwa) {{
        deferredPromptPwa.prompt();
        await deferredPromptPwa.userChoice;
        deferredPromptPwa = null;
      }} else {{
        p8TxtSync.textContent = "Usa el menu del navegador -> 'Agregar a pantalla de inicio' para instalar PWA.";
      }}
    }});

    window.addEventListener("keydown", (ev) => {{
      const k = ev.key;
      if (k === "ArrowUp" || k === "w" || k === "W") {{
        ev.preventDefault();
        enviarMovimiento("UP");
      }} else if (k === "ArrowDown" || k === "s" || k === "S") {{
        ev.preventDefault();
        enviarMovimiento("DOWN");
      }} else if (k === "ArrowLeft" || k === "a" || k === "A") {{
        ev.preventDefault();
        enviarMovimiento("LEFT");
      }} else if (k === "ArrowRight" || k === "d" || k === "D") {{
        ev.preventDefault();
        enviarMovimiento("RIGHT");
      }} else if (k === "r" || k === "R") {{
        ev.preventDefault();
        reiniciarNivelFn();
      }}
    }});

    window.addEventListener("resize", ajustarCanvasPrincipal);

    if ("serviceWorker" in navigator) {{
      navigator.serviceWorker.register("/sw.js").catch(() => {{}});
    }}

    poblarSelectNiveles();
    ajustarCanvasPrincipal();
    actualizarHUD();

    function bucleAnimacionP8() {{
      renderizarTableroPrincipal();
      requestAnimationFrame(bucleAnimacionP8);
    }}
    requestAnimationFrame(bucleAnimacionP8);
  }})();
  </script>
</body>
</html>
"""


# ==============================================================================
# RUTAS HTTP DE LA PARTE 8 (APLICACION PRINCIPAL, PORTAL APK Y SERVICE WORKER)
# ==============================================================================

@app.route("/", methods=["GET"])
def ruta_raiz_parte_8():
    """Sirve la aplicacion grafica completa estilo Supaplex con todos los niveles libres."""
    nivel_param = parsear_entero_seguro(request.args.get("nivel", "1"), defecto=1, minimo=1)
    html = generar_html_aplicacion_completa_p8(nivel_inicial=nivel_param)
    return Response(html, mimetype="text/html; charset=utf-8")


@app.route("/parte-8", methods=["GET"])
def ruta_estado_parte_8():
    """Devuelve el estado de cierre de la Parte 8 y del portal de instalacion APK."""
    estado_apk = inspeccionar_estado_apk_p8()
    return _responder_json(
        {
            "estado": "ok",
            "parte": PARTE_OCTAVA,
            "total_partes": TOTAL_PARTES_ACTUALIZADO,
            "modulo": NOMBRE_MODULO_GRAFICO_P8,
            "todos_niveles_desbloqueados": TODOS_LOS_NIVELES_DESBLOQUEADOS,
            "portal_apk": asdict(estado_apk),
        }
    )


@app.route("/portal-apk", methods=["GET"])
def ruta_portal_apk_parte_8():
    """Abre directamente la aplicacion posicionada en la pestana de instalacion/APK."""
    nivel_param = parsear_entero_seguro(request.args.get("nivel", "1"), defecto=1, minimo=1)
    html = generar_html_aplicacion_completa_p8(nivel_inicial=nivel_param).replace(
        'data-tab="tabJuego" class="pestana-btn activa"',
        'data-tab="tabJuego" class="pestana-btn"',
    ).replace(
        'data-tab="tabApk" class="pestana-btn"',
        'data-tab="tabApk" class="pestana-btn activa"',
    ).replace(
        'id="tabJuego" class="vista-seccion activa"',
        'id="tabJuego" class="vista-seccion"',
    ).replace(
        'id="tabApk" class="vista-seccion"',
        'id="tabApk" class="vista-seccion activa"',
    )
    return Response(html, mimetype="text/html; charset=utf-8")


@app.route("/sw.js", methods=["GET"])
def ruta_service_worker_parte_8():
    """Sirve el Service Worker para soporte offline y cache inicial de la PWA."""
    js = generar_service_worker_js_p8()
    return Response(js, mimetype="application/javascript; charset=utf-8")


@app.route("/descargar-apk", methods=["GET"])
def ruta_descargar_apk_parte_8():
    """Descarga `static/murphy_supaplex.apk` si existe o explica su estado en JSON."""
    estado_apk = inspeccionar_estado_apk_p8()
    ruta_apk = Path(estado_apk.archivo_apk_esperado)
    if estado_apk.apk_disponible_en_disco and ruta_apk.exists():
        contenido_apk = ruta_apk.read_bytes()
        escribir_auditoria(
            accion="DESCARGA_APK_P8",
            detalle=f"Descarga solicitada para {APK_FILENAME_ESTANDAR} ({len(contenido_apk)} bytes).",
        )
        return Response(
            contenido_apk,
            mimetype="application/vnd.android.package-archive",
            headers={
                "Content-Disposition": f'attachment; filename="{APK_FILENAME_ESTANDAR}"',
                "Content-Length": str(len(contenido_apk)),
            },
        )

    return _responder_json(
        {
            "estado": "pendiente_compilar_apk",
            "codigo": 404,
            "mensaje": (
                f"Aun no existe '{APK_FILENAME_ESTANDAR}' en '{STATIC_DIR}'. "
                "Compila el APK y colocalo en static/murphy_supaplex.apk para descarga directa."
            ),
            "portal": asdict(estado_apk),
        },
        codigo_http=404,
    )

if __name__ == "__main__":
    puerto_arranque = parsear_entero_seguro(
        leer_env_limpio("PORT", str(DEFAULT_PORT)),
        defecto=DEFAULT_PORT,
        minimo=1,
        maximo=65535,
    )
    host_arranque = leer_env_limpio("HOST", DEFAULT_HOST)
    debug_arranque = parsear_booleano_seguro(leer_env_limpio("FLASK_DEBUG", "0"), defecto=False)

    escribir_evento_log(
        mensaje=f"Arrancando servidor {PROYECTO_CODIGO_INTERNO} en {host_arranque}:{puerto_arranque}",
        nivel="INFO",
        categoria="SERVIDOR",
    )
    app.run(host=host_arranque, port=puerto_arranque, debug=debug_arranque)
