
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
