#!/usr/bin/env bash
#
# Empaqueta un ZIP de release reproducible del plugin SIEM WordPress y verifica que NO
# contiene tests ni artefactos de desarrollo. El contenido sale de `git archive`
# (respeta los `export-ignore` de .gitattributes) y el ZIP se construye de forma
# determinista: TZ=UTC + mtime fijado a la epoch del commit + permisos
# normalizados a 0644/0755 dentro Y fuera del ZIP (dist/, .zip y .sha256, todo
# independiente del umask) + orden de entradas estable
# (find | sort) + sin campos extra ni entradas de directorio (zip -X -D). Con la
# MISMA versión de `zip` (Info-ZIP) sobre el MISMO SO, el mismo commit produce el
# MISMO SHA-256, verificable de forma independiente. NOTA: el
# stream DEFLATE de Info-ZIP no está especificado byte a byte entre versiones/SO,
# así que el SHA canónico se fija con el entorno de release (Linux + Info-ZIP);
# no se garantiza cross-implementación de zip.
#
# FAIL-CLOSED. Una build que no termina bien no puede dejar NADA publicable con el
# nombre del release — ni el artefacto de esta build ni el de la anterior, que una
# automatización confundiría con la salida buena:
#   1. El trap de limpieza se instala ANTES de cualquier operación fallable. El
#      bootstrap (resolver ROOT, cd, declarar estado, definir la limpieza,
#      instalar el trap) usa EXCLUSIVAMENTE builtins de Bash — nada de dirname
#      ni de otros comandos externos cuya ausencia (rc=127) mataría el script
#      sin trap y dejaría en pie artefactos de una build anterior.
#   2. Un LOCK DE CICLO COMPLETO serializa el uso de dist/: se adquiere antes
#      de purgar y se suelta después de la limpieza final, así que dos builds
#      no pueden manipular dist/ a la vez y la limpieza de una build fallida
#      jamás puede llevarse por delante el artefacto válido de otra.
#      El lock es un fichero creado con noclobber (O_EXCL, atómico y 100%
#      builtin) que contiene el PID; un lock huérfano (PID muerto) se retira.
#   3. La purga de artefactos antiguos ocurre BAJO el lock y ANTES de la
#      primera operación que pueda fallar del ciclo de build (leer la versión
#      incluida). A partir de ahí, "existe el fichero" equivale a "la build de
#      ahora terminó bien".
#   4. Todo se construye en un directorio temporal DENTRO de dist/ (mismo
#      sistema de ficheros) y sólo se mueve al nombre final —con un rename
#      atómico— cuando los ZIP y los manifiestos están completos y verificados.
#   5. Un trap sobre EXIT/INT/TERM/HUP borra los temporales y, si el script no
#      termina con código 0, TAMBIÉN las salidas ya publicadas por ESTA
#      ejecución: publicar no es el final del script, y un fallo posterior no
#      puede dejar en pie un artefacto de una ejecución que, vista desde
#      fuera, falló.
#   6. dist/ como symlink se RECHAZA, y las rutas publicables que existan como
#      symlink se retiran como enlaces (jamás se escribe a través de ellas),
#      de modo que ni la limpieza ni la publicación pueden salir del
#      repositorio. El nombre del artefacto sale de una versión
#      validada con regex numérica, así que no admite rutas ambiguas.
#
# Uso:
#   bin/build-release.sh [<git-ref>]      # por defecto: HEAD
#
# Salida:
#   dist/siem-wordpress-<version>.zip          nombre con la versión
#   dist/siem-wordpress-<version>.zip.sha256
#   dist/siem-wordpress.zip                    los MISMOS bytes con nombre fijo
#   dist/siem-wordpress.zip.sha256             (enlace releases/latest/download)
#
# Los cuatro ficheros se publican juntos o no se publica ninguno.
#
# Requiere: git, zip, php (OBLIGATORIO: sin php se aborta, no se omite el lint) y
# sha256sum o shasum (OBLIGATORIO: sin manifiesto SHA no se publica artefacto).
# Pensado para Linux/CI y Git Bash (coreutils GNU).

set -euo pipefail

# Determinismo del artefacto: zona horaria e intercalación fijas para que los
# timestamps DOS del ZIP y el orden de `sort` no dependan del entorno.
export TZ=UTC
export LC_ALL=C

REF="${1:-HEAD}"

# ── Bootstrap SÓLO con builtins (punto 1 del fail-closed) ──
# `cd` y `pwd` son builtins; la ruta del script se recorta con expansión de
# parámetros en vez de `dirname`. Hasta que el trap esté instalado no se
# ejecuta NI UN comando externo: no hay ningún rc=127 posible antes de tener
# limpieza garantizada.
case "${BASH_SOURCE[0]}" in
  */*) __src_dir="${BASH_SOURCE[0]%/*}" ;;
  *)   __src_dir="." ;;
esac
ROOT="$(cd -- "$__src_dir/.." && pwd -P)"
cd -- "$ROOT"

DIST="$ROOT/dist"
# fd dedicado al lock. flock() sobre el fd del PROPIO dist/ (no sobre un fichero
# suelto) da exclusión mutua garantizada por el kernel sin dejar ningún .lock en
# dist/. El fallback sin flock sí usa un fichero pid.
LOCK_FD=9
LOCK_FILE="$DIST/.lock"   # sólo lo usa el fallback pid-file (sin flock)

# Rutas finales: aún no se conoce la versión, así que el trap barre por patrón
# hasta que se resuelva (ver purge_publishable).
ZIP=""
SHA_FILE=""
# Copia de nombre fijo: no depende de la versión.
ZIP_LATEST="$DIST/siem-wordpress.zip"
SHA_LATEST="$ZIP_LATEST.sha256"

# Estado del trap: se declara ANTES de instalarlo para que la limpieza no dependa
# de dónde falle la build.
PUBLISHED=0
STAGE=""
OUTDIR=""
LOCKED=0
LOCK_MODE=""   # "flock" | "pidfile"

# Retira UN publicable de dist/. Si es un symlink se borra el ENLACE y jamás se
# escribe a través de él (un dist/siem-wordpress-*.zip apuntando fuera del repo no
# puede dirigir la limpieza a otro sitio). Si `rm` no está disponible, el
# fichero se trunca con builtins como último recurso: podrá quedar el nombre,
# pero nunca un artefacto con pinta de publicable.
remove_or_neutralize() {
  local f="$1"
  if [ -L "$f" ]; then
    rm -f -- "$f" 2>/dev/null || true
    return 0
  fi
  [ -e "$f" ] || return 0
  rm -f -- "$f" 2>/dev/null || true
  if [ -e "$f" ]; then : > "$f" 2>/dev/null || true; fi
}

# Borra TODO lo publicable de dist/: los artefactos de builds anteriores, los de
# cualquier otra versión y los directorios de trabajo que dejara una build
# interrumpida. SÓLO se invoca con el lock adquirido (nunca puede tocar la
# salida de otra build en marcha). El patrón .build-* NO incluye el fichero de
# lock (.lock): soltarlo antes de terminar la limpieza abriría una carrera.
purge_publishable() {
  [ -d "$DIST" ] || return 0
  local f
  for f in "$DIST"/siem-wordpress-*.zip "$DIST"/siem-wordpress-*.zip.sha256 "$ZIP_LATEST" "$SHA_LATEST"; do
    remove_or_neutralize "$f"
  done
  rm -rf -- "$DIST"/.build-* 2>/dev/null || true
}

# Retira las cuatro salidas de ESTA ejecución (con la versión ya conocida).
retire_outputs() {
  local f
  for f in "$ZIP" "$SHA_FILE" "$ZIP_LATEST" "$SHA_LATEST"; do
    remove_or_neutralize "$f"
  done
}

# Suelta el lock. Con flock basta cerrar el fd (el kernel lo libera); el fallback
# pid-file borra su fichero sólo si es nuestro.
release_lock() {
  if [ "$LOCK_MODE" = "flock" ]; then
    eval "exec ${LOCK_FD}<&- 2>/dev/null" || true
    LOCKED=0
    LOCK_MODE=""
    return 0
  fi
  if [ -e "$LOCK_FILE" ]; then
    local pid=""
    IFS= read -r pid < "$LOCK_FILE" 2>/dev/null || true
    if [ "$pid" = "$$" ]; then
      rm -f -- "$LOCK_FILE" 2>/dev/null || : > "$LOCK_FILE" 2>/dev/null || true
    fi
  fi
  LOCKED=0
  LOCK_MODE=""
}

cleanup() {
  local rc=$?
  if [ -n "$STAGE" ]; then rm -rf -- "$STAGE" 2>/dev/null || true; fi
  if [ -n "$OUTDIR" ]; then rm -rf -- "$OUTDIR" 2>/dev/null || true; fi
  # Ni artefacto a medias, ni artefacto viejo, ni el de una ejecución que
  # terminó mal DESPUÉS de publicar: si el script no sale con 0, dist/ no puede
  # contener nada con el nombre del release QUE PERTENEZCA A ESTA EJECUCIÓN.
  # Todo ello sólo bajo el lock: sin lock esta ejecución no ha tocado dist/ y
  # no tiene nada suyo que retirar — y tocar dist/ sin lock podría llevarse el
  # resultado correcto de otra build.
  if [ "$LOCKED" -eq 1 ]; then
    if [ "$rc" -ne 0 ] || [ "$PUBLISHED" -ne 1 ]; then
      if [ -n "$ZIP" ]; then
        retire_outputs
      else
        purge_publishable
      fi
    fi
    release_lock
  fi
  return "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# ── dist/ debe ser un directorio real DENTRO del repo (punto 6) ──
if [ -L "$DIST" ]; then
  echo "ERROR: dist/ es un symlink; la limpieza/publicación podría salir del repositorio. Abortando (fail-closed)." >&2
  exit 1
fi
if [ ! -d "$DIST" ]; then
  mkdir -p -- "$DIST"
fi
__dist_real="$(cd -- "$DIST" && pwd -P)"
case "$__dist_real" in
  "$ROOT"/*) : ;;
  *)
    echo "ERROR: dist/ resuelve fuera del repositorio ($__dist_real). Abortando (fail-closed)." >&2
    exit 1
    ;;
esac

# ── Lock de ciclo completo (punto 2) ──
# Preferimos flock(1): un cerrojo advisory del kernel sobre el fd de dist/. Da
# EXCLUSIÓN MUTUA REAL sin las carreras del esquema pid-file — no hay fichero de
# lock que reclamar, así que no hay carrera de "reclamación-por-ruta" (dos builds
# borrando a la vez un lock huérfano) ni fragilidad por REUSO de PID: si el dueño
# muere de cualquier forma, incluido SIGKILL/OOM/corte de luz, el kernel cierra
# su fd y libera el cerrojo al instante, sin timeout espurio. Además dist/ queda
# LIMPIO: el cerrojo va sobre el inodo del directorio, no sobre un .lock.
acquire_lock_flock() {
  local timeout="${SIEMWP_BUILD_LOCK_TIMEOUT:-120}"
  local start="$SECONDS"
  # Abre el fd de lock sobre dist/ (lectura basta para flock).
  eval "exec ${LOCK_FD}<\"\$DIST\"" 2>/dev/null || {
    echo "ERROR: no se pudo abrir dist/ para el lock." >&2
    return 1
  }
  # Se usa `flock -n` (intento no bloqueante) en un bucle con timeout PROPIO, en
  # vez de `flock -w`: el flock de BusyBox (Alpine/CI) no implementa -w, sólo -n.
  # -n es universal (util-linux y BusyBox) y el bucle da el mismo comportamiento
  # portable en ambos.
  while :; do
    if flock -n "$LOCK_FD" 2>/dev/null; then
      LOCK_MODE="flock"
      LOCKED=1
      return 0
    fi
    if [ $((SECONDS - start)) -ge "$timeout" ]; then
      eval "exec ${LOCK_FD}<&- 2>/dev/null" || true
      echo "ERROR: dist/ está en uso por otra build y no se liberó en ${timeout}s. Abortando SIN tocar dist/ (fail-closed)." >&2
      return 1
    fi
    sleep 0.2 2>/dev/null || sleep 1 2>/dev/null || true
  done
}

# Fallback SÓLO donde no hay flock (p. ej. Git Bash en Windows sin util-linux).
# El entorno de release y de CI es GNU/Linux CON flock, así que la garantía
# fuerte de exclusión mutua se sostiene ahí; este camino es best-effort: usa un
# fichero pid con O_EXCL (noclobber, atómico para la creación) y retira los locks
# huérfanos. La reclamación de un huérfano no es 100% libre de carreras en shell
# puro (dos builds podrían retirar a la vez el mismo lock); por eso es el fallback
# y no el mecanismo principal.
acquire_lock_pidfile() {
  local timeout="${SIEMWP_BUILD_LOCK_TIMEOUT:-120}"
  local start="$SECONDS" pid
  while :; do
    if ( set -C; printf '%s\n' "$$" > "$LOCK_FILE" ) 2>/dev/null; then
      pid=""
      IFS= read -r pid < "$LOCK_FILE" 2>/dev/null || true
      if [ "$pid" = "$$" ]; then
        LOCK_MODE="pidfile"
        LOCKED=1
        return 0
      fi
    else
      pid=""
      IFS= read -r pid < "$LOCK_FILE" 2>/dev/null || true
      case "$pid" in
        ''|*[!0-9]*)
          rm -f -- "$LOCK_FILE" 2>/dev/null || true
          ;;
        *)
          if ! kill -0 "$pid" 2>/dev/null; then
            rm -f -- "$LOCK_FILE" 2>/dev/null || true
          fi
          ;;
      esac
    fi
    if [ $((SECONDS - start)) -ge "$timeout" ]; then
      echo "ERROR: dist/ está en uso por otra build (lock ${LOCK_FILE}) y no se liberó en ${timeout}s. Abortando SIN tocar dist/ (fail-closed)." >&2
      return 1
    fi
    sleep 0.2 2>/dev/null || sleep 1 2>/dev/null || true
  done
}

acquire_lock() {
  if command -v flock >/dev/null 2>&1; then
    acquire_lock_flock
  else
    acquire_lock_pidfile
  fi
}
acquire_lock

# ── A partir de aquí, TODO ocurre bajo el lock ──

# Permisos EXTERNOS deterministas: sin esto el modo de dist/ lo fija el umask de
# la máquina (0755 con umask 022, 0700 con umask 077). El estándar del paquete es
# 0755 para directorios y 0644 para ficheros, igual que el contenido del ZIP.
chmod 755 "$DIST"

# Punto 3 del fail-closed: se purga ANTES de la primera operación fallable del
# ciclo de build. Leer la versión ya es una de ellas (grep, el fichero, el
# propio PATH): un fallo ahí no puede dejar en pie el artefacto de la build
# anterior.
purge_publishable

# Versión declarada por el plugin (fuente de verdad: la constante). De ella sale
# el nombre del release. La regex numérica garantiza un nombre de fichero sin
# rutas ambiguas ni traversal.
VERSION="$(grep -oE "define\('SIEMWP_VERSION', *'[^']+'\)" siem-wordpress.php | grep -oE "[0-9]+\.[0-9]+\.[0-9]+" | head -1)"
if [ -z "$VERSION" ]; then
  echo "ERROR: no se pudo leer SIEMWP_VERSION de siem-wordpress.php" >&2
  exit 1
fi

ZIP="$DIST/siem-wordpress-$VERSION.zip"
SHA_FILE="$ZIP.sha256"

# El header del plugin y el Stable tag del readme deben coincidir con la constante.
HEADER_VERSION="$(grep -oE "^\s*\*\s*Version:\s*[0-9]+\.[0-9]+\.[0-9]+" siem-wordpress.php | grep -oE "[0-9]+\.[0-9]+\.[0-9]+" | head -1)"
STABLE_TAG="$(grep -oE "^Stable tag:\s*[0-9]+\.[0-9]+\.[0-9]+" readme.txt | grep -oE "[0-9]+\.[0-9]+\.[0-9]+" | head -1)"
if [ "$HEADER_VERSION" != "$VERSION" ] || [ "$STABLE_TAG" != "$VERSION" ]; then
  echo "ERROR: versiones desalineadas -> constante=$VERSION header=$HEADER_VERSION stable_tag=$STABLE_TAG" >&2
  exit 1
fi

# Herramienta SHA: se resuelve ANTES de construir nada. Sin ella el ZIP saldría
# sin manifiesto verificable, así que el build aborta aquí (fail-closed) en vez
# de terminar con éxito dejando un artefacto no verificable.
if command -v sha256sum >/dev/null 2>&1; then
  SHA_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA_TOOL="shasum -a 256"
else
  echo "ERROR: no hay sha256sum ni shasum; no se puede emitir el manifiesto SHA-256. Abortando (fail-closed)." >&2
  exit 1
fi

STAGE="$(mktemp -d)"
# Directorio de trabajo DENTRO de dist/: al estar en el mismo sistema de ficheros
# que el destino, la publicación final es un rename atómico y no una copia que
# pueda quedar a medias.
OUTDIR="$(mktemp -d "$DIST/.build-XXXXXX")"

# `git archive` con prefijo siem-wordpress/ para que el ZIP se descomprima en la carpeta
# del plugin. export-ignore (.gitattributes) ya excluye tests/, bin/ y dotfiles.
git archive --format=tar --prefix=siem-wordpress/ "$REF" | tar -x -C "$STAGE"

PKG="$STAGE/siem-wordpress"
if [ ! -d "$PKG" ]; then
  echo "ERROR: git archive no produjo la carpeta siem-wordpress/" >&2
  exit 1
fi

# --- Verificación de contenido: nada de tests ni artefactos ---
FAIL=0
check_absent() {
  local pattern="$1" label="$2"
  local hits
  hits="$(cd "$PKG" && find . -path "$pattern" -print 2>/dev/null || true)"
  if [ -n "$hits" ]; then
    echo "ERROR: el ZIP contiene $label:" >&2
    echo "$hits" | sed 's/^/  /' >&2
    FAIL=1
  fi
}
check_absent './tests*'        'la carpeta tests/'
check_absent './bin*'          'la carpeta bin/'
check_absent './.git*'         'ficheros .git*'
check_absent './.github*'      'configuración de CI'
check_absent '*/.DS_Store'     'basura .DS_Store'
check_absent '*.log'           'ficheros .log'

# El plugin principal debe estar presente.
if [ ! -f "$PKG/siem-wordpress.php" ]; then
  echo "ERROR: falta siem-wordpress.php en el paquete" >&2
  FAIL=1
fi

# php -l sobre todos los .php empaquetados (si hay php disponible).
if command -v php >/dev/null 2>&1; then
  while IFS= read -r f; do
    if ! php -l "$f" >/dev/null 2>&1; then
      echo "ERROR: php -l falló en $f" >&2
      php -l "$f" >&2 || true
      FAIL=1
    fi
  done < <(cd "$PKG" && find . -name '*.php' -type f)
else
  echo "ERROR: php no disponible; no se puede validar php -l. Abortando (fail-closed)." >&2
  FAIL=1
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Empaquetado ABORTADO por verificación fallida." >&2
  exit 1
fi

# --- Construcción del ZIP (reproducible byte a byte), siempre en temporal ---
ZIP_TMP="$OUTDIR/siem-wordpress-$VERSION.zip"
SHA_TMP="$OUTDIR/siem-wordpress-$VERSION.zip.sha256"
ZIP_LATEST_TMP="$OUTDIR/siem-wordpress.zip"
SHA_LATEST_TMP="$OUTDIR/siem-wordpress.zip.sha256"

# Fija el mtime de TODO el contenido a la epoch del commit (estable por REF). Con
# TZ=UTC, el timestamp DOS que escribe zip queda determinista e independiente de
# la hora/zona de la build.
SOURCE_EPOCH="$(git log -1 --format=%ct "$REF")"
find "$PKG" -exec touch --no-dereference --date="@$SOURCE_EPOCH" {} +
# Normaliza permisos a 0644 (dirs 0755): zip graba el modo Unix en los atributos
# externos, así que sin esto el umask de la máquina cambiaría el SHA. Todos los
# ficheros publicables son 0644 en git; con esto el modo es independiente del umask.
find "$PKG" -type d -exec chmod 755 {} +
find "$PKG" -type f -exec chmod 644 {} +
# Orden de entradas ESTABLE (find | sort) + sin entradas de directorio (-D) + sin
# campos extra uid/gid/timestamp extendido (-X). Byte-idéntico para el mismo commit
# con la misma versión de zip y el mismo SO.
( cd "$STAGE" && find siem-wordpress -type f | sort | zip -X -D -q -@ "$ZIP_TMP" )

if [ ! -s "$ZIP_TMP" ]; then
  echo "ERROR: zip no produjo un archivo utilizable. Abortando sin publicar." >&2
  exit 1
fi

# Copia de nombre fijo: los mismos bytes, no una segunda construcción.
if ! cp -- "$ZIP_TMP" "$ZIP_LATEST_TMP"; then
  echo "ERROR: no se pudo copiar el ZIP al nombre fijo. Abortando sin publicar." >&2
  exit 1
fi

# sha256 reproducible de cada artefacto. El manifiesto se genera dentro del
# temporal para que la línea lleve el nombre FINAL del fichero, sin rutas, y se
# verifica ANTES de publicar.
for __name in "siem-wordpress-$VERSION.zip" "siem-wordpress.zip"; do
  if ! ( cd "$OUTDIR" && $SHA_TOOL "$__name" > "$__name.sha256" ); then
    echo "ERROR: no se pudo generar el manifiesto SHA-256 de $__name. Abortando sin publicar." >&2
    exit 1
  fi
  if [ ! -s "$OUTDIR/$__name.sha256" ]; then
    echo "ERROR: el manifiesto SHA-256 de $__name salió vacío. Abortando sin publicar." >&2
    exit 1
  fi
  if ! ( cd "$OUTDIR" && $SHA_TOOL -c "$__name.sha256" >/dev/null 2>&1 ); then
    echo "ERROR: el manifiesto no verifica contra $__name. Abortando sin publicar." >&2
    exit 1
  fi
done
# Mismo hash en los dos manifiestos = mismos bytes en los dos ZIP.
SHA_VALUE=""
SHA_LATEST_VALUE=""
IFS=' ' read -r SHA_VALUE _ < "$SHA_TMP" || true
IFS=' ' read -r SHA_LATEST_VALUE _ < "$SHA_LATEST_TMP" || true
if [ -z "$SHA_VALUE" ] || [ "$SHA_VALUE" != "$SHA_LATEST_VALUE" ]; then
  echo "ERROR: siem-wordpress.zip no coincide con siem-wordpress-$VERSION.zip. Abortando sin publicar." >&2
  exit 1
fi
# `zip -T` delega en unzip; sólo se exige donde unzip existe, para no añadir una
# dependencia nueva al entorno de release. La verificación que SÍ es obligatoria
# es la de arriba: cada manifiesto tiene que cuadrar con su ZIP.
if command -v unzip >/dev/null 2>&1; then
  if ! zip -T -q "$ZIP_TMP" >/dev/null 2>&1; then
    echo "ERROR: el ZIP no supera su propia prueba de integridad. Abortando sin publicar." >&2
    exit 1
  fi
fi

# Permisos externos deterministas de los ZIP y sus manifiestos (independientes
# del umask): 0644, igual que los ficheros dentro del ZIP. Se fijan ANTES de
# publicar para que el fichero nunca exista con el modo equivocado.
chmod 644 "$ZIP_TMP" "$SHA_TMP" "$ZIP_LATEST_TMP" "$SHA_LATEST_TMP"

# --- Publicación: rename atómico, cada ZIP antes que su manifiesto ---
# Las rutas destino se purgaron bajo el lock al empezar; si a estas alturas
# alguien las ha recreado como symlink, publicar a través de ellas podría
# escribir fuera del repo: se rechaza (punto 6).
for __target in "$ZIP" "$SHA_FILE" "$ZIP_LATEST" "$SHA_LATEST"; do
  if [ -L "$__target" ]; then
    echo "ERROR: la ruta de salida $__target reapareció como symlink. Abortando sin publicar (fail-closed)." >&2
    exit 1
  fi
done
if ! mv -f "$ZIP_TMP" "$ZIP" ||
   ! mv -f "$SHA_TMP" "$SHA_FILE" ||
   ! mv -f "$ZIP_LATEST_TMP" "$ZIP_LATEST" ||
   ! mv -f "$SHA_LATEST_TMP" "$SHA_LATEST"; then
  echo "ERROR: no se pudo publicar el juego completo de artefactos. Se retira todo." >&2
  retire_outputs
  exit 1
fi
if [ ! -f "$ZIP" ] || [ ! -f "$SHA_FILE" ] || [ ! -f "$ZIP_LATEST" ] || [ ! -f "$SHA_LATEST" ]; then
  echo "ERROR: la publicación dejó incompletos los pares ZIP/manifiesto. Se retira todo." >&2
  retire_outputs
  exit 1
fi
PUBLISHED=1

# A partir de aquí los artefactos ya están publicados, pero el script todavía puede
# fallar (informe, herramientas ausentes, stdout cerrado). El trap mira el código
# de salida, así que cualquier fallo posterior también los retira:
# lo que se publica es siempre la salida de una ejecución que terminó con 0.
echo "OK: $ZIP"
echo "OK: $ZIP_LATEST (mismos bytes)"
echo "Contenido de nivel superior:"
( cd "$STAGE" && find siem-wordpress -maxdepth 1 | sort | sed 's/^/  /' )
echo "SHA-256: $(cat "$SHA_FILE")"
echo "SHA-256: $(cat "$SHA_LATEST")"
