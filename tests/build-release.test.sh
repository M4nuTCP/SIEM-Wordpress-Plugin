#!/usr/bin/env bash
#
# El empaquetado de release es reproducible, fail-closed y de permisos
# deterministas.
#
# Comprueba sobre bin/build-release.sh REAL:
#   - build normal: siem-wordpress-<version>.zip y siem-wordpress.zip con los
#     mismos bytes, cada uno con su .sha256; dist 755 / ficheros 644; el ZIP trae
#     exactamente lo que exporta git archive;
#   - dos builds con TZ y umask distintos producen el MISMO sha256;
#   - FAIL-CLOSED partiendo de artefactos ANTIGUOS ya publicados: si la build
#     falla en cualquier etapa (php ausente, php -l, herramienta SHA ausente,
#     manifiesto, verificación final, git archive, staging, zip, publicación a
#     medias o una interrupción por señal antes del movimiento final), termina con
#     código distinto de cero y NO deja ni ZIP ni manifiesto — tampoco los viejos,
#     que una automatización confundiría con la salida de esta build;
#   - el ZIP no contiene .git, tests, bin, node_modules, mapas ni temporales;
#   - el bootstrap no usa comandos externos antes del trap (sin dirname la build
#     entera funciona), un lock de ciclo completo serializa dist/ (huérfanos
#     retirados, locks vivos respetados, concurrencia real) y los symlinks en
#     dist/ o en las rutas de salida no pueden sacar la limpieza ni la publicación
#     del repositorio.
#
# Uso (necesita git, zip, php y coreutils GNU):
#   docker run --rm -v "$PWD:/app" -w /app php:8.3-cli-alpine \
#     sh -c 'apk add --no-cache bash git zip unzip coreutils >/dev/null && bash tests/build-release.test.sh'

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FAILURES=0
CHECKS=0

check() { # nombre, condición(0=ok), detalle
  CHECKS=$((CHECKS + 1))
  if [ "$2" -eq 0 ]; then
    echo "PASS  $1"
  else
    echo "FAIL  $1${3:+ — $3}"
    FAILURES=$((FAILURES + 1))
  fi
}

VERSION="$(grep -oE "define\('SIEMWP_VERSION', *'[^']+'\)" siem-wordpress.php | grep -oE "[0-9]+\.[0-9]+\.[0-9]+" | head -1)"
ZIP="dist/siem-wordpress-$VERSION.zip"
SHA="$ZIP.sha256"
# Copia de nombre fijo (enlace releases/latest/download).
ZIP_LATEST="dist/siem-wordpress.zip"
SHA_LATEST="$ZIP_LATEST.sha256"

# Los cuatro publicables existen como ficheros regulares.
all_outputs_present() {
  local f
  for f in "$ZIP" "$SHA" "$ZIP_LATEST" "$SHA_LATEST"; do
    [ -f "$f" ] && [ ! -L "$f" ] || return 1
  done
}
# No queda ninguno de los cuatro.
no_outputs_left() {
  local f
  for f in "$ZIP" "$SHA" "$ZIP_LATEST" "$SHA_LATEST"; do
    [ ! -e "$f" ] && [ ! -L "$f" ] || return 1
  done
}

REAL_PHP="$(command -v php || true)"
REAL_GIT="$(command -v git || true)"
REAL_ZIP="$(command -v zip || true)"
REAL_SHA="$(command -v sha256sum || command -v shasum || true)"
REAL_FIND="$(command -v find || true)"
REAL_MV="$(command -v mv || true)"
REAL_CP="$(command -v cp || true)"

# PATH mínimo con los binarios indicados EXCLUIDOS, para simular su ausencia.
#
# `flock` va en la lista A PROPÓSITO: la build lo usa para el lock de ciclo
# completo y elige el fallback pid-file SÓLO si no lo encuentra. Si el PATH
# sandbox no lo ofreciera, una build sandboxeada usaría el fallback mientras
# otra con el PATH normal usa flock — dos mecanismos distintos que NO se
# excluyen entre sí, así que un escenario de concurrencia dejaría de medir la
# serialización y pasaría o fallaría según el reloj. Los escenarios que quieran
# ejercitar el fallback deben excluir `flock` EXPLÍCITAMENTE (ver 8.9).
SANDBOX_BIN="$(mktemp -d)"
make_path() {
  local dir="$1"; shift
  local exclude=" $* "
  rm -rf "$dir"; mkdir -p "$dir"
  for tool in bash sh env git zip unzip zipinfo php tar find touch sort chmod mkdir rm rmdir \
              mktemp grep sed head tail cat cut tr awk basename dirname ls stat mv cp ln flock \
              sha256sum shasum wc printf sleep seq kill date id uname xargs readlink true false; do
    case "$exclude" in *" $tool "*) continue ;; esac
    local resolved
    resolved="$(command -v "$tool" 2>/dev/null)" || continue
    ln -sf "$resolved" "$dir/$tool"
  done
}

# Coloca un ejecutable falso en el sandbox (tiene prioridad sobre el real).
stub() { # nombre, cuerpo
  local name="$1" body="$2"
  printf '%s\n' "$body" > "$SANDBOX_BIN/$name"
  chmod 755 "$SANDBOX_BIN/$name"
}

clean_dist() { rm -rf dist; }

# Deja dist/ con un ZIP y un manifiesto VÁLIDOS de una build anterior. Es el
# estado del que tiene que partir cada escenario fail-closed: lo que se está
# comprobando es que una build fallida no los deje en pie.
seed_stale_artifacts() {
  clean_dist
  TZ=UTC bash bin/build-release.sh >/dev/null 2>&1 || return 1
  all_outputs_present
}

# Ejecuta una build que debe fallar y comprueba las tres invariantes.
assert_fail_closed() { # etiqueta, comando...
  local label="$1"; shift
  if ! seed_stale_artifacts; then
    check "$label — preparación con artefactos antiguos" 1 "no se pudo generar la build previa"
    return
  fi
  local stale_sha before_rc
  stale_sha="$(cut -d' ' -f1 < "$SHA")"

  "$@" >/dev/null 2>&1
  before_rc=$?

  [ "$before_rc" -ne 0 ]; check "$label: la build falla" $? "rc=$before_rc"
  [ ! -f "$ZIP" ];        check "$label: no queda ZIP (ni el antiguo)" $? "sha antiguo=$stale_sha"
  [ ! -f "$SHA" ];        check "$label: no queda manifiesto" $?
  no_outputs_left;        check "$label: no queda ninguna de las cuatro salidas" $?
  # Tampoco basura de trabajo dentro de dist/.
  local leftovers
  leftovers="$(ls -A dist 2>/dev/null | tr '\n' ' ')"
  [ -z "$leftovers" ];    check "$label: dist/ queda sin temporales" $? "$leftovers"
}

echo "== Empaquetado de release =="

# ── 1. Build normal ──
clean_dist
if TZ=UTC bash bin/build-release.sh >/dev/null 2>&1; then RC=0; else RC=1; fi
check "build normal termina con éxito" "$RC"
[ -f "$ZIP" ]; check "genera el ZIP" $?
[ -f "$SHA" ]; check "genera el manifiesto .sha256" $?
SHA_ONE="$(cut -d' ' -f1 < "$SHA" 2>/dev/null || echo "")"
[ -n "$SHA_ONE" ]; check "el manifiesto contiene un sha256" $? "$SHA_ONE"
[ "$(cat "$SHA")" = "$SHA_ONE  siem-wordpress-$VERSION.zip" ]; check "el manifiesto nombra siem-wordpress-$VERSION.zip" $? "$(cat "$SHA")"

# Copia de nombre fijo: mismos bytes y manifiesto propio con su nombre.
[ -f "$ZIP_LATEST" ]; check "genera siem-wordpress.zip" $?
[ -f "$SHA_LATEST" ]; check "genera siem-wordpress.zip.sha256" $?
cmp -s "$ZIP" "$ZIP_LATEST"; check "siem-wordpress.zip es idéntico byte a byte al ZIP con versión" $?
[ "$(cat "$SHA_LATEST" 2>/dev/null)" = "$SHA_ONE  siem-wordpress.zip" ]; check "su manifiesto es '<sha256>  siem-wordpress.zip'" $? "$(cat "$SHA_LATEST" 2>/dev/null)"
( cd dist && $REAL_SHA -c siem-wordpress.zip.sha256 >/dev/null 2>&1 ); check "su manifiesto verifica con sha256sum -c" $?
OTHERS="$(ls -A dist | grep -vxF -e "siem-wordpress-$VERSION.zip" -e "siem-wordpress-$VERSION.zip.sha256" -e siem-wordpress.zip -e siem-wordpress.zip.sha256 | tr '\n' ' ')"
[ -z "$OTHERS" ]; check "dist/ contiene sólo las cuatro salidas" $? "$OTHERS"

# ── 2. Contenido del paquete ──
CONTENT="$(unzip -Z1 "$ZIP" 2>/dev/null || zipinfo -1 "$ZIP" 2>/dev/null || echo "")"
if [ -z "$CONTENT" ]; then
  echo "NOTA: sin unzip/zipinfo; se omite la inspección de contenido"
else
  ! echo "$CONTENT" | grep -qE '(^|/)\.git'         ; check "el ZIP no trae .git*" $?
  ! echo "$CONTENT" | grep -qE '(^|/)tests/'        ; check "el ZIP no trae tests/" $?
  ! echo "$CONTENT" | grep -qE '(^|/)bin/'          ; check "el ZIP no trae bin/" $?
  ! echo "$CONTENT" | grep -qE 'node_modules'       ; check "el ZIP no trae node_modules" $?
  ! echo "$CONTENT" | grep -qE '\.(map|log|tmp|bak|swp)$' ; check "el ZIP no trae mapas ni temporales" $?
  ! echo "$CONTENT" | grep -qE '(^|/)\.env'         ; check "el ZIP no trae .env" $?
  echo "$CONTENT" | grep -q '^siem-wordpress/siem-wordpress.php$' ; check "el ZIP trae siem-wordpress.php" $?
  EXPECTED="$(git archive --format=tar --prefix=siem-wordpress/ HEAD | tar -tf - | grep -v '/$' | LC_ALL=C sort)"
  [ -n "$EXPECTED" ] && [ "$(echo "$CONTENT" | LC_ALL=C sort)" = "$EXPECTED" ]
  check "el ZIP contiene exactamente los ficheros que exporta git archive" $? "leídos: $(echo "$CONTENT" | grep -c .), esperados: $(echo "$EXPECTED" | grep -c .)"
fi

# ── 3. Permisos externos con umask 022 ──
PERM_DIST_022="$(stat -c '%a' dist)"
PERM_ZIP_022="$(stat -c '%a' "$ZIP")"
PERM_SHA_022="$(stat -c '%a' "$SHA")"
[ "$PERM_DIST_022" = "755" ]; check "dist/ es 755 con umask 022" $? "$PERM_DIST_022"
[ "$PERM_ZIP_022" = "644" ]; check "el ZIP es 644 con umask 022" $? "$PERM_ZIP_022"
[ "$PERM_SHA_022" = "644" ]; check "el .sha256 es 644 con umask 022" $? "$PERM_SHA_022"
PERM_LATEST_022="$(stat -c '%a' "$ZIP_LATEST" "$SHA_LATEST" | tr '\n' ' ')"
[ "$PERM_LATEST_022" = "644 644 " ]; check "siem-wordpress.zip y su .sha256 son 644 con umask 022" $? "$PERM_LATEST_022"

# ── 4. Reproducibilidad con TZ y umask distintos ──
clean_dist
( umask 077; TZ=Asia/Tokyo bash bin/build-release.sh >/dev/null 2>&1 )
RC=$?
check "build con umask 077 y TZ=Asia/Tokyo termina con éxito" "$RC"
SHA_TWO="$(cut -d' ' -f1 < "$SHA" 2>/dev/null || echo "")"
[ -n "$SHA_ONE" ] && [ "$SHA_ONE" = "$SHA_TWO" ]
check "mismo sha256 con TZ y umask distintos" $? "$SHA_ONE vs $SHA_TWO"

PERM_DIST_077="$(stat -c '%a' dist)"
PERM_ZIP_077="$(stat -c '%a' "$ZIP")"
PERM_SHA_077="$(stat -c '%a' "$SHA")"
[ "$PERM_DIST_077" = "$PERM_DIST_022" ]; check "dist/ conserva permisos con umask 077" $? "$PERM_DIST_077"
[ "$PERM_ZIP_077" = "$PERM_ZIP_022" ]; check "el ZIP conserva permisos con umask 077" $? "$PERM_ZIP_077"
[ "$PERM_SHA_077" = "$PERM_SHA_022" ]; check "el .sha256 conserva permisos con umask 077" $? "$PERM_SHA_077"
PERM_LATEST_077="$(stat -c '%a' "$ZIP_LATEST" "$SHA_LATEST" | tr '\n' ' ')"
[ "$PERM_LATEST_077" = "$PERM_LATEST_022" ]; check "siem-wordpress.zip y su .sha256 conservan permisos con umask 077" $? "$PERM_LATEST_077"
cmp -s "$ZIP" "$ZIP_LATEST"; check "los dos ZIP siguen siendo idénticos con umask 077" $?

# ── 5. Segunda build sin php sobre artefactos previos ──
echo ""
echo "-- build fallida tras una build válida --"
seed_stale_artifacts >/dev/null 2>&1
make_path "$SANDBOX_BIN" php
PATH="$SANDBOX_BIN" bash bin/build-release.sh >/dev/null 2>&1
SECOND_RC=$?
STALE_ZIP=no; [ -f "$ZIP" ] && STALE_ZIP=yes
STALE_SHA=no; [ -f "$SHA" ] && STALE_SHA=yes
echo "second_rc=$SECOND_RC"
echo "stale_zip_present=$STALE_ZIP"
echo "stale_sha_present=$STALE_SHA"
echo ""
[ "$SECOND_RC" -ne 0 ] && [ "$STALE_ZIP" = "no" ] && [ "$STALE_SHA" = "no" ]
check "una build fallida no deja artefactos obsoletos" $?

# ── 6. Fail-closed etapa por etapa, SIEMPRE partiendo de artefactos antiguos ──
echo ""
echo "-- fail-closed en cada etapa --"

# 6.1 php ausente
make_path "$SANDBOX_BIN" php
assert_fail_closed "sin php" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.2 php -l falla
make_path "$SANDBOX_BIN" php
stub php "#!/bin/sh
if [ \"\$1\" = \"-l\" ]; then echo 'PHP Parse error: syntax error (stub)' >&2; exit 255; fi
exec $REAL_PHP \"\$@\""
assert_fail_closed "php -l falla" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.3 sin sha256sum ni shasum
make_path "$SANDBOX_BIN" sha256sum shasum
assert_fail_closed "sin herramienta SHA" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.4 la herramienta SHA existe pero falla al generar el manifiesto
make_path "$SANDBOX_BIN" sha256sum shasum
stub sha256sum "#!/bin/sh
echo 'sha256sum: stub failure' >&2
exit 1"
assert_fail_closed "el manifiesto falla" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.5 el manifiesto se genera pero la VERIFICACIÓN final no cuadra
make_path "$SANDBOX_BIN" sha256sum shasum
stub sha256sum "#!/bin/sh
if [ \"\$1\" = \"-c\" ]; then echo 'stub: checksum mismatch' >&2; exit 1; fi
exec $REAL_SHA \"\$@\""
assert_fail_closed "la verificación final falla" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.6 git archive falla
make_path "$SANDBOX_BIN" git
stub git "#!/bin/sh
if [ \"\$1\" = 'archive' ]; then echo 'fatal: stub archive failure' >&2; exit 128; fi
exec $REAL_GIT \"\$@\""
assert_fail_closed "git archive falla" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.7 no se puede crear el staging
make_path "$SANDBOX_BIN" mktemp
stub mktemp "#!/bin/sh
echo 'mktemp: stub failure' >&2
exit 1"
assert_fail_closed "el staging no se puede crear" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.8 zip falla
make_path "$SANDBOX_BIN" zip
stub zip "#!/bin/sh
echo 'zip: stub failure' >&2
exit 1"
assert_fail_closed "zip falla" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.9 zip "termina bien" pero deja un archivo vacío
make_path "$SANDBOX_BIN" zip
stub zip "#!/bin/sh
for a in \"\$@\"; do case \"\$a\" in *.zip) : > \"\$a\" ;; esac; done
exit 0"
assert_fail_closed "zip produce un archivo vacío" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.10 el movimiento final falla
make_path "$SANDBOX_BIN" mv
stub mv "#!/bin/sh
echo 'mv: stub failure' >&2
exit 1"
assert_fail_closed "la publicación final falla" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.10b falla sólo el ÚLTIMO de los cuatro movimientos: los tres ya publicados se
# retiran también.
make_path "$SANDBOX_BIN" mv
stub mv "#!/bin/sh
for a in \"\$@\"; do last=\"\$a\"; done
case \"\$last\" in */dist/siem-wordpress.zip.sha256) echo 'mv: stub failure' >&2; exit 1 ;; esac
exec $REAL_MV \"\$@\""
assert_fail_closed "falla el último movimiento de la publicación" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.10c la copia de nombre fijo no sale idéntica
make_path "$SANDBOX_BIN" cp
stub cp "#!/bin/sh
$REAL_CP \"\$@\" || exit 1
for a in \"\$@\"; do last=\"\$a\"; done
printf 'x' >> \"\$last\""
assert_fail_closed "siem-wordpress.zip no coincide con el ZIP con versión" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.11b fallo DESPUÉS de la publicación
# El stub de `find` sólo falla en la invocación del INFORME (-maxdepth), que corre
# cuando los mv finales ya se hicieron. Si publicar fuera el punto de no retorno,
# aquí quedaría un ZIP de una ejecución que terminó con error.
make_path "$SANDBOX_BIN" find
stub find "#!/bin/sh
for a in \"\$@\"; do
  if [ \"\$a\" = '-maxdepth' ]; then echo 'find: stub failure (post-publicación)' >&2; exit 1; fi
done
exec $REAL_FIND \"\$@\""
assert_fail_closed "fallo tras publicar el artefacto" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.11c fallo en la LECTURA DE LA VERSIÓN
# Es la primera operación del script que puede fallar. Si la limpieza de
# artefactos antiguos ocurriera después de leer la versión, un fallo aquí dejaría
# publicado el ZIP de la build anterior.
make_path "$SANDBOX_BIN" grep
stub grep "#!/bin/sh
echo 'grep: stub failure (lectura de versión)' >&2
exit 2"
assert_fail_closed "la lectura de la versión falla" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.11d herramientas iniciales ausentes
make_path "$SANDBOX_BIN" zip
assert_fail_closed "sin zip" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

make_path "$SANDBOX_BIN" git
assert_fail_closed "sin git" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# 6.11 interrupción (SIGTERM) ANTES del movimiento final
# El stub de git espera dentro de `archive` y avisa con un marcador; se manda la
# señal con la build a medias y después el archive REAL habría terminado bien:
# si sobreviviera algún artefacto, sería por no limpiar al recibir la señal.
if seed_stale_artifacts; then
  MARKER="$(mktemp -u)"
  make_path "$SANDBOX_BIN" git
  stub git "#!/bin/sh
if [ \"\$1\" = 'archive' ]; then : > '$MARKER'; sleep 2; fi
exec $REAL_GIT \"\$@\""
  # Sin subshell: $! tiene que ser el PID del propio script para que la señal le
  # llegue a él y no a un envoltorio.
  PATH="$SANDBOX_BIN" bash bin/build-release.sh >/dev/null 2>&1 &
  BUILD_PID=$!
  for _ in $(seq 1 100); do [ -f "$MARKER" ] && break; sleep 0.1; done
  MARKED=no; [ -f "$MARKER" ] && MARKED=yes
  kill -TERM "$BUILD_PID" 2>/dev/null
  wait "$BUILD_PID"; INT_RC=$?
  rm -f "$MARKER"
  [ "$MARKED" = "yes" ];  check "interrupción: la build llegó a estar en marcha" $?
  [ "$INT_RC" -ne 0 ];    check "interrupción: la build termina con error" $? "rc=$INT_RC"
  [ ! -f "$ZIP" ];        check "interrupción: no queda ZIP" $?
  [ ! -f "$SHA" ];        check "interrupción: no queda manifiesto" $?
  no_outputs_left;        check "interrupción: no queda ninguna de las cuatro salidas" $?
  LEFT="$(ls -A dist 2>/dev/null | tr '\n' ' ')"
  [ -z "$LEFT" ];         check "interrupción: dist/ queda sin temporales" $? "$LEFT"
else
  check "interrupción: preparación con artefactos antiguos" 1 "no se pudo generar la build previa"
fi

# ── 8. Trap temprano (builtins), lock de ciclo completo y symlinks ──
echo ""
echo "-- bootstrap sin externos, lock y symlinks --"

# 8.1 `dirname` ausente: el bootstrap es 100% builtins, así que no puede morir con
# rc=127 antes de instalar el trap. La build entera debe terminar BIEN y dejar las
# salidas frescas.
seed_stale_artifacts >/dev/null 2>&1
make_path "$SANDBOX_BIN" dirname
PATH="$SANDBOX_BIN" bash bin/build-release.sh >/dev/null 2>&1
RC81=$?
[ "$RC81" -eq 0 ]; check "sin dirname: la build completa termina con éxito (bootstrap 100% builtins)" $? "rc=$RC81"
all_outputs_present; check "sin dirname: las cuatro salidas quedan publicadas" $?
SHA_ND="$(cut -d' ' -f1 < "$SHA" 2>/dev/null || echo "")"
[ "$SHA_ND" = "$SHA_ONE" ]; check "sin dirname: el sha256 es el canónico" $? "$SHA_ND vs $SHA_ONE"

# 8.2 La primera herramienta externa del ciclo (chmod, ya bajo lock) ausente:
# rc=127 con el trap YA instalado => no queda nada publicable, ni lo antiguo.
make_path "$SANDBOX_BIN" chmod
assert_fail_closed "sin chmod (primera herramienta del ciclo ausente)" env PATH="$SANDBOX_BIN" bash bin/build-release.sh

# Helper: mantiene un flock REAL sobre dist/ (el MISMO mecanismo que usa la
# build) en segundo plano. Escribe en $1 cuando lo tiene; lo suelta al borrar el
# centinela $2 o al morir. Imprime el PID del holder.
# La salida del subshell se redirige a /dev/null: sin eso, la sustitución de
# comandos `$(flock_hold ...)` se quedaría esperando a que el proceso en segundo
# plano cerrara el stdout heredado (que no cierra hasta soltar el lock) => cuelgue.
flock_hold() { # ready_marker keep_sentinel
  ( exec 9<"$ROOT/dist"; flock 9 || exit 1; : > "$1"
    while [ -f "$2" ]; do sleep 0.1; done ) >/dev/null 2>&1 &
  echo $!
}
wait_marker() { # marker -> 0 si aparece
  local m="$1" n=0
  while [ ! -f "$m" ] && [ "$n" -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
  [ -f "$m" ]
}
wait_flock_available() { # espera breve a que cierren descriptores heredados
  local n=0
  while [ "$n" -lt 20 ]; do
    ( exec 8<"$ROOT/dist"; flock -n 8 ) >/dev/null 2>&1 && return 0
    sleep 0.05
    n=$((n + 1))
  done
  return 1
}

HAVE_FLOCK=no; command -v flock >/dev/null 2>&1 && HAVE_FLOCK=yes

# 8.3 flock se AUTO-LIBERA al morir el dueño (SIGKILL, sin trap): no hay lock
# huérfano que reclamar —justo la clase de fragilidad (reuso de PID, carrera de
# reclamación) que el pid-file no cerraba—, así que la build siguiente entra de
# inmediato y dist/ nunca acumula un .lock.
if [ "$HAVE_FLOCK" = yes ]; then
  clean_dist; mkdir -p dist; chmod 755 dist
  R83="$(mktemp -u)"; K83="$(mktemp -u)"; : > "$K83"
  H83="$(flock_hold "$R83" "$K83")"
  wait_marker "$R83"; check "flock huérfano: el holder previo tomó el cerrojo" $?
  kill -9 "$H83" 2>/dev/null; wait "$H83" 2>/dev/null   # muere SIN soltar
  rm -f "$K83"
  wait_flock_available
  RC83_LOCK=$?
  [ "$RC83_LOCK" -eq 0 ]; check "flock huérfano: el kernel libera directamente el cerrojo al morir el holder" $? "rc=$RC83_LOCK"
  SIEMWP_BUILD_LOCK_TIMEOUT=10 TZ=UTC bash bin/build-release.sh >/dev/null 2>&1
  RC83=$?
  [ "$RC83" -eq 0 ]; check "flock huérfano: la build entra y termina con éxito" $? "rc=$RC83"
  [ ! -e dist/.lock ]; check "flock: dist/ no acumula ningún fichero .lock" $?
else
  echo "NOTA: sin flock; se omiten 8.3/8.4 (holder de flock). El fallback pid-file no es el camino del entorno de release."
fi

# 8.4 Un flock VIVO de otra build hace ABORTAR a la que no lo obtiene. Este es el
# DISCRIMINADOR: con el cerrojo funcionando la build agota el timeout y sale !=0;
# si alguien desactivara el lock, ADQUIRIRÍA y saldría con 0 — el test lo caza.
# Además el par del dueño sobrevive intacto (la limpieza de la abortada no toca
# dist/ porque nunca llegó a tener el lock).
if [ "$HAVE_FLOCK" = yes ]; then
  seed_stale_artifacts >/dev/null 2>&1
  SHA_HELD="$(cut -d' ' -f1 < "$SHA")"
  R84="$(mktemp -u)"; K84="$(mktemp -u)"; : > "$K84"
  H84="$(flock_hold "$R84" "$K84")"
  wait_marker "$R84"; check "lock vivo: el holder mantiene el flock sobre dist/" $?
  SIEMWP_BUILD_LOCK_TIMEOUT=2 TZ=UTC bash bin/build-release.sh >/dev/null 2>&1
  RC84=$?
  [ "$RC84" -ne 0 ]; check "lock vivo: la build que no obtiene el flock ABORTA (discrimina lock activo vs desactivado)" $? "rc=$RC84"
  all_outputs_present; check "lock vivo: las salidas del dueño SOBREVIVEN" $?
  [ "$(cut -d' ' -f1 < "$SHA" 2>/dev/null || echo x)" = "$SHA_HELD" ]; check "lock vivo: el manifiesto del dueño queda intacto" $?
  rm -f "$K84"; wait "$H84" 2>/dev/null
fi

# 8.5 Concurrencia de ciclo completo con DOS builds reales: A publica y queda
# BLOQUEADO en el informe post-publicación (retiene el lock); B arranca y DEBE
# esperar (no puede terminar mientras A tiene el cerrojo); A falla; su limpieza
# retira SOLO lo suyo y suelta el lock; B lo hereda, construye y su par exacto
# sobrevive. La comprobación "B seguía vivo mientras A retenía" es el
# discriminador: una build no bloqueada tardaría <1s (sólo git archive + zip),
# así que si B terminara en esa ventana, el lock no estaría serializando.
if seed_stale_artifacts; then
  MARKER_A="$(mktemp -u)"
  RESUME_A="$(mktemp -u)"
  make_path "$SANDBOX_BIN" find
  stub find "#!/bin/sh
for a in \"\$@\"; do
  if [ \"\$a\" = '-maxdepth' ]; then
    : > '$MARKER_A'
    n=0
    while [ ! -f '$RESUME_A' ] && [ \$n -lt 200 ]; do sleep 0.1; n=\$((n+1)); done
    echo 'find: stub failure post-publicación (A)' >&2
    exit 1
  fi
done
exec $REAL_FIND \"\$@\""
  # GUARDA: este escenario sólo mide algo si A y B usan el MISMO
  # mecanismo de lock. A corre con el PATH sandbox y B con el PATH normal; si el
  # sandbox se quedara sin flock, A caería al fallback pid-file mientras B usa
  # flock, no se excluirían entre sí y las aserciones de abajo pasarían o
  # fallarían según el reloj. Se comprueba ANTES de arrancar nada, y es un fallo
  # duro: nunca un "verde" silencioso.
  A_LOCK=pidfile; PATH="$SANDBOX_BIN" command -v flock >/dev/null 2>&1 && A_LOCK=flock
  B_LOCK=pidfile; command -v flock >/dev/null 2>&1 && B_LOCK=flock
  [ "$A_LOCK" = "$B_LOCK" ]
  check "concurrencia: A y B usan el MISMO mecanismo de lock" $? "A=$A_LOCK B=$B_LOCK — con mecanismos distintos el escenario NO mide la serialización"

  PATH="$SANDBOX_BIN" bash bin/build-release.sh >/dev/null 2>&1 &
  A_PID=$!
  for _ in $(seq 1 100); do [ -f "$MARKER_A" ] && break; sleep 0.1; done
  [ -f "$MARKER_A" ]; check "concurrencia: A publicó y retiene el lock" $?
  TZ=UTC bash bin/build-release.sh >/dev/null 2>&1 &
  B_PID=$!
  sleep 1.5
  B_ALIVE=no; kill -0 "$B_PID" 2>/dev/null && B_ALIVE=yes
  B_DONE_EARLY=no; [ -f "$ZIP" ] && ! [ -f "$MARKER_A" ] && B_DONE_EARLY=yes
  [ "$B_ALIVE" = yes ]; check "concurrencia: B sigue BLOQUEADO (no terminó) mientras A retiene el lock" $? "una build libre acabaría <1s"
  : > "$RESUME_A"
  wait "$A_PID"; A_RC=$?
  wait "$B_PID"; B_RC=$?
  rm -f "$MARKER_A" "$RESUME_A"
  [ "$A_RC" -ne 0 ]; check "concurrencia: A termina con error" $? "rc=$A_RC"
  [ "$B_RC" -eq 0 ]; check "concurrencia: B termina con éxito tras heredar el lock" $? "rc=$B_RC"
  all_outputs_present; check "concurrencia: las salidas de B sobreviven a la limpieza de A" $?
  SHA_B="$(cut -d' ' -f1 < "$SHA" 2>/dev/null || echo "")"
  [ "$SHA_B" = "$SHA_ONE" ]; check "concurrencia: el sha de B es el canónico" $? "$SHA_B vs $SHA_ONE"
  LEFT_C="$(ls -A dist 2>/dev/null | grep -vxF -e "siem-wordpress-$VERSION.zip" -e "siem-wordpress-$VERSION.zip.sha256" -e siem-wordpress.zip -e siem-wordpress.zip.sha256 | tr '\n' ' ')"
  [ -z "$LEFT_C" ]; check "concurrencia: dist/ queda sin temporales ni lock" $? "$LEFT_C"
else
  check "concurrencia: preparación con artefactos antiguos" 1 "no se pudo generar la build previa"
fi

# 8.6 dist/ como symlink: la build se niega a operar y no toca el destino.
clean_dist
DECOY_DIR="$(mktemp -d)"
printf 'no-me-borres' > "$DECOY_DIR/decoy.txt"
ln -s "$DECOY_DIR" dist
TZ=UTC bash bin/build-release.sh >/dev/null 2>&1
RC86=$?
[ "$RC86" -ne 0 ]; check "dist symlink: la build se niega a operar" $? "rc=$RC86"
[ -L dist ]; check "dist symlink: el enlace no se sigue ni se destruye" $?
[ "$(cat "$DECOY_DIR/decoy.txt" 2>/dev/null)" = "no-me-borres" ]; check "dist symlink: el destino externo queda intacto" $?
[ -z "$(ls -A "$DECOY_DIR" 2>/dev/null | grep -v '^decoy\.txt$')" ]; check "dist symlink: no se publicó nada fuera del repo" $?
rm -f dist
rm -rf "$DECOY_DIR"

# 8.7 Rutas de salida PRE-EXISTENTES como symlink: el PURGE inicial las retira
# como enlaces (nunca escribe a través de ellas) y la build publica ficheros
# reales. Esto ejercita la neutralización en purge_publishable, no
# el guardia de publicación (ese lo cubre 8.8); aquí lo que se garantiza es que
# un symlink de salida presente ANTES de la build no dirige ninguna escritura
# fuera del repo.
clean_dist
mkdir -p dist
OUTSIDE="$(mktemp -d)"
printf 'contenido-valioso' > "$OUTSIDE/valioso.bin"
ln -s "$OUTSIDE/valioso.bin" "dist/siem-wordpress-$VERSION.zip"
ln -s "$OUTSIDE/valioso.bin" "dist/siem-wordpress-$VERSION.zip.sha256"
ln -s "$OUTSIDE/valioso.bin" "dist/siem-wordpress.zip"
ln -s "$OUTSIDE/valioso.bin" "dist/siem-wordpress.zip.sha256"
TZ=UTC bash bin/build-release.sh >/dev/null 2>&1
RC87=$?
[ "$RC87" -eq 0 ]; check "salida symlink (purge): la build retira los ENLACES y termina bien" $? "rc=$RC87"
{ [ -f "$ZIP" ] && [ ! -L "$ZIP" ]; }; check "salida symlink (purge): el ZIP publicado es un fichero regular" $?
{ [ -f "$SHA" ] && [ ! -L "$SHA" ]; }; check "salida symlink (purge): el manifiesto es un fichero regular" $?
all_outputs_present; check "salida symlink (purge): las cuatro salidas son ficheros regulares" $?
[ "$(cat "$OUTSIDE/valioso.bin" 2>/dev/null)" = "contenido-valioso" ]; check "salida symlink (purge): el destino fuera del repo no se tocó" $?
rm -rf "$OUTSIDE"

# 8.8 Guardia de PUBLICACIÓN: un symlink que REAPARECE después del purge (lo
# recrea un stub de sha256sum durante la verificación final, justo antes del mv)
# debe hacer ABORTAR la build sin escribir a través del enlace. Esto sí ejercita
# la comprobación `[ -L "$target" ]` previa a la publicación, que 8.7 no toca.
OUTSIDE8="$(mktemp -d)"
printf 'valioso-8' > "$OUTSIDE8/valioso.bin"
seed_stale_artifacts >/dev/null 2>&1
STALE8="$(cut -d' ' -f1 < "$SHA")"
make_path "$SANDBOX_BIN" sha256sum shasum
# Stub: en la verificación (-c) recrea $ZIP como symlink hacia fuera y la pasa;
# en el resto delega en el sha real para que el manifiesto sea correcto.
stub sha256sum "#!/bin/sh
if [ \"\$1\" = '-c' ]; then
  ln -sf '$OUTSIDE8/valioso.bin' '$ROOT/dist/siem-wordpress-$VERSION.zip'
  exit 0
fi
exec $REAL_SHA \"\$@\""
PATH="$SANDBOX_BIN" bash bin/build-release.sh >/dev/null 2>&1
RC88=$?
[ "$RC88" -ne 0 ]; check "guardia publicación: symlink reaparecido tras el purge => la build ABORTA" $? "rc=$RC88"
[ "$(cat "$OUTSIDE8/valioso.bin" 2>/dev/null)" = "valioso-8" ]; check "guardia publicación: no se escribió a través del enlace (destino externo intacto)" $?
[ ! -L "$ZIP" ]; check "guardia publicación: dist/ no queda con un ZIP-symlink publicable" $?
no_outputs_left; check "guardia publicación: no queda ninguna de las cuatro salidas" $?
# Lo mismo con la ruta de nombre fijo.
seed_stale_artifacts >/dev/null 2>&1
stub sha256sum "#!/bin/sh
if [ \"\$1\" = '-c' ]; then
  ln -sf '$OUTSIDE8/valioso.bin' '$ROOT/dist/siem-wordpress.zip'
  exit 0
fi
exec $REAL_SHA \"\$@\""
PATH="$SANDBOX_BIN" bash bin/build-release.sh >/dev/null 2>&1
RC88B=$?
[ "$RC88B" -ne 0 ]; check "guardia publicación (nombre fijo): symlink reaparecido => la build ABORTA" $? "rc=$RC88B"
[ "$(cat "$OUTSIDE8/valioso.bin" 2>/dev/null)" = "valioso-8" ]; check "guardia publicación (nombre fijo): destino externo intacto" $?
no_outputs_left; check "guardia publicación (nombre fijo): no queda ninguna salida" $?
rm -rf "$OUTSIDE8"

# ── 8.9 FALLBACK pid-file (entornos SIN flock) ──
# El camino principal es flock; este bloque cubre EXPLÍCITAMENTE el fallback que
# la build usa donde no hay flock (p. ej. Git Bash en Windows sin util-linux).
# AMBOS procesos corren sin flock, así que el mecanismo es coherente y lo que se
# mide es el fallback de verdad.
echo ""
echo "-- 8.9 fallback pid-file (sin flock) --"
make_path "$SANDBOX_BIN" flock
PATH="$SANDBOX_BIN" command -v flock >/dev/null 2>&1
[ $? -ne 0 ]; check "fallback: el PATH del escenario NO ofrece flock (se ejercita el pid-file)" $?

# 8.9a La build completa funciona en modo fallback y deja el par correcto.
clean_dist
PATH="$SANDBOX_BIN" TZ=UTC bash bin/build-release.sh >/dev/null 2>&1
RC89=$?
[ "$RC89" -eq 0 ]; check "fallback: la build termina con éxito sin flock" $? "rc=$RC89"
all_outputs_present; check "fallback: publica las cuatro salidas" $?
[ "$(cut -d' ' -f1 < "$SHA" 2>/dev/null || echo x)" = "$SHA_ONE" ]; check "fallback: el sha256 es el canónico" $?
[ ! -e dist/.lock ]; check "fallback: el lock pid-file queda liberado al terminar" $?

# 8.9b Sigue siendo fail-closed sin flock (php ausente => ni artefacto nuevo ni viejo).
seed_stale_artifacts >/dev/null 2>&1
make_path "$SANDBOX_BIN" flock php
PATH="$SANDBOX_BIN" bash bin/build-release.sh >/dev/null 2>&1
RC89B=$?
[ "$RC89B" -ne 0 ]; check "fallback: sin php la build falla" $? "rc=$RC89B"
[ ! -f "$ZIP" ]; check "fallback: fail-closed, no queda ZIP (ni el antiguo)" $?
[ ! -f "$SHA" ]; check "fallback: fail-closed, no queda manifiesto" $?
no_outputs_left; check "fallback: fail-closed, no queda ninguna de las cuatro salidas" $?
[ ! -e dist/.lock ]; check "fallback: el lock se libera también en el camino de error" $?

# 8.9c Exclusión mutua DENTRO del fallback: un pid-file de un proceso VIVO hace
# abortar a la otra build, y el par del dueño sobrevive intacto.
make_path "$SANDBOX_BIN" flock
seed_stale_artifacts >/dev/null 2>&1
SHA_FB="$(cut -d' ' -f1 < "$SHA")"
sleep 30 &
FB_HOLDER=$!
printf '%s\n' "$FB_HOLDER" > dist/.lock
PATH="$SANDBOX_BIN" SIEMWP_BUILD_LOCK_TIMEOUT=2 bash bin/build-release.sh >/dev/null 2>&1
RC89C=$?
[ "$RC89C" -ne 0 ]; check "fallback: un pid-file VIVO hace abortar a la otra build" $? "rc=$RC89C"
all_outputs_present; check "fallback: las salidas del dueño del lock SOBREVIVEN" $?
[ "$(cut -d' ' -f1 < "$SHA" 2>/dev/null || echo x)" = "$SHA_FB" ]; check "fallback: el manifiesto del dueño queda intacto" $?
[ -f dist/.lock ]; check "fallback: el lock ajeno no se roba" $?
kill "$FB_HOLDER" 2>/dev/null; wait "$FB_HOLDER" 2>/dev/null
rm -f dist/.lock

# 8.9d Un pid-file huérfano (PID muerto) se reclama y la build continúa.
clean_dist
mkdir -p dist
echo 999999999 > dist/.lock
PATH="$SANDBOX_BIN" SIEMWP_BUILD_LOCK_TIMEOUT=10 TZ=UTC bash bin/build-release.sh >/dev/null 2>&1
RC89D=$?
[ "$RC89D" -eq 0 ]; check "fallback: un pid-file huérfano se reclama y la build termina bien" $? "rc=$RC89D"
[ ! -e dist/.lock ]; check "fallback: tras reclamar, el lock queda liberado" $?

# ── 7. Nunca ZIP sin SHA ni SHA sin ZIP tras una build correcta ──
clean_dist
TZ=UTC bash bin/build-release.sh >/dev/null 2>&1
RC=$?
check "build final de control termina con éxito" "$RC"
all_outputs_present; check "los dos pares ZIP/manifiesto se publican SIEMPRE completos" $?
cmp -s "$ZIP" "$ZIP_LATEST"; check "los dos ZIP son idénticos" $?
SHA_FINAL="$(cut -d' ' -f1 < "$SHA" 2>/dev/null || echo "")"
[ "$SHA_FINAL" = "$SHA_ONE" ]; check "el sha256 sigue siendo el mismo tras todos los escenarios" $? "$SHA_FINAL"
echo "sha256 del release: $SHA_FINAL"

rm -rf "$SANDBOX_BIN"

echo ""
if [ "$FAILURES" -eq 0 ]; then
  echo "OK — $CHECKS comprobaciones, 0 fallos"
  exit 0
fi
echo "FALLOS: $FAILURES de $CHECKS"
exit 1
