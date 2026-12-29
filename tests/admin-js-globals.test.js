/**
 * Las funciones globales de `assets/admin.js` (las que invocan los `onclick` de
 * las vistas) no pueden usar identificadores que sólo existen dentro de la
 * closure de `jQuery(document).ready(function($) { ... })`.
 *
 * `siemwpTestConnection()`, `siemwpRetryAlert()`, `siemwpRetryAllFailedAlerts()`
 * y `siemwpUnblockIP()` viven en el ámbito global: un helper declarado en el
 * ready sería un `ReferenceError` dentro del callback AJAX. La respuesta
 * llegaría con HTTP 200 y el usuario se quedaría con el estado de carga colgado
 * y sin ningún feedback.
 *
 * Lo mismo vale para el alias `$`: WordPress carga jQuery en modo noConflict,
 * así que en el ámbito global `$` NO es jQuery.
 *
 * Este banco NO busca strings en el fichero: carga `assets/admin.js` de verdad
 * en un contexto `vm` con un DOM y un jQuery falsos —y SIN definir `$` global,
 * igual que wp-admin— y ejecuta las funciones globales tal y como las invocan
 * los `onclick` de las vistas.
 *
 *   PARTE A — comportamiento runtime de cada acción.
 *   PARTE B — el mensaje del servidor se inserta como TEXTO, nunca como HTML.
 *   PARTE C — dos peticiones de Test Connection en vuelo A LA VEZ: sólo la
 *             más reciente puede pintar el resultado y programar su
 *             desvanecido; respuestas, errores y temporizadores antiguos se
 *             ignoran por completo.
 *
 * Uso:  node tests/admin-js-globals.test.js
 */

'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..');
const ADMIN_JS = fs.readFileSync(path.join(ROOT, 'assets', 'admin.js'), 'utf8');

let failures = 0;
let checks = 0;

function check(name, condition, detail) {
    checks++;
    if (condition) {
        console.log('PASS  ' + name);
        return;
    }
    failures++;
    console.log('FAIL  ' + name + (detail ? ' — ' + detail : ''));
}

function describeError(err) {
    if (!err) {
        return 'sin excepción';
    }
    return err.name + ': ' + err.message;
}

/* ─────────────────────────────────────────────────────────────────────────
 * Entorno: DOM y jQuery mínimos, fieles en lo que importa
 *
 * - `jQuery` existe; `$` global NO existe (wp-admin usa noConflict). Cualquier
 *   `$(...)` en ámbito global es un ReferenceError real, igual que en el navegador.
 * - Los nodos registran las operaciones que reciben (`text`/`html`/`empty`/
 *   `append`), que es lo que permite distinguir "se pintó como texto" de
 *   "se inyectó como HTML".
 * - `jQuery.post` no resuelve sola: el test decide cuándo y con qué responde,
 *   y captura cualquier excepción lanzada DENTRO del callback (que es
 *   exactamente donde muere el flujo real).
 * ────────────────────────────────────────────────────────────────────────── */

function makeNode(selector) {
    return {
        selector: selector,
        text: '',
        html: '',
        children: [],
        css: {},
        props: {},
        hidden: false,      // fadeOut()/hide() lo ocultan; show() lo devuelve
        ops: []
    };
}

function makeEnv(options) {
    options = options || {};
    const existing = options.existing || ['#connection-test-result', '#retry-all-failed-btn'];

    const nodes = new Map();
    const created = [];
    const requests = [];
    const alerts = [];
    const confirms = [];
    const timeouts = [];
    let reloads = 0;

    function nodeFor(selector) {
        if (!nodes.has(selector)) {
            nodes.set(selector, makeNode(selector));
        }
        return nodes.get(selector);
    }

    function wrap(node, exists) {
        const target = { length: exists ? 1 : 0, __node: node };

        const methods = {
            text: function (value) {
                if (value === undefined) { return node.text; }
                node.text = String(value);
                node.ops.push(['text', node.text]);
                return proxy;
            },
            html: function (value) {
                if (value === undefined) { return node.html; }
                node.html = String(value);
                node.ops.push(['html', node.html]);
                return proxy;
            },
            empty: function () {
                node.text = '';
                node.html = '';
                node.children = [];
                node.ops.push(['empty', '']);
                return proxy;
            },
            append: function (child) {
                const childNode = child && child.__node ? child.__node : makeNode(String(child));
                node.children.push(childNode);
                node.ops.push(['append', childNode]);
                return proxy;
            },
            prepend: function (child) {
                const childNode = child && child.__node ? child.__node : makeNode(String(child));
                node.children.unshift(childNode);
                node.ops.push(['prepend', childNode]);
                return proxy;
            },
            css: function (key, value) {
                node.css[String(key)] = value;
                return proxy;
            },
            prop: function (key, value) {
                node.props[String(key)] = value;
                return proxy;
            },
            attr: function (key, value) {
                if (value === undefined) { return node.props['attr:' + key]; }
                node.props['attr:' + key] = value;
                return proxy;
            },
            data: function () { return undefined; },
            val: function () { return ''; },
            find: function (selector) { return wrap(makeNode(node.selector + ' ' + selector), false); },
            ready: function (fn) { fn(jq); return proxy; },
            // jQuery real: fadeOut/hide dejan display:none EN LÍNEA sobre el
            // elemento, y sólo show()/fadeIn lo revierten. Modelarlo es lo que
            // permite detectar que un resultado desvanecido no vuelve a verse.
            fadeOut: function () { node.hidden = true; node.ops.push(['fadeOut', '']); return proxy; },
            hide: function () { node.hidden = true; node.ops.push(['hide', '']); return proxy; },
            show: function () { node.hidden = false; node.ops.push(['show', '']); return proxy; },
            fadeIn: function () { node.hidden = false; node.ops.push(['fadeIn', '']); return proxy; },
            stop: function () { node.ops.push(['stop', '']); return proxy; }
        };

        const proxy = new Proxy(target, {
            get: function (obj, prop) {
                if (prop in obj) { return obj[prop]; }
                if (typeof prop !== 'string') { return undefined; }
                if (Object.prototype.hasOwnProperty.call(methods, prop)) { return methods[prop]; }
                // Cualquier otro método de jQuery: encadenable y sin efecto.
                return function () { return proxy; };
            }
        });

        return proxy;
    }

    function jq(arg) {
        if (typeof arg === 'function') {
            arg(jq);
            return wrap(makeNode('#document'), true);
        }
        if (typeof arg === 'string') {
            const trimmed = arg.trim();
            if (trimmed.charAt(0) === '<') {
                const node = makeNode(trimmed);
                created.push(node);
                return wrap(node, true);
            }
            return wrap(nodeFor(trimmed), existing.indexOf(trimmed) !== -1);
        }
        if (arg && typeof arg === 'object') {
            if (arg.__node) { return wrap(arg.__node, true); }
            return wrap(makeNode('#object'), true);
        }
        return wrap(makeNode('#empty'), false);
    }

    jq.post = function (url, data, successCb) {
        const req = {
            url: url,
            data: data,
            success: typeof successCb === 'function' ? successCb : null,
            done: null,
            fail: null,
            always: null,
            settled: false
        };
        requests.push(req);

        const jqxhr = {
            done: function (fn) { req.done = fn; return jqxhr; },
            fail: function (fn) { req.fail = fn; return jqxhr; },
            always: function (fn) { req.always = fn; return jqxhr; }
        };
        return jqxhr;
    };

    const location = {
        href: 'http://siem-wordpress.test/wp-admin/admin.php?page=siem-wordpress-settings',
        search: '?page=siem-wordpress-settings',
        hash: '',
        reload: function () { reloads++; }
    };

    const documentStub = {
        // body nulo => `ensureVisualLanguageObserver()` sale antes de tocar
        // MutationObserver, que en wp-admin sí existe pero no es lo que se prueba.
        body: null,
        documentElement: {
            setAttribute: function () {},
            getAttribute: function () { return null; }
        },
        querySelectorAll: function () { return []; },
        createTreeWalker: function () { return { nextNode: function () { return null; } }; },
        getElementById: function () { return null; },
        addEventListener: function () {}
    };

    const windowStub = {
        location: location,
        localStorage: {
            getItem: function () { return null; },
            setItem: function () {}
        }
    };

    const sandbox = {
        jQuery: jq,                       // NO se define `$`: wp-admin usa noConflict
        window: windowStub,
        document: documentStub,
        location: location,
        console: { log: function () {}, warn: function () {}, error: function () {} },
        URL: URL,
        Map: Map,
        Set: Set,
        WeakMap: WeakMap,
        alert: function (message) { alerts.push(String(message)); },
        confirm: function (message) { confirms.push(String(message)); return true; },
        setTimeout: function (fn, delay) {
            timeouts.push({ id: timeouts.length + 1, fn: fn, delay: delay, cancelled: false });
            return timeouts.length;
        },
        clearTimeout: function (id) {
            const timer = timeouts[Number(id) - 1];
            if (timer) { timer.cancelled = true; }
        },
        siemwp_ajax: {
            ajaxurl: 'http://siem-wordpress.test/wp-admin/admin-ajax.php',
            nonce: 'test-nonce-1234'
        }
    };
    sandbox.globalThis = sandbox;

    const context = vm.createContext(sandbox);
    let loadError = null;
    try {
        vm.runInContext(ADMIN_JS, context, { filename: 'assets/admin.js' });
    } catch (error) {
        loadError = error;
    }

    function call(name) {
        const args = Array.prototype.slice.call(arguments, 1);
        try {
            sandbox[name].apply(null, args);
            return null;
        } catch (error) {
            return error;
        }
    }

    function settle(index, mode, response) {
        const req = requests[index];
        if (!req) { return new Error('no existe la petición #' + index); }
        req.settled = true;
        try {
            if (mode === 'success') {
                if (req.success) { req.success(response); }
                if (req.done) { req.done(response); }
            } else if (req.fail) {
                req.fail({ status: 0, statusText: 'error' }, 'error', 'Network Error');
            }
            if (req.always) { req.always(); }
            return null;
        } catch (error) {
            return error;
        }
    }

    /**
     * Avanza el reloj: dispara los temporizadores en orden de registro. `limit`
     * acota cuántos vencen, para poder mirar sólo el de un clic concreto. Los
     * cancelados se saltan (cuentan igual para el límite: su turno pasó).
     */
    function fireTimers(limit) {
        const due = timeouts.slice(0, limit === undefined ? timeouts.length : limit);
        const pending = due.filter(function (t) { return !t.cancelled && !t.fired; });
        pending.forEach(function (t) {
            t.fired = true;
            try { t.fn(); } catch (error) { t.error = error; }
        });
        return pending.filter(function (t) { return t.error; }).map(function (t) { return t.error; });
    }

    return {
        sandbox: sandbox,
        loadError: loadError,
        node: nodeFor,
        created: created,
        requests: requests,
        alerts: alerts,
        confirms: confirms,
        timeouts: timeouts,
        reloads: function () { return reloads; },
        call: call,
        settle: settle,
        fireTimers: fireTimers
    };
}

/** Texto visible de un nodo: lo que se ve tras la última operación. */
function visibleText(node) {
    const own = node.html || node.text || '';
    const kids = node.children.map(visibleText).join('');
    return own + kids;
}

/** ¿Se insertó `needle` en algún momento vía `.html()` en este subárbol? */
function insertedAsHtml(node, needle) {
    const own = node.ops.some(function (op) {
        return op[0] === 'html' && String(op[1]).indexOf(needle) !== -1;
    });
    return own || node.children.some(function (child) { return insertedAsHtml(child, needle); });
}

/** ¿Se insertó `needle` vía `.text()` en este subárbol? */
function insertedAsText(node, needle) {
    const own = node.ops.some(function (op) {
        return op[0] === 'text' && String(op[1]).indexOf(needle) !== -1;
    });
    return own || node.children.some(function (child) { return insertedAsText(child, needle); });
}

/* ══════════════════════════ PARTE A: runtime ══════════════════════════ */

console.log('== A: las acciones globales responden sin ReferenceError ==');

{
    const env = makeEnv();
    check('assets/admin.js carga sin excepción y ejecuta el bloque ready',
        env.loadError === null, describeError(env.loadError));
    check('el ready sigue exportando window.siemwpTranslateMessage (no hay regresión de i18n)',
        typeof env.sandbox.window.siemwpTranslateMessage === 'function');
}

// A1 — Test Connection, respuesta de éxito.
{
    const env = makeEnv();
    const callError = env.call('siemwpTestConnection');
    const result = env.node('#connection-test-result');

    check('A1 Test Connection: la llamada inicial no lanza',
        callError === null, describeError(callError));
    check('A1 Test Connection: se pinta el estado de carga "Testing..."',
        result.html.indexOf('Testing') !== -1, 'html=' + JSON.stringify(result.html));
    check('A1 Test Connection: se dispara el POST siemwp_test_connection',
        env.requests.length === 1 && env.requests[0].data.action === 'siemwp_test_connection');

    const cbError = env.settle(0, 'success', { success: true, data: 'Connection successful' });
    check('A1 Test Connection éxito: el callback NO lanza ninguna excepción',
        cbError === null, describeError(cbError));
    check('A1 Test Connection éxito: desaparece el estado "Testing..."',
        result.html === '' && visibleText(result).indexOf('Testing') === -1,
        'visible=' + JSON.stringify(visibleText(result)));
    check('A1 Test Connection éxito: aparece el mensaje de éxito del servidor',
        visibleText(result).indexOf('Connection successful') !== -1,
        'visible=' + JSON.stringify(visibleText(result)));
    check('A1 Test Connection éxito: el mensaje se inserta como TEXTO',
        insertedAsText(result, 'Connection successful')
        && !insertedAsHtml(result, 'Connection successful'));
}

// A2 — Test Connection, error funcional (HTTP 200, success:false).
{
    const env = makeEnv();
    env.call('siemwpTestConnection');
    const result = env.node('#connection-test-result');

    const cbError = env.settle(0, 'success', { success: false, data: 'Connection failed' });
    check('A2 Test Connection error: el callback NO lanza ninguna excepción',
        cbError === null, describeError(cbError));
    check('A2 Test Connection error: aparece el mensaje de error del servidor',
        visibleText(result).indexOf('Connection failed') !== -1,
        'visible=' + JSON.stringify(visibleText(result)));
    check('A2 Test Connection error: desaparece el estado "Testing..."',
        visibleText(result).indexOf('Testing') === -1);
    check('A2 Test Connection error: el mensaje se inserta como TEXTO',
        insertedAsText(result, 'Connection failed')
        && !insertedAsHtml(result, 'Connection failed'));
}

// A3 — Test Connection, fallo de red (la petición ni siquiera llega).
{
    const env = makeEnv();
    env.call('siemwpTestConnection');
    const result = env.node('#connection-test-result');

    const cbError = env.settle(0, 'fail');
    check('A3 Test Connection red: el manejo del fallo NO lanza ninguna excepción',
        cbError === null, describeError(cbError));
    check('A3 Test Connection red: NO se queda colgado en "Testing..."',
        visibleText(result).indexOf('Testing') === -1,
        'visible=' + JSON.stringify(visibleText(result)));
    // El estado de carga es la ÚNICA operación previa: si tras el fallo de red
    // no hay ninguna operación más, es que nadie manejó el error y el usuario
    // se ha quedado mirando "Testing..." para siempre.
    check('A3 Test Connection red: se muestra feedback de error al usuario',
        result.ops.length > 1 && visibleText(result).trim() !== '',
        'ops=' + JSON.stringify(result.ops.map(function (op) { return op[0]; })));
}

// A4 — Retry masivo, éxito y error.
{
    const env = makeEnv();
    const callError = env.call('siemwpRetryAllFailedAlerts');
    check('A4 Retry masivo: la llamada inicial no lanza',
        callError === null, describeError(callError));

    const okError = env.settle(0, 'success', { success: true, data: '3 alerts resent' });
    check('A4 Retry masivo éxito: el callback NO lanza ninguna excepción',
        okError === null, describeError(okError));
    check('A4 Retry masivo éxito: se muestra feedback con el mensaje del servidor',
        env.alerts.some(function (m) { return m.indexOf('3 alerts resent') !== -1; }),
        'alerts=' + JSON.stringify(env.alerts));
}
{
    const env = makeEnv();
    env.call('siemwpRetryAllFailedAlerts');
    const koError = env.settle(0, 'success', { success: false, data: 'Queue unavailable' });
    check('A4 Retry masivo error: el callback NO lanza ninguna excepción',
        koError === null, describeError(koError));
    check('A4 Retry masivo error: se muestra feedback con el mensaje del servidor',
        env.alerts.some(function (m) { return m.indexOf('Queue unavailable') !== -1; }),
        'alerts=' + JSON.stringify(env.alerts));
}

// A5 — Retry individual, ruta de error.
{
    const env = makeEnv();
    const callError = env.call('siemwpRetryAlert', 42);
    check('A5 Retry individual: la llamada inicial no lanza',
        callError === null, describeError(callError));

    const koError = env.settle(0, 'success', { success: false, data: 'SIEM unreachable' });
    check('A5 Retry individual error: el callback NO lanza ninguna excepción',
        koError === null, describeError(koError));
    check('A5 Retry individual error: se muestra feedback con el mensaje del servidor',
        env.alerts.some(function (m) { return m.indexOf('SIEM unreachable') !== -1; }),
        'alerts=' + JSON.stringify(env.alerts));
}

// A6 — Desbloqueo de IP, ruta de error.
{
    const env = makeEnv();
    const callError = env.call('siemwpUnblockIP', '203.0.113.7');
    check('A6 Desbloqueo IP: la llamada inicial no lanza',
        callError === null, describeError(callError));

    const koError = env.settle(0, 'success', { success: false, data: 'IP not blocked' });
    check('A6 Desbloqueo IP error: el callback NO lanza ninguna excepción',
        koError === null, describeError(koError));
    check('A6 Desbloqueo IP error: se muestra feedback con el mensaje del servidor',
        env.alerts.some(function (m) { return m.indexOf('IP not blocked') !== -1; }),
        'alerts=' + JSON.stringify(env.alerts));
}

// A7 — Test Connection dos veces seguidas, con el desvanecido de por medio.
// El fadeOut oculta el contenedor: si la siguiente ejecución no vuelve a
// mostrarlo, la SEGUNDA pulsación no pinta nada y el botón parece muerto.
{
    const env = makeEnv();
    const result = env.node('#connection-test-result');

    env.call('siemwpTestConnection');
    env.settle(0, 'success', { success: true, data: 'Connection successful' });
    check('A7 primera ejecución: el resultado queda visible',
        result.hidden === false && visibleText(result).indexOf('Connection successful') !== -1);

    const fadeErrors = env.fireTimers();      // vencen los 5 s: fadeOut
    check('A7 el desvanecido programado se ejecuta sin lanzar',
        fadeErrors.length === 0, JSON.stringify(fadeErrors.map(describeError)));
    check('A7 tras el desvanecido el contenedor queda oculto',
        result.hidden === true);

    const secondError = env.call('siemwpTestConnection');
    check('A7 segunda ejecución: no lanza', secondError === null, describeError(secondError));
    check('A7 segunda ejecución: el contenedor vuelve a mostrarse',
        result.hidden === false, 'sigue oculto: el operador no vería nada al repulsar');
    check('A7 segunda ejecución: se ve el estado de carga',
        result.html.indexOf('Testing') !== -1, 'html=' + JSON.stringify(result.html));

    env.settle(1, 'success', { success: true, data: 'Connection successful again' });
    check('A7 segunda ejecución: se ve el resultado nuevo',
        result.hidden === false
        && visibleText(result).indexOf('Connection successful again') !== -1,
        'oculto=' + result.hidden + ' visible=' + JSON.stringify(visibleText(result)));
}

// A8 — repulsar ANTES de que venza el temporizador anterior: el temporizador
// huérfano no puede ocultar el resultado nuevo.
{
    const env = makeEnv();
    const result = env.node('#connection-test-result');

    env.call('siemwpTestConnection');
    env.settle(0, 'success', { success: true, data: 'Primera respuesta' });

    // El operador vuelve a pulsar sin esperar a los 5 s.
    env.call('siemwpTestConnection');
    env.settle(1, 'success', { success: true, data: 'Segunda respuesta' });

    // Vence el reloj del PRIMER clic (y sólo ese): no debe ocultar nada, porque
    // su desvanecido ya no corresponde al resultado que hay en pantalla.
    env.fireTimers(1);
    check('A8 el temporizador huérfano del clic anterior no oculta el resultado nuevo',
        result.hidden === false,
        'temporizadores=' + JSON.stringify(env.timeouts.map(function (t) {
            return { delay: t.delay, cancelado: t.cancelled };
        })));
    check('A8 el resultado visible es el de la segunda petición',
        visibleText(result).indexOf('Segunda respuesta') !== -1,
        'visible=' + JSON.stringify(visibleText(result)));

    // Y el desvanecido del segundo clic sí tiene que seguir funcionando.
    env.fireTimers();
    check('A8 el desvanecido propio del segundo clic sigue ocultando el resultado',
        result.hidden === true);
}

/* ══════════════════ PARTE B: el mensaje del servidor es TEXTO ══════════════════ */

console.log('');
console.log('== B: la respuesta del servidor nunca se interpreta como HTML ==');

const XSS = '<img src=x onerror=alert(1)>';

{
    const env = makeEnv();
    env.call('siemwpTestConnection');
    const result = env.node('#connection-test-result');
    const cbError = env.settle(0, 'success', { success: true, data: XSS });

    check('B1 Test Connection: un payload HTML en la respuesta no lanza',
        cbError === null, describeError(cbError));
    check('B1 Test Connection: el payload se muestra como texto literal',
        insertedAsText(result, XSS), 'visible=' + JSON.stringify(visibleText(result)));
    check('B1 Test Connection: el payload NUNCA pasa por .html()',
        !insertedAsHtml(result, '<img'));
    check('B1 Test Connection: ningún nodo creado recibió el payload como HTML',
        !env.created.some(function (node) { return insertedAsHtml(node, '<img'); }));
}

/* ══════════ PARTE C: dos peticiones de Test Connection en vuelo ══════════ */

console.log('');
console.log('== C: doble clic con la primera petición aún en vuelo ==');

// A7/A8 no cubren esto: allí la primera petición YA está resuelta cuando llega
// la segunda pulsación. Aquí las dos peticiones conviven en vuelo y los
// callbacks se resuelven en cualquier orden, que es lo que pasa con un doble
// clic real. El contrato: sólo la petición más reciente puede tocar
// #connection-test-result y programar un desvanecido; una respuesta antigua
// (éxito, error funcional o fallo de red) se ignora entera, y un temporizador
// de una ejecución anterior jamás oculta el resultado de la actual.

// C1 — el temporizador programado por la respuesta ANTIGUA no oculta el
// resultado nuevo, y el desvanecido legítimo de la reciente sigue funcionando.
{
    const env = makeEnv();
    const result = env.node('#connection-test-result');

    env.call('siemwpTestConnection');                    // A
    env.call('siemwpTestConnection');                    // B, con A aún en vuelo

    const oldError = env.settle(0, 'success', { success: true, data: 'Respuesta obsoleta' });
    check('C1 la respuesta antigua no lanza', oldError === null, describeError(oldError));

    // Frontera temporal: todo temporizador registrado hasta aquí pertenece a
    // la época de A. La petición vigente es B, así que A no debe haber
    // programado ninguno.
    const timersDeA = env.timeouts.length;
    check('C1 la respuesta antigua no programa ningún desvanecido',
        timersDeA === 0, 'temporizadores tras resolver A=' + timersDeA);

    const newError = env.settle(1, 'success', { success: true, data: 'Respuesta reciente' });
    check('C1 la respuesta reciente no lanza', newError === null, describeError(newError));
    check('C1 el resultado visible es el de la petición reciente',
        visibleText(result).indexOf('Respuesta reciente') !== -1,
        'visible=' + JSON.stringify(visibleText(result)));

    env.fireTimers(timersDeA);                            // vence SOLO la época de A
    check('C1 el temporizador de la petición antigua no oculta el resultado nuevo',
        result.hidden === false,
        'temporizadores=' + JSON.stringify(env.timeouts.map(function (t) {
            return { delay: t.delay, cancelado: !!t.cancelled, disparado: !!t.fired };
        })));
    check('C1 tras vencer la época antigua se sigue viendo la respuesta reciente',
        visibleText(result).indexOf('Respuesta reciente') !== -1,
        'visible=' + JSON.stringify(visibleText(result)));

    env.fireTimers();                                     // ahora vence el desvanecido de B
    check('C1 el desvanecido propio de la petición reciente sí oculta el resultado',
        result.hidden === true);

    const thirdError = env.call('siemwpTestConnection'); // el operador repite tras el fade
    check('C1 una ejecución posterior al desvanecido vuelve a mostrar el contenedor',
        thirdError === null && result.hidden === false && result.html.indexOf('Testing') !== -1,
        thirdError ? describeError(thirdError)
            : 'oculto=' + result.hidden + ' html=' + JSON.stringify(result.html));
}

// C2 — una respuesta antigua que llega TARDE (error funcional) no sobrescribe
// el resultado ya pintado por la petición reciente.
{
    const env = makeEnv();
    const result = env.node('#connection-test-result');

    env.call('siemwpTestConnection');                    // A
    env.call('siemwpTestConnection');                    // B

    env.settle(1, 'success', { success: true, data: 'Resultado reciente' });
    const timersTrasB = env.timeouts.length;

    const staleError = env.settle(0, 'success', { success: false, data: 'Error obsoleto' });
    check('C2 el error funcional antiguo no lanza', staleError === null, describeError(staleError));
    check('C2 el resultado visible sigue siendo el de la petición reciente',
        visibleText(result).indexOf('Resultado reciente') !== -1,
        'visible=' + JSON.stringify(visibleText(result)));
    check('C2 el error obsoleto NO aparece en pantalla',
        visibleText(result).indexOf('Error obsoleto') === -1,
        'visible=' + JSON.stringify(visibleText(result)));
    check('C2 la respuesta obsoleta no programa ningún desvanecido adicional',
        env.timeouts.length === timersTrasB,
        'temporizadores=' + env.timeouts.length + ', esperados=' + timersTrasB);
}

// C3 — un fallo de RED antiguo tampoco pisa el resultado reciente.
{
    const env = makeEnv();
    const result = env.node('#connection-test-result');

    env.call('siemwpTestConnection');                    // A
    env.call('siemwpTestConnection');                    // B

    env.settle(1, 'success', { success: true, data: 'Resultado reciente' });
    const failError = env.settle(0, 'fail');
    check('C3 el fallo de red antiguo no lanza', failError === null, describeError(failError));
    check('C3 el fallo de red antiguo no sustituye el resultado por "Request failed"',
        visibleText(result).indexOf('Request failed') === -1,
        'visible=' + JSON.stringify(visibleText(result)));
    check('C3 el resultado reciente sigue en pantalla',
        visibleText(result).indexOf('Resultado reciente') !== -1,
        'visible=' + JSON.stringify(visibleText(result)));
}

// C4 — si la que falla por red es la petición MÁS RECIENTE, ese error sí debe
// verse: ignorar callbacks antiguos no puede silenciar a la vigente.
{
    const env = makeEnv();
    const result = env.node('#connection-test-result');

    env.call('siemwpTestConnection');                    // A
    env.call('siemwpTestConnection');                    // B

    env.settle(0, 'success', { success: true, data: 'Respuesta obsoleta' });
    const failErr = env.settle(1, 'fail');
    check('C4 el fallo de red de la petición reciente no lanza',
        failErr === null, describeError(failErr));
    check('C4 el fallo de red de la petición reciente SÍ se muestra al operador',
        visibleText(result).indexOf('Request failed') !== -1,
        'visible=' + JSON.stringify(visibleText(result)));
    check('C4 la respuesta obsoleta no queda en pantalla',
        visibleText(result).indexOf('Respuesta obsoleta') === -1,
        'visible=' + JSON.stringify(visibleText(result)));

    env.fireTimers();
    check('C4 el desvanecido de la petición reciente sigue funcionando tras el fallo',
        result.hidden === true);
}

// C5 — seguridad bajo concurrencia: el payload del servidor sigue entrando
// exclusivamente por .text() aunque haya habido dos peticiones en vuelo.
{
    const env = makeEnv();
    const result = env.node('#connection-test-result');

    env.call('siemwpTestConnection');                    // A
    env.call('siemwpTestConnection');                    // B

    env.settle(0, 'success', { success: true, data: 'Respuesta obsoleta' });
    const cbError = env.settle(1, 'success', { success: true, data: XSS });

    check('C5 un payload HTML en la respuesta reciente no lanza',
        cbError === null, describeError(cbError));
    check('C5 el payload se muestra como texto literal',
        insertedAsText(result, XSS), 'visible=' + JSON.stringify(visibleText(result)));
    check('C5 el payload NUNCA pasa por .html()',
        !insertedAsHtml(result, '<img'));
    check('C5 ningún nodo creado recibió el payload como HTML',
        !env.created.some(function (node) { return insertedAsHtml(node, '<img'); }));
}

console.log('');
console.log(failures === 0
    ? 'OK — ' + checks + ' comprobaciones, 0 fallos'
    : 'FALLOS: ' + failures + ' de ' + checks);
process.exit(failures === 0 ? 0 : 1);
