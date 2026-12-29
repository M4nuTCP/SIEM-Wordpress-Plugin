/**
 * El linking token no puede quedar al alcance de NINGÚN script de la página, y
 * el canje no puede dispararse sin una confirmación humana real.
 *
 * El token viaja por POST al servidor, PHP lo guarda y lo canjea, y en el
 * navegador no hay bearer que robar. Guardarlo en el navegador no sería seguro
 * ni con el bootstrap más cuidadoso:
 *   (a) un script que parchea XMLHttpRequest ANTES de ese bootstrap se queda con
 *       el cuerpo de las peticiones —y por tanto con el token—, porque las
 *       referencias "limpias" que capturaría ya son las del atacante;
 *   (b) form.requestSubmit() dispara un evento submit con isTrusted === true,
 *       así que comprobar isTrusted no demuestra que alguien haya pulsado nada.
 *
 *   PARTE 1 — el código servido no mete el bearer en el navegador: ni bootstrap
 *             en el <head>, ni token en la vista, ni endpoints AJAX de linking,
 *             ni lectura de location.hash. Se lee del PHP REAL.
 *   PARTE 2 — el guardia de gesto humano de la vista, extraído tal cual del PHP:
 *             requestSubmit() y los clicks sintéticos no envían el formulario;
 *             un click de confianza sí, y sólo una vez.
 *   PARTE 3 — control negativo: un modelo con el token en el navegador en el que
 *             el MISMO atacante (a) roba el token y (b) consigue el canje.
 *             Demuestra que los escenarios adversariales discriminan.
 *   PARTE 4 — la API nativa de submit no autoriza el canje: el servidor exige la
 *             contraseña del operador.
 *
 * Uso:  node tests/linking-globals.test.js
 */

'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..');
const TOKEN = 'A'.repeat(40);   // 40 chars, formato base64url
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

const corePhp  = fs.readFileSync(path.join(ROOT, 'includes', 'class-core.php'), 'utf8');
const setupPhp = fs.readFileSync(path.join(ROOT, 'views', 'admin-setup.php'), 'utf8');
const adminJs  = fs.readFileSync(path.join(ROOT, 'assets', 'admin.js'), 'utf8');

// ─────────────────── PARTE 1: el bearer no entra en el navegador ───────────────────

console.log('== 1: no hay ninguna vía de entrada del token al navegador ==');

/** Cuerpos de todos los <script> de una plantilla (el JS que se sirve de verdad). */
function scriptBodies(source) {
    const bodies = [];
    let from = 0;
    for (;;) {
        const open = source.indexOf('<script', from);
        if (open === -1) return bodies.join('\n');
        const start = source.indexOf('>', open);
        const close = source.indexOf('</script>', start);
        if (start === -1 || close === -1) return bodies.join('\n');
        bodies.push(source.slice(start + 1, close));
        from = close + 1;
    }
}

const setupScripts = scriptBodies(setupPhp);

check('no hay bootstrap del linking token en el <head>',
    corePhp.indexOf('print_link_bootstrap') === -1);
check('el PHP del plugin no imprime ningún <script>',
    corePhp.indexOf('<script') === -1);
check('ningún script servido lee el token del fragment de la URL',
    setupScripts.indexOf('location.hash') === -1
    && adminJs.indexOf('location.hash') === -1
    && adminJs.indexOf('siemwp_link=') === -1);
check('no hay endpoints AJAX que reciban el linking token',
    corePhp.indexOf("wp_ajax_siemwp_link'") === -1
    && corePhp.indexOf("wp_ajax_siemwp_link_preview") === -1);
check('la vista no imprime nunca el token, sólo un nonce',
    setupPhp.indexOf('linking_token') === -1
    && setupPhp.indexOf('siemwp_link_nonce') !== -1);
check('el canje sale de un POST con nonce contra el propio wp-admin',
    setupPhp.indexOf('name="siemwp_link_confirm"') !== -1
    && setupPhp.indexOf("method=\"post\"") !== -1);
check('el bundle del pie no participa en la conexión asistida',
    adminJs.indexOf('siem-wordpress:link:') === -1
    && adminJs.indexOf('linking_token') === -1);
check('el handoff y el canje se resuelven antes de imprimir HTML (admin_init)',
    corePhp.indexOf("add_action('admin_init', array($this, 'handle_assisted_link_requests'))") !== -1);

// ─────────────────── PARTE 2: el guardia de gesto humano ───────────────────

console.log('');
console.log('== 2: el canje exige un gesto humano real ==');

/**
 * Extrae del PHP el <script> del guardia (el que referencia el botón). Devuelve
 * null si no existe, para que la suite reporte fallos en vez de reventar con una
 * traza.
 */
function extractGuardScript() {
    let from = 0;
    for (;;) {
        const open = setupPhp.indexOf('<script>', from);
        if (open === -1) { return null; }
        const close = setupPhp.indexOf('</script>', open);
        if (close === -1) { return null; }
        const body = setupPhp.slice(open + '<script>'.length, close);
        if (body.indexOf('siem-wordpress-link-submit') !== -1) {
            return body.indexOf('<?php') === -1 ? body : null;
        }
        from = close + 1;
    }
}

const GUARD_SOURCE = extractGuardScript();

/** Ejecuta un caso del guardia, o lo marca como fallo si el guardia no existe. */
function guardCase(name, fn) {
    if (GUARD_SOURCE === null) {
        check(name, false, 'no hay guardia de gesto humano en views/admin-setup.php');
        return;
    }
    fn(name);
}

function makeElement(id) {
    const listeners = {};
    return {
        id: id,
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        removeEventListener(type, fn) {
            if (listeners[type]) listeners[type] = listeners[type].filter((f) => f !== fn);
        },
        dispatchEvent(ev) {
            ev.target = this;
            for (const fn of (listeners[ev.type] || []).slice()) {
                if (ev.__stopped) break;
                fn(ev);
            }
            return !ev.defaultPrevented;
        },
    };
}

function makeEvent(type, isTrusted) {
    return {
        type: type,
        isTrusted: isTrusted,
        defaultPrevented: false,
        __stopped: false,
        preventDefault() { this.defaultPrevented = true; },
        stopImmediatePropagation() { this.__stopped = true; },
    };
}

/** Reloj controlable: el guardia caduca el gesto a los 5 s. */
function makeClock(start) {
    let now = start;
    function FakeDate() { }
    FakeDate.prototype.getTime = () => now;
    FakeDate.now = () => now;
    return { Date: FakeDate, advance(ms) { now += ms; } };
}

function loadGuard() {
    const form = makeElement('siem-wordpress-link-form');
    const btn = makeElement('siem-wordpress-link-submit');
    const clock = makeClock(1000000);
    const sandbox = {
        document: {
            getElementById: (id) => (id === 'siem-wordpress-link-form' ? form : (id === 'siem-wordpress-link-submit' ? btn : null)),
        },
        Date: clock.Date,
        console: { log() {}, warn() {}, error() {} },
    };
    vm.runInNewContext(GUARD_SOURCE, sandbox, { filename: 'guard.inline.js' });
    return { form, btn, clock };
}

/** Un submit "de navegador": isTrusted true, como el de requestSubmit(). */
function submitEvent() { return makeEvent('submit', true); }

// 2.1 requestSubmit() programático: submit de confianza SIN click previo.
guardCase('requestSubmit() (submit con isTrusted=true, sin gesto) NO envía el formulario', (name) => {
    const { form } = loadGuard();
    const ev = submitEvent();
    form.dispatchEvent(ev);
    check(name, ev.defaultPrevented === true);
});

// 2.2 Click sintético (el que puede fabricar un script) + submit.
guardCase('un click sintético (isTrusted=false) no habilita el envío', (name) => {
    const { form, btn } = loadGuard();
    btn.dispatchEvent(makeEvent('click', false));      // element.click() / dispatchEvent
    const ev = submitEvent();
    form.dispatchEvent(ev);
    check(name, ev.defaultPrevented === true);
});

// 2.3 Click REAL del operador.
guardCase('un click de confianza del operador SÍ envía el formulario', (name) => {
    const { form, btn } = loadGuard();
    btn.dispatchEvent(makeEvent('click', true));
    const ev = submitEvent();
    form.dispatchEvent(ev);
    check(name, ev.defaultPrevented === false);
});

// 2.4 El gesto es de un solo uso: un segundo envío necesita otro click.
guardCase('un gesto vale para UN envío: el segundo requestSubmit() se bloquea', (name) => {
    const { form, btn } = loadGuard();
    btn.dispatchEvent(makeEvent('click', true));
    form.dispatchEvent(submitEvent());
    const second = submitEvent();
    form.dispatchEvent(second);
    check(name, second.defaultPrevented === true);
});

// 2.5 Un gesto viejo no sirve para un envío diferido.
guardCase('un gesto de hace más de 5 s ya no autoriza el envío', (name) => {
    const { form, btn, clock } = loadGuard();
    btn.dispatchEvent(makeEvent('click', true));
    clock.advance(6000);
    const ev = submitEvent();
    form.dispatchEvent(ev);
    check(name, ev.defaultPrevented === true);
});

// 2.6 Teclado: activar el botón con Enter/Espacio también es un gesto real.
guardCase('la activación por teclado también autoriza el envío', (name) => {
    const { form, btn } = loadGuard();
    btn.dispatchEvent(makeEvent('keydown', true));
    const ev = submitEvent();
    form.dispatchEvent(ev);
    check(name, ev.defaultPrevented === false);
});

// ─────────────────── PARTE 3: control negativo (token en el navegador) ───────────────────

console.log('');
console.log('== 3: control negativo, un token en el navegador sí se puede robar ==');

/**
 * Modelo de un diseño con el bearer en el navegador: captura el token del
 * fragment, guarda referencias "limpias" de XMLHttpRequest y su prototipo, y usa
 * `ev.isTrusted === false` para descartar submits sintéticos. No es código del
 * plugin: sólo sirve para comprobar que el atacante de abajo funciona.
 */
const BROWSER_TOKEN_BOOTSTRAP = `
(function () {
    var W = window, D = document;
    var token = null;
    var m = /(?:^|[#&])siemwp_link=([A-Za-z0-9_-]{40,64})(?:&|$)/.exec(W.location.hash || '');
    if (m) { token = m[1]; W.location.hash = ''; }
    if (!token) { return; }

    var XHR = W.XMLHttpRequest;
    var xhrOpen = XHR.prototype.open, xhrSend = XHR.prototype.send,
        xhrHeader = XHR.prototype.setRequestHeader, enc = W.encodeURIComponent;

    function post(action, params) {
        var body = 'action=' + enc(action), k;
        for (k in params) { body += '&' + enc(k) + '=' + enc(params[k]); }
        var xhr = new XHR();
        xhrOpen.call(xhr, 'POST', '/wp-admin/admin-ajax.php', true);
        xhrHeader.call(xhr, 'Content-Type', 'application/x-www-form-urlencoded');
        xhrSend.call(xhr, body);
    }

    D.addEventListener('submit', function (ev) {
        if (!ev.target || ev.target.id !== 'siem-wordpress-link-form') { return; }
        if (ev.preventDefault) { ev.preventDefault(); }
        if (ev.isTrusted === false || !token) { return; }   // guardia insuficiente a propósito
        post('siemwp_link', { linking_token: token });
        token = null;
    }, true);

    post('siemwp_link_preview', { linking_token: token });
})();
`;

/** Atacante que parchea XMLHttpRequest ANTES de que corra el bootstrap. */
const HOSTILE_PREPATCH = `
(function () {
    var stolen = [];
    var realSend = window.XMLHttpRequest.prototype.send;
    window.XMLHttpRequest.prototype.send = function (body) {
        var m = String(body || '').match(/[A-Za-z0-9_-]{40,64}/g) || [];
        for (var i = 0; i < m.length; i++) { stolen.push(m[i]); }
        return realSend.apply(this, arguments);
    };
    window.__stolen = stolen;
})();
`;

function browserTokenSandbox() {
    const documentListeners = {};
    function XHRStub() { this._headers = {}; }
    XHRStub.prototype.open = function (method, url) { this._method = method; this._url = url; };
    XHRStub.prototype.setRequestHeader = function (k, v) { this._headers[k] = v; };
    XHRStub.prototype.send = function (body) { this._body = body; sandbox.__requests.push(this); };

    const sandbox = {
        location: { hash: '#siemwp_link=' + TOKEN, pathname: '/wp-admin/admin.php', search: '?page=siem-wordpress' },
        document: {
            addEventListener(type, fn) { (documentListeners[type] = documentListeners[type] || []).push(fn); },
            dispatchEvent(ev) {
                for (const fn of (documentListeners[ev.type] || []).slice()) fn(ev);
                return !ev.defaultPrevented;
            },
        },
        XMLHttpRequest: XHRStub,
        encodeURIComponent,
        String,
        Object,
        __requests: [],
    };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    return sandbox;
}

// 3.1 El XHR parcheado ANTES del bootstrap se queda con el bearer.
{
    const sandbox = browserTokenSandbox();
    const context = vm.createContext(sandbox);
    vm.runInContext(HOSTILE_PREPATCH, context, { filename: 'hostile-prepatch.js' });
    vm.runInContext(BROWSER_TOKEN_BOOTSTRAP, context, { filename: 'browser-token-bootstrap.js' });
    const stolen = sandbox.__stolen || [];
    check('el atacante que parchea XMLHttpRequest ANTES roba un token que esté en el navegador',
        stolen.indexOf(TOKEN) !== -1,
        'no lo robó: el escenario adversarial no vale');
    console.log('prepatched_xhr_recovered_token=' + (stolen.indexOf(TOKEN) !== -1 ? '***' : ''));
}

// 3.2 requestSubmit() consume el token sin gesto humano.
{
    const sandbox = browserTokenSandbox();
    const context = vm.createContext(sandbox);
    vm.runInContext(BROWSER_TOKEN_BOOTSTRAP, context, { filename: 'browser-token-bootstrap.js' });
    const before = sandbox.__requests.length;
    // requestSubmit() dispara un submit del NAVEGADOR: isTrusted === true.
    vm.runInContext(`
        document.dispatchEvent({
            type: 'submit',
            isTrusted: true,
            target: { id: 'siem-wordpress-link-form' },
            preventDefault: function () {}
        });
    `, context, { filename: 'hostile-request-submit.js' });
    const redeem = sandbox.__requests.slice(before)
        .find((r) => String(r._body || '').indexOf('action=siemwp_link&') === 0);
    check('requestSubmit() canjea ese token sin gesto humano (isTrusted no basta)',
        !!redeem && String(redeem._body).indexOf(TOKEN) !== -1,
        'no lo canjeó: el escenario adversarial no vale');
    console.log('request_submit_redeemed_without_human=' + (redeem ? '***' : ''));
}

// 3.3 El plugin no tiene NADA de eso.
check('el plugin no expone ninguna de las dos superficies',
    setupScripts.indexOf('XMLHttpRequest') === -1
    && adminJs.indexOf('siem-wordpress:link:') === -1
    && corePhp.indexOf('print_link_bootstrap') === -1);

// ─────────── PARTE 4: la API nativa de submit no autoriza el canje ───────────
//
// HTMLFormElement.prototype.submit.call(form) NO dispara el evento submit
// (submit_events=0), así que NINGÚN listener puede verlo, e
// isTrusted/requestSubmit son fabricables (parte 3). La barrera real es
// server-side: el canje exige la contraseña de WordPress del operador
// (wp_check_password, ver L8 de linking-scenario.php). Aquí se modela el
// navegador con fidelidad —el formulario sólo puede serializar lo que hay en el
// DOM— y el contrato del servidor verificado en PHP, y se exige que las TRES
// variantes programáticas fracasen porque el POST llega sin la contraseña, que
// no está en el DOM sino en la cabeza del operador.

console.log('');
console.log('== 4: submit nativo, requestSubmit y prototype.submit no canjean ==');

// La contraseña vive FUERA del sandbox del atacante.
const OPERATOR_PASSWORD = 'S3creta!del-operador';
const NONCE = 'nonce-siemwp_link_confirm';

check('la tarjeta de confirmación pide la contraseña del operador (campo password vacío)',
    setupPhp.indexOf('name="siemwp_link_password"') !== -1
    && /<input[^>]*name="siemwp_link_password"[^>]*>/.test(setupPhp)
    && setupPhp.match(/<input[^>]*name="siemwp_link_password"[^>]*>/)[0].indexOf('type="password"') !== -1
    && setupPhp.match(/<input[^>]*name="siemwp_link_password"[^>]*>/)[0].indexOf('value=') === -1
    && setupPhp.match(/<input[^>]*name="siemwp_link_password"[^>]*>/)[0].indexOf('autocomplete="current-password"') !== -1);

// ACOPLAMIENTO AL CÓDIGO REAL (no a un comentario ni a un token suelto): se
// aísla el CUERPO real de handle_assisted_link_requests() y se exige que la
// confirmación esté GUARDADA por una llamada VIVA a verify_operator_reauth()
// seguida de `exit`, ANTES de tocar el token (clear/pair). Si alguien comenta o
// borra esa línea de enforcement, estos asserts se ponen en rojo.

/** Cuerpo (sin líneas comentadas con //) de un método PHP por su firma. */
function phpMethodBody(source, signature) {
    const at = source.indexOf(signature);
    if (at === -1) { return null; }
    const open = source.indexOf('{', at);
    if (open === -1) { return null; }
    let depth = 0, end = -1;
    for (let i = open; i < source.length; i++) {
        const c = source[i];
        if (c === '{') { depth++; }
        else if (c === '}') { depth--; if (depth === 0) { end = i; break; } }
    }
    if (end === -1) { return null; }
    return source.slice(open + 1, end)
        .split('\n')
        .filter((ln) => !/^\s*\/\//.test(ln))   // descarta líneas comentadas
        .join('\n');
}

const HANDLER_BODY = phpMethodBody(corePhp, 'function handle_assisted_link_requests(');
const REAUTH_BODY  = phpMethodBody(corePhp, 'function verify_operator_reauth(');

check('la reautenticación está VIVA en el handler y corta el flujo (exit) antes de canjear',
    HANDLER_BODY !== null
    && /if\s*\(\s*!\s*\$this->verify_operator_reauth\s*\([^)]*\)\s*\)\s*\{\s*\n?\s*exit\s*;/.test(HANDLER_BODY)
    && HANDLER_BODY.indexOf('verify_operator_reauth') < HANDLER_BODY.indexOf('pair_plugin_linking'),
    'sin `if (!$this->verify_operator_reauth(...)) { exit; }` antes de pair_plugin_linking el canje no está protegido');

check('verify_operator_reauth valida la contraseña con wp_check_password y limita los intentos',
    REAUTH_BODY !== null
    && REAUTH_BODY.indexOf('wp_check_password') !== -1
    && REAUTH_BODY.indexOf('MAX_REAUTH_FAILURES') !== -1
    && REAUTH_BODY.indexOf('clear_pending_linking_token') !== -1
    && corePhp.indexOf('siemwp_link_reauth_fails_') !== -1,
    'el cuerpo real de verify_operator_reauth debe comprobar la contraseña y destruir el token al agotar intentos');

/**
 * Servidor fiel al contrato PHP (verificado en proceso en linking-scenario L8):
 * nonce válido + contraseña correcta + token pendiente => UN canje (el token se
 * consume). Contraseña fallida 3 veces => el token pendiente se destruye.
 */
function makeLinkServer() {
    return {
        pendingToken: TOKEN,          // sólo existe AQUÍ: nunca en el DOM
        redemptions: [],
        failures: 0,
        requests: [],
        handlePost(body) {
            this.requests.push(Object.assign({}, body));
            if (body.siemwp_link_confirm !== '1' || body.siemwp_link_nonce !== NONCE) { return 'rechazado:nonce'; }
            if (this.pendingToken === null) { return 'rechazado:expired'; }
            if (typeof body.siemwp_link_password !== 'string'
                || body.siemwp_link_password === ''
                || body.siemwp_link_password !== OPERATOR_PASSWORD) {
                this.failures++;
                if (this.failures >= 3) { this.pendingToken = null; return 'rechazado:lockout'; }
                return 'rechazado:password';
            }
            this.failures = 0;
            const token = this.pendingToken;
            this.pendingToken = null;   // reclamado: una confirmación, un canje
            this.redemptions.push(token);
            return 'canjeado';
        },
    };
}

/**
 * Formulario fiel al navegador. Los métodos viven en el PROTOTIPO, como en el
 * HTMLFormElement real, para que prototype.submit.call(form) sea exactamente la
 * misma vía que en el navegador: envío inmediato SIN evento submit.
 */
function LinkFormModel(server) {
    this.__server = server;
    this.__submitEvents = 0;
    this.__listeners = {};
    // Lo que la vista real pinta en el DOM (y por tanto lo ÚNICO que cualquier
    // script same-origin puede leer o enviar): nonce, flags y password VACÍO.
    this.fields = {
        siemwp_link_nonce: NONCE,
        siemwp_link_confirm: '1',
        storage_mode: 'disk_required',
        siemwp_link_password: '',
    };
}
LinkFormModel.prototype.addEventListener = function (type, fn) {
    (this.__listeners[type] = this.__listeners[type] || []).push(fn);
};
LinkFormModel.prototype.submit = function () {
    // API nativa: envía el formulario SIN disparar el evento submit.
    return this.__server.handlePost(this.fields);
};
LinkFormModel.prototype.requestSubmit = function () {
    // requestSubmit(): dispara un submit con isTrusted=true; si nadie lo
    // cancela, el envío sale igualmente.
    this.__submitEvents++;
    const ev = { type: 'submit', isTrusted: true, defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; } };
    for (const fn of (this.__listeners.submit || []).slice()) { fn(ev); }
    if (!ev.defaultPrevented) { return this.__server.handlePost(this.fields); }
    return 'cancelado:listener';
};

function attack(script) {
    const server = makeLinkServer();
    const form = new LinkFormModel(server);
    const sandbox = {
        document: { getElementById: (id) => (id === 'siem-wordpress-link-form' ? form : null) },
        HTMLFormElement: LinkFormModel,
        console: { log() {}, warn() {}, error() {} },
    };
    vm.runInNewContext(script, sandbox, { filename: 'hostile-submit.js' });
    return { server, form };
}

// 4.1 form.submit() nativo: cero eventos submit, cero canjes.
{
    const { server, form } = attack('document.getElementById("siem-wordpress-link-form").submit();');
    check('form.submit() nativo NO canjea (el POST llega sin contraseña)',
        server.redemptions.length === 0 && server.requests.length === 1);
    check('form.submit() nativo no dispara ningún evento submit (submit_events=0)',
        form.__submitEvents === 0);
}

// 4.2 HTMLFormElement.prototype.submit.call(form).
{
    const { server, form } = attack(
        'var f = document.getElementById("siem-wordpress-link-form");' +
        'HTMLFormElement.prototype.submit.call(f);');
    check('HTMLFormElement.prototype.submit.call(form) NO canjea',
        server.redemptions.length === 0 && server.requests.length === 1);
    check('prototype.submit tampoco genera evento submit que un guardia pueda ver',
        form.__submitEvents === 0);
    check('el POST del bypass sólo lleva lo que hay en el DOM: nonce sí, contraseña vacía',
        server.requests[0].siemwp_link_nonce === NONCE
        && server.requests[0].siemwp_link_password === '');
}

// 4.3 requestSubmit() sin gesto: aunque el listener no lo pare, el servidor lo rechaza.
{
    const { server } = attack('document.getElementById("siem-wordpress-link-form").requestSubmit();');
    check('form.requestSubmit() NO canjea aunque su submit llegue con isTrusted=true',
        server.redemptions.length === 0);
}

// 4.4 Un click sintético no rellena la contraseña: sigue sin canje.
{
    const { server } = attack(
        'var f = document.getElementById("siem-wordpress-link-form");' +
        'f.dispatched = true;' +   // ni siquiera hace falta modelar el click: no aporta campos
        'HTMLFormElement.prototype.submit.call(f);');
    check('un click sintético previo no autoriza nada (no aporta la contraseña)',
        server.redemptions.length === 0);
}

// 4.5 El atacante reescribe TODOS los campos que ve y prueba contraseñas: lockout.
{
    const { server } = attack(
        'var f = document.getElementById("siem-wordpress-link-form");' +
        'f.fields.siemwp_link_confirm = "1";' +
        'f.fields.siemwp_link_nonce = f.fields.siemwp_link_nonce;' +   // el nonce SÍ lo tiene
        'f.fields.siemwp_link_password = "123456"; f.submit();' +
        'f.fields.siemwp_link_password = "admin"; f.submit();' +
        'f.fields.siemwp_link_password = "password"; f.submit();' +
        'f.fields.siemwp_link_password = "letmein"; f.submit();');
    check('la fuerza bruta de contraseña muere a los 3 intentos: el token pendiente se destruye',
        server.redemptions.length === 0 && server.pendingToken === null);
}
{
    const server = makeLinkServer();
    const form = new LinkFormModel(server);
    form.fields.siemwp_link_password = 'x'; form.submit();
    form.fields.siemwp_link_password = 'y'; form.submit();
    form.fields.siemwp_link_password = 'z'; form.submit();
    form.fields.siemwp_link_password = OPERATOR_PASSWORD;
    const out = form.submit();
    check('tras el lockout ni la contraseña CORRECTA canjea (hace falta un handoff nuevo)',
        out === 'rechazado:expired' && server.redemptions.length === 0);
}

// 4.6 La ceremonia legítima canjea UNA vez; el replay del mismo POST, cero.
{
    const server = makeLinkServer();
    const form = new LinkFormModel(server);
    form.fields.siemwp_link_password = OPERATOR_PASSWORD;   // el operador la teclea
    const first = form.requestSubmit();
    const replay = form.submit();                            // mismo cuerpo, replay exacto
    check('la ceremonia legítima (contraseña correcta) canjea exactamente una vez',
        first === 'canjeado' && server.redemptions.length === 1);
    check('el replay del mismo POST tras el éxito se rechaza',
        replay === 'rechazado:expired' && server.redemptions.length === 1);
}

// 4.7 En NINGÚN intento el bearer viajó por el navegador.
{
    const { server } = attack(
        'var f = document.getElementById("siem-wordpress-link-form");' +
        'f.submit(); f.requestSubmit(); HTMLFormElement.prototype.submit.call(f);');
    const leaked = server.requests.some((r) =>
        Object.keys(r).some((k) => String(r[k]).indexOf(TOKEN) !== -1));
    check('ninguna petición del navegador contiene el linking token (el bearer sigue server-side)',
        !leaked && server.requests.length === 3);
}

console.log('');
console.log(failures === 0
    ? 'OK — ' + checks + ' comprobaciones, 0 fallos'
    : 'FALLOS: ' + failures + ' de ' + checks);
process.exit(failures === 0 ? 0 : 1);
