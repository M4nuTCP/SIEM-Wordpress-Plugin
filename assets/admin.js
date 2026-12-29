// The assisted connection does not use this file: PHP keeps the linking token
// on the server and renders the confirmation card.
jQuery(document).ready(function($) {

    const tabPageMap = {
        dashboard: 'siem-wordpress',
        alerts: 'siem-wordpress-alerts',
        mitigation: 'siem-wordpress-mitigation',
        hardening: 'siem-wordpress-hardening',
        sync: 'siem-wordpress-sync',
        settings: 'siem-wordpress-settings'
    };

    const mitigationSectionAliasMap = {
        overview: 'mitigation-overview',
        synchronization: 'mitigation-overview',
        sync: 'mitigation-overview',
        blocked: 'mitigation-blocked',
        blockedips: 'mitigation-blocked',
        'blocked-ip': 'mitigation-blocked',
        'blocked-ips': 'mitigation-blocked',
        rules: 'mitigation-rules',
        mitigationrules: 'mitigation-rules',
        'mitigation-rules': 'mitigation-rules',
        whitelist: 'mitigation-whitelist'
    };

    const settingsVisualLanguageStorageKey = 'siemwp_settings_visual_language';
    const settingsVisualLanguageText = {
        en: {
            'settings.connection_title': 'Connection',
            'settings.connection_subtitle': 'SIEM connection details and quick actions.',
            'settings.connected_pill': 'Connected',
            'settings.status_label': 'Status',
            'settings.connected_to_siem': 'Connected to SIEM',
            'settings.site_id_label': 'Site ID',
            'settings.paired_since_label': 'Paired since',
            'settings.plugin_version_label': 'Plugin version',
            'settings.lang_en': 'English',
            'settings.lang_es': 'Spanish',
            'settings.connection_test_title': 'Connection test',
            'settings.connection_test_desc': 'Verify SIEM connectivity.',
            'settings.connection_test_button': 'Test Connection',
            'settings.disconnect_title': 'Disconnect',
            'settings.disconnect_desc': 'This removes the site from SIEM monitoring.',
            'settings.disconnect_button': 'Disconnect',
            'settings.language_title': 'Language',
            'settings.language_desc': 'Choose the display language of the plugin admin pages.',
            'settings.snapshot_last_sync': 'Last sync',
            'settings.snapshot_next_sync': 'Next sync'
        },
        es: {
            'settings.connection_title': 'Conexión',
            'settings.connection_subtitle': 'Detalles de la conexión con el SIEM y acciones rápidas.',
            'settings.connected_pill': 'Conectado',
            'settings.status_label': 'Estado',
            'settings.connected_to_siem': 'Conectado al SIEM',
            'settings.site_id_label': 'ID del sitio',
            'settings.paired_since_label': 'Vinculado desde',
            'settings.plugin_version_label': 'Versión del plugin',
            'settings.lang_en': 'Inglés',
            'settings.lang_es': 'Español',
            'settings.connection_test_title': 'Prueba de conexión',
            'settings.connection_test_desc': 'Verifica la conectividad con el SIEM.',
            'settings.connection_test_button': 'Probar conexión',
            'settings.disconnect_title': 'Desconectar',
            'settings.disconnect_desc': 'Quita el sitio de la supervisión del SIEM.',
            'settings.disconnect_button': 'Desconectar',
            'settings.language_title': 'Idioma',
            'settings.language_desc': 'Elige el idioma de visualización de las páginas del plugin.',
            'settings.snapshot_last_sync': 'Última sincronización',
            'settings.snapshot_next_sync': 'Próxima sincronización'
        }
    };

    const globalVisualTextEnToEs = {
        'SIEM WordPress': 'SIEM WordPress',
        'Dashboard': 'Panel',
        'Alerts': 'Alertas',
        'Mitigation': 'Mitigación',
        'Hardening': 'Endurecimiento',
        'Synchronization': 'Sincronización',
        'Settings': 'Configuración',
        'Security overview': 'Resumen de seguridad',
        'Alert volume and severity distribution across your SIEM WordPress site.': 'Volumen de alertas y distribución por severidad en tu sitio.',
        'Total Alerts': 'Alertas totales',
        'Last 24 Hours': 'Últimas 24 horas',
        'Critical': 'Crítica',
        'High': 'Alta',
        'Medium': 'Media',
        'Low': 'Baja',
        'Info': 'Info',
        'Historical trend': 'Tendencia histórica',
        'Recent activity': 'Actividad reciente',
        'Immediate attention': 'Atención inmediata',
        'Priority review': 'Revisión prioritaria',
        'Monitoring': 'Seguimiento',
        'Basic watch': 'Vigilancia básica',
        'Alert Delivery Status': 'Estado de entrega de alertas',
        'Monitor SIEM event delivery and act quickly on failures.': 'Supervisa el envío de eventos al SIEM y actúa rápido ante los fallos.',
        'Status': 'Estado',
        'Count': 'Cantidad',
        'Sent to SIEM': 'Enviado al SIEM',
        'Note:': 'Nota:',
        'View Alerts Tab': 'Ver la pestaña Alertas',
        'Alert Distribution (24h)': 'Distribución de alertas (24h)',
        'Understand how recent alerts are distributed by severity.': 'Analiza cómo se distribuyen las alertas recientes por severidad.',
        'Severity': 'Severidad',
        'System Status': 'Estado del sistema',
        'Review connectivity, synchronization, and active modules.': 'Revisa la conectividad, la sincronización y los módulos activos.',
        'Connected': 'Conectado',
        'Never synchronized': 'Nunca sincronizado',
        'Mark All as Viewed': 'Marcar todo como visto',
        'Clear All': 'Limpiar todo',
        'Retry All Failed': 'Reintentar todas las fallidas',
        'No security alerts detected yet.': 'Aún no se han detectado alertas de seguridad.',
        'View Details': 'Ver detalles',
        'Mark as Viewed': 'Marcar como visto',
        'Not Sent': 'No enviado',
        'Retry Send': 'Reintentar envío',
        'Retries:': 'Reintentos:',
        'Error:': 'Error:',
        'Overview': 'Resumen',
        'Blocked IPs': 'IPs bloqueadas',
        'Mitigation Rules': 'Reglas de mitigación',
        'Whitelist': 'Lista blanca',
        'Mitigation Status': 'Estado de mitigación',
        'Blocking Status:': 'Estado del bloqueo:',
        'Active and Operational': 'Activo y operativo',
        'Inactive': 'Inactivo',
        'Last Synchronization:': 'Última sincronización:',
        'Automatic Sync:': 'Sincronización automática:',
        'Source': 'Origen',
        'Description': 'Descripción',
        'Auto-blocked': 'Bloqueadas automáticamente',
        'Active Rules': 'Reglas activas',
        'Last sync': 'Última sincronización',
        'Synchronized': 'Sincronizada',
        'Synchronizing': 'Sincronizando',
        'Failed': 'Fallido',
        'Unknown': 'Desconocido',
        'Success': 'Éxito',
        'Manual IP Blocking': 'Bloqueo manual de IP',
        'IP Address': 'Dirección IP',
        'IP or CIDR range (e.g., 192.0.2.0/24)': 'IP o rango CIDR (ej. 192.0.2.0/24)',
        'CIDR blocks the entire network. Unblocking removes only the selected entry; overlapping blocks still apply.': 'Un rango CIDR bloquea toda la red. Al desbloquear se elimina solo la entrada seleccionada; los bloqueos superpuestos siguen vigentes.',
        'Reason for blocking': 'Motivo del bloqueo',
        'Block IP': 'Bloquear IP',
        'Currently Blocked IP Addresses': 'IPs bloqueadas actualmente',
        'No Blocked IPs': 'No hay IPs bloqueadas',
        'No IP addresses are currently blocked. IPs will appear here when they are blocked manually or by mitigation rules.': 'No hay direcciones IP bloqueadas actualmente. Las IPs aparecerán aquí cuando se bloqueen manualmente o por reglas de mitigación.',
        'Unblock Selected': 'Desbloquear seleccionadas',
        '0 IPs selected': '0 IPs seleccionadas',
        'Select multiple addresses to unblock them in a single action.': 'Selecciona varias direcciones para desbloquearlas en una sola acción.',
        'Reason': 'Motivo',
        'Blocked Since': 'Bloqueada desde',
        'Expires': 'Expira',
        'Permanent': 'Permanente',
        'Expired': 'Expirada',
        'Actions': 'Acciones',
        'Unblock': 'Desbloquear',
        'Auto': 'Auto',
        'Manual': 'Manual',
        'Sync': 'Sincronización',
        '15 Minutes': '15 minutos',
        '30 Minutes': '30 minutos',
        '1 Hour': '1 hora',
        '6 Hours': '6 horas',
        '24 Hours': '24 horas',
        '7 Days': '7 días',
        '30 Days': '30 días',
        'Automated Mitigation Rules': 'Reglas de mitigación automáticas',
        'These rules automatically block IP addresses when specific thresholds are exceeded. Rules are managed from the SIEM dashboard and synced to your site.': 'Estas reglas bloquean automáticamente direcciones IP cuando se superan umbrales específicos. Las reglas se gestionan desde el panel SIEM y se sincronizan con tu sitio.',
        'No mitigation rules configured yet.': 'Aún no hay reglas de mitigación configuradas.',
        'Rules are managed from the SIEM and appear here automatically. If this list stays empty, verify the SIEM connection and scheduled reconciliation.': 'Las reglas se gestionan desde el SIEM y aparecen aquí automáticamente. Si esta lista sigue vacía, verifica la conexión con el SIEM y la reconciliación programada.',
        'Alert Type': 'Tipo de alerta',
        'Min Severity': 'Severidad mínima',
        'Rule Description': 'Descripción de la regla',
        'Enabled': 'Habilitada',
        'Disabled': 'Deshabilitada',
        'alerts': 'alertas',
        'Automatically block IP after detecting': 'Bloquear la IP automáticamente tras detectar',
        'How it works:': 'Cómo funciona:',
        'IP Address Whitelist': 'Lista blanca de IPs',
        'Whitelist managed from SIEM': 'Lista blanca gestionada desde el SIEM',
        'For security reasons, allowed addresses are managed only from the SIEM. Add or remove trusted IPs there and changes will be applied here automatically.': 'Por seguridad, las direcciones permitidas se gestionan solo desde el SIEM. Añade o elimina IPs de confianza allí y los cambios se aplicarán aquí automáticamente.',
        'No Whitelisted IPs': 'No hay IPs en la lista blanca',
        'No IP addresses are currently whitelisted.': 'Ahora mismo no hay direcciones IP en la lista blanca.',
        'Manage trusted IPs from the SIEM and they will appear here automatically.': 'Gestiona las IPs de confianza desde el SIEM y aparecerán aquí automáticamente.',
        'Protection Level': 'Nivel de protección',
        'Whitelisted': 'En la lista blanca',
        'Auto-block Immune': 'Inmune al bloqueo automático',
        'Manual Block Protected': 'Protegida del bloqueo manual',
        'Always Allowed': 'Siempre permitida',
        'Enable the protections you need. Changes apply immediately.': 'Activa las protecciones que necesites. Los cambios se aplican inmediatamente.',
        'Login path': 'Ruta de acceso',
        'Save Changes': 'Guardar cambios',
        'Disable XML-RPC': 'Desactivar XML-RPC',
        'Rename Login URL': 'Cambiar la URL de acceso',
        'Hides wp-login.php behind a custom slug.': 'Oculta wp-login.php detrás de un slug personalizado.',
        'Login slug': 'Slug de acceso',
        'Set any slug you prefer for the new login URL.': 'Define el slug que prefieras para la nueva URL de acceso.',
        'Restrict REST API': 'Restringir la REST API',
        'Requires authentication for REST API.': 'Requiere autenticación para usar la REST API.',
        'Block User Enumeration': 'Bloquear la enumeración de usuarios',
        'Prevents author ID scraping.': 'Evita que se recopilen los ID de autor.',
        'Protect Common Paths': 'Proteger rutas comunes',
        'Blocks directory indexing access.': 'Bloquea el acceso al listado de directorios.',
        'Hide WordPress Version': 'Ocultar la versión de WordPress',
        'Hides WordPress version from public view.': 'Oculta la versión de WordPress al público.',
        'Hide Login User Enumeration': 'Ocultar la enumeración de usuarios en el acceso',
        'Prevents username discovery through login error messages.': 'Evita que se descubran usuarios a través de los mensajes de error del acceso.',
        'Login Attempt Limit': 'Límite de intentos de acceso',
        'Locks out repeated failures.': 'Bloquea tras fallos repetidos.',
        'Maximum attempts': 'Intentos máximos',
        'Lockout minutes': 'Minutos de bloqueo',
        'When the threshold is reached, the IP is blocked from login for the configured minutes.': 'Cuando se alcanza el umbral, la IP no puede iniciar sesión durante los minutos configurados.',
        'Inventory Synchronization': 'Sincronización de inventario',
        'Inventory is synchronized automatically after plugin, theme, or core changes and reconciled daily with the SIEM.': 'El inventario se sincroniza automáticamente tras los cambios de plugins, temas o núcleo y se reconcilia a diario con el SIEM.',
        'Next scheduled sync': 'Próxima sincronización programada',
        'Automatic frequency': 'Frecuencia automática',
        'Every 24 hours': 'Cada 24 horas',
        'Every 24 hours (automatic)': 'Cada 24 horas (automática)',
        'Daily reconciliation plus event-driven syncs': 'Reconciliación diaria más sincronizaciones por eventos',
        'Coverage Snapshot': 'Resumen de cobertura',
        'Tracked assets': 'Elementos supervisados',
        'Pending updates': 'Actualizaciones pendientes',
        'Admins tracked': 'Administradores supervisados',
        'Transport': 'Transporte',
        'Secure SIEM API': 'API SIEM segura',
        'Managed': 'Gestionado',
        'Delivery': 'Entrega',
        'SIEM API': 'API SIEM',
        'Current Inventory Snapshot': 'Resumen actual de inventario',
        'Latest synchronized components and update posture.': 'Componentes sincronizados más recientes y estado de actualización.',
        'Live data': 'Datos en vivo',
        'Total plugins': 'Total de plugins',
        'Active plugins': 'Plugins activos',
        'Users': 'Usuarios',
        'Component': 'Componente',
        'Version': 'Versión',
        'Update Status': 'Estado de actualización',
        'WordPress Core': 'Núcleo de WordPress',
        'Update available': 'Actualización disponible',
        'Up to date': 'Actualizado',
        'Informational': 'Informativo',
        'Plugins': 'Plugins',
        'All up to date': 'Todo actualizado',
        'Themes': 'Temas',
        'Active': 'Activo',
        'Manage these updates in the System tab of this site in your SIEM WordPress panel. Turning them off or excluding a component there does not turn off the updates you have enabled in WordPress.': 'Gestiona estas actualizaciones en la pestaña Sistema de este sitio en tu panel de SIEM WordPress. Desactivarlas o excluir un componente allí no desactiva las actualizaciones que hayas habilitado en WordPress.',
        'Administrators': 'Administradores',
        'Inventory only': 'Solo inventario',
        'Connect this site to your SIEM WordPress panel.': 'Conecta este sitio a tu panel de SIEM WordPress.',
        'SIEM WordPress Pairing': 'Vinculación con SIEM WordPress',
        'Connect to SIEM WordPress': 'Conectar con SIEM WordPress',
        'Site ID': 'Site ID',
        'Pairing Code': 'Código de vinculación',
        '8 character code': 'Código de 8 caracteres',
        'Whitelist IP': 'IP para la lista blanca',
        '(optional)': '(opcional)',
        'Where do I get these credentials?': '¿Dónde consigo estas credenciales?',
        'and create a new site': 'y crea un nuevo sitio',
        'Copy the Site ID and Pairing Code': 'Copia el Site ID y el código de vinculación',
        'Paste them here and click': 'Pégalos aquí y haz clic en',
        'Connect': 'Conectar',
        'Open your panel': 'Abrir tu panel',
        'Sign in to your SIEM WordPress panel': 'Inicia sesión en tu panel de SIEM WordPress',
        'Sites': 'Sitios',
        'Failed / Pending': 'Fallido / Pendiente',
        'Operational': 'Operativo',
        'Needs review': 'Requiere revisión',
        'SIEM Connection': 'Conexión con el SIEM',
        'Connected Since': 'Conectado desde',
        'Last Sync': 'Última sincronización',
        'Detection Modules': 'Módulos de detección',
        'The address of this WordPress site does not match the one registered in the panel. Compare it with the site in the panel and, if they differ, add the site again with this address.': 'La dirección de este WordPress no coincide con la registrada en el panel. Compárala con la de la web en el panel y, si son distintas, vuelve a añadir la web con esta dirección.',
        'Plugin disconnected.': 'Plugin desconectado.',
        'The credentials have been kept so that your SIEM WordPress panel can reconnect this site remotely with its "Reconnect" option. You can also pair it again manually below with a new Site ID and Pairing Code.': 'Las credenciales se han conservado para que tu panel de SIEM WordPress pueda reconectar este sitio de forma remota con su opción «Reconectar». También puedes volver a vincularlo manualmente abajo con un nuevo Site ID y código de vinculación.',
        'The domain limit configured in your Core has been reached. Deactivate a domain in the panel or ask your administrator.': 'Se ha alcanzado el límite de dominios configurado en tu Core. Desactiva un dominio en el panel o consulta con tu administrador.',
        'The Site ID or Pair Code is incorrect.': 'El Site ID o el código de vinculación son incorrectos.',
        'This site was removed from the SIEM dashboard. The plugin disconnected automatically. You can pair it again whenever you need.': 'Este sitio se eliminó del panel del SIEM. El plugin se desconectó automáticamente. Puedes volver a vincularlo cuando lo necesites.',
        'Connection successful!': '¡Conexión correcta!',
        'Inventory synchronized successfully': 'Inventario sincronizado correctamente',
        'Plugin successfully paired with SIEM WordPress Core': 'Plugin vinculado correctamente con SIEM WordPress Core',
        'Plugin successfully paired with SIEM WordPress Core. Public IP added to whitelist.': 'Plugin vinculado correctamente con SIEM WordPress Core. La IP pública se ha añadido a la lista blanca.',
        '. Public IP added to whitelist.': '. La IP pública se ha añadido a la lista blanca.',
        'Whitelisted IP addresses are protected from automatic blocking. These IPs are never blocked regardless of alert activity or mitigation rules.': 'Las IPs de la lista blanca están protegidas frente al bloqueo automático. Nunca se bloquean, sean cuales sean las alertas o las reglas de mitigación.',
        'Suppress alerts for whitelisted IPs': 'Suprimir las alertas de las IPs de la lista blanca',
        'When enabled, security events originating from whitelisted IPs do not create alerts.': 'Cuando está activado, los eventos de seguridad originados en IPs de la lista blanca no generan alertas.',
        'Nginx Configuration': 'Configuración Nginx',
        'Your SIEM WordPress panel requests to connect this site': 'Tu panel de SIEM WordPress solicita conectar este sitio',
        'Confirm below and this WordPress will be paired automatically — no Site ID or Pairing Code needed.': 'Confirma abajo y este WordPress se vinculará automáticamente, sin Site ID ni código de vinculación.',
        'Connect now': 'Conectar ahora',
        'Cancel': 'Cancelar',
        'or connect manually': 'o conecta manualmente',

        // Dashboard and Synchronization tabs
        'to retry. Background retry attempts occur every hour.': 'para reintentarlo. Los reintentos en segundo plano se ejecutan cada hora.',
        'Heartbeat / WP-Cron': 'Heartbeat / WP-Cron',
        'Setup guide': 'Guía de configuración',
        'WP-Cron healthy': 'WP-Cron correcto',
        'External cron confirmed': 'Cron externo confirmado',
        'External cron required': 'Se necesita un cron externo',
        'Heartbeat schedule missing': 'Falta la programación del heartbeat',
        'Traffic fallback covering monitoring': 'El tráfico del sitio mantiene la supervisión',
        'Traffic fallback active': 'Respaldo por tráfico activo',
        'No recent heartbeat success': 'Sin heartbeat correcto reciente',
        'Heartbeat delayed': 'Heartbeat con retraso',
        'critical': 'crítica',
        'high': 'alta',
        'medium': 'media',
        'low': 'baja',
        'info': 'informativa',
        'Automatic updates managed from the panel': 'Actualizaciones automáticas gestionadas desde el panel',
        'Updates of the other plugins and themes of this site that your SIEM WordPress panel applies. The WordPress preferences are independent.': 'Actualizaciones de los demás plugins y temas de este sitio que aplica tu panel de SIEM WordPress. Las preferencias de WordPress son independientes.',
        'Panel-managed updates are ON': 'Actualizaciones desde el panel ACTIVADAS',
        'Panel-managed updates are OFF': 'Actualizaciones desde el panel DESACTIVADAS',
        'Panel-managed plugin updates': 'Actualizaciones de plugins desde el panel',
        'Panel-managed theme updates': 'Actualizaciones de temas desde el panel',
        'The SIEM WordPress plugin itself never updates automatically: install each new version by hand.': 'El propio plugin SIEM WordPress nunca se actualiza automáticamente: instala a mano cada versión nueva.',
        'Download the latest release': 'Descargar la última versión',

        // Mitigation tab
        'Threshold': 'Umbral',
        'Block duration': 'Duración del bloqueo',
        'Invalid duration': 'Duración no válida',
        'or higher within': 'o superior en',
        'Mitigation rules are configured in your SIEM dashboard and automatically synced every 24 hours. When an IP address triggers a rule threshold, it\'s automatically blocked for the specified duration. Changes made in the SIEM are applied automatically, with daily reconciliation as a fallback.': 'Las reglas de mitigación se configuran en tu panel del SIEM y se sincronizan automáticamente cada 24 horas. Cuando una dirección IP alcanza el umbral de una regla, se bloquea automáticamente durante el tiempo indicado. Los cambios hechos en el SIEM se aplican automáticamente, con una reconciliación diaria como respaldo.',
        'Site exception': 'Excepción del sitio',
        'Inherited from organization': 'Heredada de la organización',
        'IP detection': 'Detección de la IP',
        'How this site identifies the real visitor IP. Managed from the SIEM WordPress panel; HTTPS detection is not affected.': 'Cómo identifica este sitio la IP real del visitante. Se gestiona desde el panel de SIEM WordPress; la detección de HTTPS no cambia.',
        'Mode:': 'Modo:',
        'Automatic': 'Automático',
        'Always Cloudflare': 'Siempre Cloudflare',
        'Off (Cloudflare headers ignored)': 'Desactivado (se ignoran las cabeceras de Cloudflare)',
        'Cloudflare detected:': 'Cloudflare detectado:',
        'Yes': 'Sí',
        'No': 'No',
        'Own proxies:': 'Proxies propios:',
        'IP the plugin sees for you:': 'IP que el plugin ve de ti:',

        // Hardening tab
        'Disables XML-RPC. Incompatible with Jetpack, ManageWP, MainWP and other services that rely on XML-RPC authentication.': 'Desactiva XML-RPC. No es compatible con Jetpack, ManageWP, MainWP y otros servicios que usan la autenticación de XML-RPC.',
        'Settings saved.': 'Ajustes guardados.',
        'You do not have permission to update these settings.': 'No tienes permiso para cambiar estos ajustes.',
        'Security check failed. Please try again.': 'La comprobación de seguridad ha fallado. Inténtalo de nuevo.',

        // Backend card
        'Backend': 'Backend',
        'Address of your SIEM WordPress Core. No remote call is made until a backend URL is configured.': 'Dirección de tu SIEM WordPress Core. No se hace ninguna llamada remota hasta que se configura la URL del backend.',
        'Backend settings saved.': 'Ajustes del backend guardados.',
        'Some values were not valid and were ignored (URL must be http(s); the key must be the base64 of a 32-byte Ed25519 public key).': 'Algunos valores no eran válidos y se han ignorado (la URL debe ser http(s); la clave debe ser el base64 de una clave pública Ed25519 de 32 bytes).',
        'Backend URL': 'URL del backend',
        'Set by the SIEMWP_BASE_URL constant in wp-config.php.': 'Definida por la constante SIEMWP_BASE_URL en wp-config.php.',
        'Set by the SIEMWP_ROTATION_PUBLIC_KEY constant in wp-config.php.': 'Definida por la constante SIEMWP_ROTATION_PUBLIC_KEY en wp-config.php.',
        'Rotation public key (Ed25519, base64)': 'Clave pública de rotación (Ed25519, base64)',
        'Empty: signed credential-rotation commands are disabled.': 'Vacía: las órdenes firmadas de rotación de credenciales están desactivadas.',
        'Signed credential-rotation commands are enabled.': 'Las órdenes firmadas de rotación de credenciales están activadas.',
        'Panel origin (assisted connection)': 'Origen del panel (conexión asistida)',
        'Only needed to accept the assisted-connection handoff from your panel. Empty rejects it.': 'Solo hace falta para aceptar la conexión asistida desde tu panel. Si está vacío, se rechaza.',
        'Save backend settings': 'Guardar ajustes del backend',

        // Setup page
        'Storage: disk access OK': 'Almacenamiento: acceso a disco correcto',
        'Storage check required before connecting': 'Hay que revisar el almacenamiento antes de conectar',
        'SIEM WordPress needs to persist firewall rules. The folder': 'SIEM WordPress necesita guardar las reglas del firewall. En la carpeta',
        'is not writable from PHP right now. Pick one option to continue:': 'PHP no puede escribir ahora mismo. Elige una opción para continuar:',
        'Storage mode': 'Modo de almacenamiento',
        'Give permissions to': 'Dar permisos a',
        '(recommended)': '(recomendado)',
        'Run this on your server (SSH):': 'Ejecuta esto en tu servidor (SSH):',
        'Or via cPanel/FTP: set the folder permissions to 755 (rwxr-xr-x). Then click "Re-check permissions" below.': 'O por cPanel/FTP: pon los permisos de la carpeta a 755 (rwxr-xr-x). Después pulsa «Volver a comprobar los permisos» abajo.',
        'Use database fallback': 'Usar la base de datos como respaldo',
        'The firewall keeps working — rules are stored in the WordPress database instead of on disk. Slightly slower for very large IP lists.': 'El firewall sigue funcionando: las reglas se guardan en la base de datos de WordPress en lugar de en el disco. Algo más lento con listas de IPs muy grandes.',
        'Re-check permissions': 'Volver a comprobar los permisos',
        'Checking…': 'Comprobando…',
        '✓ Permissions OK — reloading…': '✓ Permisos correctos, recargando…',
        '✗ Still not writable. Adjust permissions and try again.': '✗ Sigue sin permiso de escritura. Ajusta los permisos e inténtalo de nuevo.',
        '✗ Re-check failed. Try again.': '✗ La comprobación ha fallado. Inténtalo de nuevo.',
        'You can generate a new connection link from the panel, or pair manually below.': 'Puedes generar un nuevo enlace de conexión desde el panel o vincular manualmente abajo.',
        'Your WordPress password': 'Tu contraseña de WordPress',
        'Re-enter the password of your WordPress account to authorize this connection.': 'Vuelve a escribir la contraseña de tu cuenta de WordPress para autorizar esta conexión.',
        'Go to': 'Ve a',
        'Sign in to your SIEM WordPress panel at': 'Inicia sesión en tu panel de SIEM WordPress en',
        'e.g. 203.0.113.10': 'p. ej. 203.0.113.10',
        'e.g. 00000000-0000-4000-8000-000000000001': 'p. ej. 00000000-0000-4000-8000-000000000001',

        // Storage status page and notice
        'Storage status': 'Estado del almacenamiento',
        'Where SIEM WordPress is persisting firewall rules and pairing backup right now. Pairing credentials always stay in the database, regardless of the firewall storage mode.': 'Dónde guarda ahora SIEM WordPress las reglas del firewall y la copia de la vinculación. Las credenciales de vinculación están siempre en la base de datos, sea cual sea el modo de almacenamiento del firewall.',
        'Current state': 'Estado actual',
        'Mode': 'Modo',
        'Auto (legacy)': 'Automático (antiguo)',
        'Disk (preferred)': 'Disco (preferido)',
        'Database (fallback)': 'Base de datos (respaldo)',
        'Disk writable now?': '¿Se puede escribir en el disco?',
        'No — using DB fallback for new writes': 'No: los datos nuevos se guardan en la base de datos',
        'Stored data': 'Datos guardados',
        'No persisted data yet.': 'Aún no hay datos guardados.',
        'on disk': 'en el disco',
        'in database': 'en la base de datos',
        'not stored yet': 'sin guardar todavía',
        'Last successful disk recovery': 'Última recuperación correcta del disco',
        'Re-probe disk permissions': 'Volver a probar los permisos del disco',
        'Switch to disk mode': 'Cambiar al modo disco',
        'Switch to database fallback': 'Cambiar al respaldo en la base de datos',
        'Try migrating data back to disk now': 'Intentar devolver los datos al disco',
        'Tip: if you just changed permissions on the folder, click "Re-probe disk permissions". If the green light shows up, click "Try migrating data back to disk now" to move firewall rules from the database back to disk.': 'Consejo: si acabas de cambiar los permisos de la carpeta, pulsa «Volver a probar los permisos del disco». Si aparece la luz verde, pulsa «Intentar devolver los datos al disco» para pasar las reglas del firewall de la base de datos al disco.',
        'Permissions re-checked.': 'Permisos comprobados.',
        'Mode set to disk.': 'Modo cambiado a disco.',
        'Mode set to database fallback.': 'Modo cambiado a respaldo en la base de datos.',
        'Recovery attempt finished.': 'Intento de recuperación terminado.',
        'Network error': 'Error de red',
        'Action failed': 'La acción ha fallado',
        'Right now we cannot write to /wp-content/uploads/siem-wordpress-data, so the firewall is using the WordPress database as a fallback. Protection is active. For best performance, restore write permissions on that folder.': 'Ahora mismo no se puede escribir en /wp-content/uploads/siem-wordpress-data, así que el firewall usa la base de datos de WordPress como respaldo. La protección está activa. Para un mejor rendimiento, devuelve los permisos de escritura a esa carpeta.',
        'Choose how SIEM WordPress should store firewall data on this site (disk or database fallback) in the Storage page.': 'Elige en la página de almacenamiento cómo guarda SIEM WordPress los datos del firewall en este sitio (disco o base de datos).',
        'Open Storage status': 'Abrir el estado del almacenamiento',
        'View the fix guide': 'Ver la guía para solucionarlo',

        // Site-wide notices
        'Configure your backend URL: the plugin makes no remote calls until one is set (SIEMWP_BASE_URL in wp-config.php or SIEM WordPress > Settings).': 'Configura la URL de tu backend: el plugin no hace ninguna llamada remota hasta que la indiques (SIEMWP_BASE_URL en wp-config.php o SIEM WordPress > Configuración).',
        'Open settings': 'Abrir la configuración',
        'View WP-Cron setup guide': 'Ver la guía para configurar WP-Cron',
        'Scheduled heartbeats are configured.': 'Los heartbeats programados están configurados.',
        'WP-Cron is disabled in wp-config.php, but heartbeats are being confirmed on schedule.': 'WP-Cron está desactivado en wp-config.php, pero los heartbeats se confirman a tiempo.',
        'WP-Cron is disabled in wp-config.php. SIEM WordPress can use a throttled traffic fallback, but stable monitoring needs a server cron calling wp-cron.php.': 'WP-Cron está desactivado en wp-config.php. SIEM WordPress puede usar como respaldo el tráfico del sitio, pero una vigilancia estable necesita un cron del servidor que llame a wp-cron.php.',
        'The SIEM WordPress heartbeat event is not currently scheduled. The plugin will try to recreate it, but WP-Cron should be checked.': 'El heartbeat de SIEM WordPress no está programado ahora mismo. El plugin intentará volver a crearlo, pero conviene revisar WP-Cron.',
        'Heartbeats are currently confirmed via the site-traffic fallback. WP-Cron does not seem to run on its own; an external cron is still recommended.': 'Los heartbeats se confirman ahora gracias al tráfico del sitio. WP-Cron no parece ejecutarse por sí solo; se sigue recomendando un cron externo.',
        'A fallback heartbeat was dispatched from site traffic/admin activity. Configure WP-Cron or an external cron for stable monitoring.': 'Se ha enviado un heartbeat de respaldo con la actividad del sitio o de la administración. Configura WP-Cron o un cron externo para una vigilancia estable.',
        'SIEM WordPress has not confirmed a successful heartbeat recently. Check WP-Cron, outbound HTTPS, and hosting firewall rules.': 'SIEM WordPress no ha confirmado ningún heartbeat correcto recientemente. Revisa WP-Cron, las conexiones HTTPS de salida y las reglas del firewall del alojamiento.',
        'The last confirmed heartbeat is older than expected. This often means WP-Cron is not running regularly.': 'El último heartbeat confirmado es más antiguo de lo esperado. Suele significar que WP-Cron no se ejecuta con regularidad.',

        // Hardening notices
        'XML-RPC is already disabled by your server or another plugin. Enabling this toggle is redundant but harmless.': 'XML-RPC ya está desactivado por tu servidor o por otro plugin. Activar esta opción es redundante, pero no hace daño.',
        'WooCommerce checkout blocks detected. REST API routes for the Store API are whitelisted, but verify that checkout still works after enabling this feature.': 'Se han detectado los bloques de pago de WooCommerce. Las rutas REST de la Store API están permitidas, pero comprueba que el pago sigue funcionando después de activar esta función.',
        'Your theme includes author archive templates (author.php). SIEM WordPress will allow author pages automatically to avoid breaking theme functionality.': 'Tu tema incluye plantillas de archivo de autor (author.php). SIEM WordPress permitirá las páginas de autor automáticamente para no romper el tema.',
        'An SEO plugin with author sitemaps is active. Author archive pages will return 404 for unauthenticated users, which may affect SEO if author sitemaps link to them.': 'Hay un plugin de SEO activo con sitemaps de autores. Las páginas de autor devolverán 404 a los usuarios sin sesión, lo que puede afectar al SEO si los sitemaps enlazan a ellas.',
        'The .htaccess file is not writable. Server-level directory protection rules cannot be applied. PHP-level protection is still active.': 'No se puede escribir en el archivo .htaccess. Las reglas de protección de directorios del servidor no se pueden aplicar. La protección de PHP sigue activa.',
        'Client IP detection returned an empty result. Login attempt limiting may not work correctly on this hosting setup. Check your proxy or CDN configuration.': 'La detección de la IP del visitante no ha devuelto nada. El límite de intentos de acceso puede no funcionar bien en este alojamiento. Revisa la configuración de tu proxy o CDN.',
        'also limits login attempts. Having both active may cause excessive lockouts. Consider disabling one of them.': 'también limita los intentos de acceso. Tener los dos activos puede causar bloqueos excesivos. Valora desactivar uno de ellos.',
        'Protect Common Paths may be partial on this hosting because server-level rewrite rules are unavailable. Basic protection still applies where WordPress handles the request.': 'Proteger rutas comunes puede ser parcial en este alojamiento porque no hay reglas de reescritura en el servidor. La protección básica se aplica cuando WordPress atiende la petición.',
        'WPS Hide Login is active and already renames the login URL. Using both simultaneously will cause conflicts. Please deactivate one of them.': 'WPS Hide Login está activo y ya cambia la URL de acceso. Usar los dos a la vez causará conflictos. Desactiva uno de ellos.',
        'Cannot create the login entrypoint file. The WordPress root directory is not writable. Login URL rename cannot be enabled safely on this hosting.': 'No se puede crear el archivo de entrada del acceso. No se puede escribir en la raíz de WordPress. El cambio de la URL de acceso no se puede activar de forma segura en este alojamiento.',
        'The login URL slug cannot contain "..". Use only letters, numbers, hyphens, underscores, dots, tildes and "/" between segments.': 'El slug de la URL de acceso no puede contener «..». Usa solo letras, números, guiones, guiones bajos, puntos, virgulillas y «/» entre segmentos.',
        'SIEM WordPress could not create the custom login entrypoint. Please ensure the WordPress root is writable or enable permalinks.': 'SIEM WordPress no ha podido crear la entrada personalizada del acceso. Comprueba que se puede escribir en la raíz de WordPress o activa los enlaces permanentes.',
        'SIEM WordPress could not create the custom login entrypoint directory. Please ensure the WordPress root is writable.': 'SIEM WordPress no ha podido crear la carpeta de la entrada personalizada del acceso. Comprueba que se puede escribir en la raíz de WordPress.',
        'SIEM WordPress could not write the custom login entrypoint file. Please ensure the WordPress root is writable.': 'SIEM WordPress no ha podido escribir el archivo de la entrada personalizada del acceso. Comprueba que se puede escribir en la raíz de WordPress.',

        // Server messages
        'Pairing failed.': 'La vinculación ha fallado.',
        'Security check failed': 'La comprobación de seguridad ha fallado',
        'Permission check failed for /siem-wordpress-data. Re-check permissions or pick the database fallback.': 'No se puede escribir en /siem-wordpress-data. Vuelve a comprobar los permisos o elige el respaldo en la base de datos.',
        'Choose a storage option (disk or database fallback) before connecting.': 'Elige una opción de almacenamiento (disco o base de datos) antes de conectar.',
        'Disk is not writable; cannot switch to disk mode.': 'No se puede escribir en el disco; no es posible cambiar al modo disco.',
        'This connection link is not for this WordPress site. Verify the domain registered in the panel, or pair manually below.': 'Este enlace de conexión no es de este WordPress. Revisa el dominio registrado en el panel o vincula manualmente abajo.',
        'The connection link expired or was already used. Generate a new one from the panel or pair manually below.': 'El enlace de conexión ha caducado o ya se ha usado. Genera uno nuevo desde el panel o vincula manualmente abajo.',
        'This site was disconnected in the panel. Generate a new connection link from the panel to pair it again.': 'Este sitio se desconectó en el panel. Genera un nuevo enlace de conexión desde el panel para volver a vincularlo.',
        'The site associated with this connection link no longer exists. Generate a new one from the panel.': 'El sitio de este enlace de conexión ya no existe. Genera uno nuevo desde el panel.',
        'The pairing request was rejected. Update the plugin and try again, or pair manually below.': 'La solicitud de vinculación se ha rechazado. Actualiza el plugin e inténtalo de nuevo, o vincula manualmente abajo.',
        'The pairing service had a temporary problem. Please try again in a moment.': 'El servicio de vinculación ha tenido un problema temporal. Inténtalo de nuevo en un momento.',
        'The connection link is not valid: the request did not come from the SIEM WordPress panel. Generate a new one from the panel or pair manually below.': 'El enlace de conexión no es válido: la solicitud no venía del panel de SIEM WordPress. Genera uno nuevo desde el panel o vincula manualmente abajo.',
        'The connection link is not valid. Generate a new one from the panel or pair manually below.': 'El enlace de conexión no es válido. Genera uno nuevo desde el panel o vincula manualmente abajo.',
        'The connection request expired. Generate a new one from the panel or pair manually below.': 'La solicitud de conexión ha caducado. Genera una nueva desde el panel o vincula manualmente abajo.',
        'Too many failed confirmation attempts. The connection request was discarded — generate a new link from the panel.': 'Demasiados intentos de confirmación fallidos. La solicitud de conexión se ha descartado: genera un nuevo enlace desde el panel.',
        'Your WordPress password is required to confirm the connection.': 'Se necesita tu contraseña de WordPress para confirmar la conexión.',
        'The password does not match your WordPress account. The connection was not authorized.': 'La contraseña no es la de tu cuenta de WordPress. La conexión no se ha autorizado.',
        'SIEM WordPress backend URL is not configured.': 'La URL del backend de SIEM WordPress no está configurada.',
        'SIEM WordPress backend calls are paused (circuit breaker open).': 'Las llamadas al backend de SIEM WordPress están en pausa tras varios fallos seguidos.',
        'Site ID and Pair Code required': 'Faltan el Site ID y el código de vinculación',
        'Invalid public IP format': 'El formato de la IP pública no es válido',
        'Invalid Site ID format': 'El formato del Site ID no es válido',
        'Pair Code must be 8 characters': 'El código de vinculación debe tener 8 caracteres',
        'Pairing failed: unexpected redirect from the pairing endpoint.': 'Vinculación fallida: el servicio de vinculación ha respondido con una redirección inesperada.',
        'The connection could not be saved on this site (storage not writable). Fix storage permissions and try again.': 'La conexión no se ha podido guardar en este sitio (no se puede escribir en el almacenamiento). Corrige los permisos e inténtalo de nuevo.',
        'Storage helper unavailable': 'El almacenamiento no está disponible',
        'Invalid mode': 'Modo no válido',
        'Insufficient permissions': 'No tienes permisos suficientes',
        'Plugin disconnected from SIEM WordPress.': 'Plugin desconectado de SIEM WordPress.',
        'Missing configuration': 'Falta la configuración',
        'Timeout - will retry': 'Tiempo de espera agotado: se reintentará',
        'Authentication failed': 'La autenticación ha fallado',
        'Endpoint not found': 'No se ha encontrado el servicio',
        'IP blocked successfully': 'IP bloqueada correctamente',
        'IP unblocked successfully': 'IP desbloqueada correctamente',
        'No valid IP addresses provided': 'No se ha indicado ninguna dirección IP válida',
        'Unable to persist IP unblocks. Please retry.': 'No se han podido guardar los desbloqueos. Inténtalo de nuevo.',
        'Unable to apply IP unblocks. Please retry.': 'No se han podido aplicar los desbloqueos. Inténtalo de nuevo.',
        'Invalid block duration': 'La duración del bloqueo no es válida',
        'Block could not be persisted; retry to complete synchronization': 'El bloqueo no se ha podido guardar; inténtalo de nuevo para completar la sincronización',
        'Mitigation configuration synced successfully': 'Configuración de mitigación sincronizada correctamente',
        'Failed to sync mitigation configuration': 'No se ha podido sincronizar la configuración de mitigación',
        'Plugin disconnected on this site. We could not reach the SIEM WordPress panel, so it may take a few minutes to show there.': 'Plugin desconectado en esta web. No se ha podido contactar con el panel de SIEM WordPress, así que puede tardar unos minutos en verse allí.',
        'Alert not found': 'No se ha encontrado la alerta',
        'Alert already sent': 'La alerta ya se había enviado',
        'Failed to retry alerts': 'No se han podido reintentar las alertas',
        '1 IP address unblocked successfully.': '1 dirección IP desbloqueada correctamente.',
        'IP address required': 'Falta la dirección IP',
        'Valid IP address required': 'La dirección IP no es válida',
        'Cannot block localhost IP addresses': 'No se pueden bloquear direcciones IP de localhost',
        'Unable to apply IP unblock. Please retry.': 'No se ha podido desbloquear la IP. Inténtalo de nuevo.'
    };

    const visualMessageText = {
        en: {
            required_pairing: 'Site ID and Pair Code are required',
            invalid_site_id: 'Invalid Site ID format',
            invalid_pair_code: 'Pair code must be exactly 8 characters',
            invalid_public_ip: 'Please enter a valid public IP address (IPv4 or IPv6)',
            connecting: 'Connecting...',
            connection_failed: 'Connection failed',
            connect_plugin: 'Connect Plugin',
            manual_block: 'Manual block',
            enter_ip: 'Please enter an IP address',
            confirm_block: 'Are you sure you want to block {ip} for {duration}?',
            ip_blocked_success: 'IP blocked successfully',
            error_prefix: 'Error: ',
            one_ip_selected: '1 IP selected',
            many_ips_selected: '{count} IPs selected',
            confirm_bulk_unblock: 'Are you sure you want to unblock the selected {count} IP address(es)? They will regain access immediately.',
            unblocking: 'Unblocking...',
            unblocked_success: 'Unblocked {count} IPs successfully.',
            request_failed: 'Request failed. Please try again.',
            clear_alerts_confirm: 'Are you sure you want to clear all alerts?',
            testing: 'Testing...',
            unpair_confirm: 'Are you sure you want to disconnect from SIEM WordPress Core?',
            unpair_working: 'Disconnecting...',
            unpair_failed: 'Could not disconnect. Reload the page and try again.',
            unpair_local_only: 'Plugin disconnected on this site, but we could not reach the SIEM WordPress panel.',
            retrying: 'Retrying...',
            sent: 'Sent',
            failed: 'Failed',
            failed_to_send: 'Failed to send alert: {error}',
            retry_all_confirm: 'Retry sending all failed alerts to SIEM?',
            processing: 'Processing...',
            retry_all_failed: 'Retry All Failed',
            unblock_ip_confirm: 'Are you sure you want to unblock {ip}? This IP will be able to access the site immediately.',
            unblock_ip_success_notice: 'IP {ip} has been unblocked successfully.'
        },
        es: {
            required_pairing: 'El Site ID y el código de vinculación son obligatorios',
            invalid_site_id: 'El formato del Site ID no es válido',
            invalid_pair_code: 'El código de vinculación debe tener exactamente 8 caracteres',
            invalid_public_ip: 'Introduce una dirección IP pública válida (IPv4 o IPv6)',
            connecting: 'Conectando...',
            connection_failed: 'Fallo de conexión',
            connect_plugin: 'Conectar plugin',
            manual_block: 'Bloqueo manual',
            enter_ip: 'Introduce una dirección IP',
            confirm_block: '¿Seguro que quieres bloquear {ip}? Duración: {duration}.',
            ip_blocked_success: 'IP bloqueada correctamente',
            error_prefix: 'Error: ',
            one_ip_selected: '1 IP seleccionada',
            many_ips_selected: '{count} IPs seleccionadas',
            confirm_bulk_unblock: '¿Seguro que quieres desbloquear las {count} IPs seleccionadas? Recuperarán el acceso inmediatamente.',
            unblocking: 'Desbloqueando...',
            unblocked_success: 'Se desbloquearon {count} IPs correctamente.',
            request_failed: 'La solicitud ha fallado. Inténtalo de nuevo.',
            clear_alerts_confirm: '¿Seguro que quieres eliminar todas las alertas?',
            testing: 'Probando...',
            unpair_confirm: '¿Seguro que quieres desconectar de SIEM WordPress Core?',
            unpair_working: 'Desconectando...',
            unpair_failed: 'No se pudo desconectar. Recarga la página e inténtalo de nuevo.',
            unpair_local_only: 'El plugin se ha desconectado en esta web, pero no hemos podido contactar con el panel de SIEM WordPress.',
            retrying: 'Reintentando...',
            sent: 'Enviado',
            failed: 'Fallido',
            failed_to_send: 'No se pudo enviar la alerta: {error}',
            retry_all_confirm: '¿Reintentar el envío de todas las alertas fallidas al SIEM?',
            processing: 'Procesando...',
            retry_all_failed: 'Reintentar todas las fallidas',
            unblock_ip_confirm: '¿Seguro que quieres desbloquear {ip}? Esta IP podrá acceder al sitio inmediatamente.',
            unblock_ip_success_notice: 'La IP {ip} se ha desbloqueado correctamente.'
        }
    };

    // Texts with variable parts, applied when the dictionary has no exact entry.
    const visualTextPatterns = {
        es: [
            [/^Retry All Failed \((\d+)\)$/i, 'Reintentar todas las fallidas ($1)'],
            [/^(\d+) updates available$/i, '$1 actualizaciones disponibles'],
            [/^(\d+) users$/i, '$1 usuarios'],
            [/^(\d+) alerts$/i, '$1 alertas'],
            [/^(\d+(?:[.,]\d+)?)%\s+delivered$/i, '$1% entregado'],
            [/^(\d+)\s+alerts failed to send\.$/i, '$1 alertas no se han podido enviar.'],
            [/^(\d+) alerts sent successfully, (\d+) failed$/i, '$1 alertas enviadas correctamente, $2 fallidas'],
            [/^(\d+) IP addresses unblocked successfully\.$/i, '$1 direcciones IP desbloqueadas correctamente.'],
            [/^(\d+)\s+Active$/i, '$1 activos'],
            [/^(\d+)\s*\/\s*(\d+) active$/i, '$1 / $2 activos'],
            [/^\/ (\d+) active$/i, '/ $1 activos'],
            [/^(\d+) installed$/i, '$1 instalados'],
            [/^(\d+)\/(\d+) enabled$/i, '$1/$2 activadas'],
            [/^(.+) alerts of severity$/i, 'alertas de $1 de severidad'],
            [/^(\d+)% of (\S+) sampled requests in the last 24 hours$/i, '$1% de $2 peticiones observadas en las últimas 24 horas'],
            [/^“(.*)” requests to connect this site \((.*)\)$/, '«$1» solicita conectar este sitio ($2)'],
            [/^(.+) already handles login attempt limiting\. SIEM WordPress will automatically yield to avoid double lockouts\.$/, '$1 ya limita los intentos de acceso. SIEM WordPress se aparta automáticamente para evitar bloqueos dobles.'],
            [/^also uses a firewall via \.htaccess \(auto_prepend_file\)\. Apache only supports one at a time\. The SIEM WordPress firewall may override the (.+) WAF\. Consider using only one firewall plugin\.$/, 'también usa un firewall mediante .htaccess (auto_prepend_file). Apache solo admite uno a la vez. El firewall de SIEM WordPress puede sustituir al WAF de $1. Valora usar un solo plugin de firewall.'],
            [/^The slug "(.+)" is reserved by WordPress and cannot be used as a login URL\.$/, 'El slug «$1» está reservado por WordPress y no se puede usar como URL de acceso.'],
            [/^The slug "(.+)" is already used by an existing page or post\. Please choose a different login URL slug\.$/, 'El slug «$1» ya lo usa una página o entrada. Elige otro slug para la URL de acceso.'],
            [/^Rename Login URL is running in compatibility mode\. The custom slug may not be reachable on this hosting\. Use (\S+) to access the login screen\.$/, 'El cambio de la URL de acceso funciona en modo de compatibilidad. Puede que el slug personalizado no responda en este alojamiento. Usa $1 para entrar.'],
            [/^The login entrypoint already exists at (.+) and was not created by SIEM WordPress\.$/, 'La entrada del acceso ya existe en $1 y no la ha creado SIEM WordPress.'],
            [/^Sent at:\s*(.+)$/i, 'Enviado el: $1'],
            [/^Connection failed:\s*(.+)$/i, 'Fallo de conexión: $1'],
            [/^Synchronization failed:\s*(.+)$/i, 'Sincronización fallida: $1'],
            [/^Pairing failed:\s*(.+)$/i, 'Vinculación fallida: $1'],
            [/^In (.+)$/i, 'En $1'],
            [/^(.+) ago$/i, 'Hace $1'],
            [/\(([^()]+) ago\)/i, '(hace $1)'],
            [/\(in ([^)]+)\)/i, '(en $1)'],
            [/^Never$/i, 'Nunca'],
            [/^Not scheduled$/i, 'No programada'],
            [/\bmins?\b/gi, 'min'],
            [/\bseconds\b/gi, 'segundos'],
            [/\bsecond\b/gi, 'segundo'],
            [/\bminutes\b/gi, 'minutos'],
            [/\bminute\b/gi, 'minuto'],
            [/\bhours\b/gi, 'horas'],
            [/\bhour\b/gi, 'hora'],
            [/\bdays\b/gi, 'días'],
            [/\bday\b/gi, 'día'],
            [/\bweeks\b/gi, 'semanas'],
            [/\bweek\b/gi, 'semana'],
            [/\bmonths\b/gi, 'meses'],
            [/\bmonth\b/gi, 'mes'],
            [/\byears\b/gi, 'años'],
            [/\byear\b/gi, 'año']
        ],
        // Dates come from WordPress in the language of the site.
        en: [
            [/^Hace (.+)$/i, '$1 ago'],
            [/\bsegundos\b/gi, 'seconds'],
            [/\bsegundo\b/gi, 'second'],
            [/\bminutos\b/gi, 'minutes'],
            [/\bminuto\b/gi, 'minute'],
            [/\bhoras\b/gi, 'hours'],
            [/\bhora\b/gi, 'hour'],
            [/\bdías\b/gi, 'days'],
            [/\bdía\b/gi, 'day'],
            [/\bsemanas\b/gi, 'weeks'],
            [/\bsemana\b/gi, 'week'],
            [/\bmeses\b/gi, 'months'],
            [/\bmes\b/gi, 'month'],
            [/\baños\b/gi, 'years'],
            [/\baño\b/gi, 'year']
        ]
    };

    const globalVisualTextEsToEn = Object.keys(globalVisualTextEnToEs).reduce(function(acc, enText) {
        const esText = globalVisualTextEnToEs[enText];
        if (typeof esText === 'string' && esText.length > 0) {
            acc[esText] = enText;
        }
        return acc;
    }, {});

    let currentVisualLanguage = 'en';
    const textNodeSourceCache = new WeakMap();
    const attributeSourceCache = new WeakMap();
    let visualLanguageObserver = null;

    function normalizeSectionKey(rawValue) {
        if (!rawValue) {
            return '';
        }

        return String(rawValue)
            .trim()
            .toLowerCase()
            .replace(/^mitigation[-_\s]?/, '')
            .replace(/[_\s]+/g, '-');
    }

    function sectionTabToParam(sectionTab) {
        return String(sectionTab || 'mitigation-overview').replace(/^mitigation-/, '');
    }

    function resolveMitigationSection(sectionValue) {
        if (!sectionValue) {
            return '';
        }

        const rawSection = String(sectionValue).trim().toLowerCase();

        if ($('.siem-wordpress-mitigation-tab[data-tab="' + rawSection + '"]').length) {
            return rawSection;
        }

        const normalized = normalizeSectionKey(sectionValue);
        const aliasedSection = mitigationSectionAliasMap[normalized];

        if (aliasedSection && $('.siem-wordpress-mitigation-tab[data-tab="' + aliasedSection + '"]').length) {
            return aliasedSection;
        }

        const prefixedSection = 'mitigation-' + normalized;
        if ($('.siem-wordpress-mitigation-tab[data-tab="' + prefixedSection + '"]').length) {
            return prefixedSection;
        }

        return '';
    }

    function getActiveMitigationSection() {
        const activeSection = $('.siem-wordpress-mitigation-tab.active').attr('data-tab');
        return resolveMitigationSection(activeSection) || 'mitigation-overview';
    }

    function setActiveMitigationSection(sectionValue, updateUrl = true) {
        const targetSection = resolveMitigationSection(sectionValue) || 'mitigation-overview';
        const $sectionButton = $('.siem-wordpress-mitigation-tab[data-tab="' + targetSection + '"]');
        const $sectionContent = $('#mitigation-tab-' + targetSection);

        if (!$sectionButton.length || !$sectionContent.length) {
            return;
        }

        $('.siem-wordpress-mitigation-tab').removeClass('active');
        $sectionButton.addClass('active');

        $('.siem-wordpress-mitigation-content').hide().removeClass('active');
        $sectionContent.fadeIn(200).addClass('active');

        if (!updateUrl) {
            return;
        }

        try {
            const url = new URL(window.location.href);
            url.searchParams.set('page', tabPageMap.mitigation);
            url.searchParams.set('tab', 'mitigation');
            url.searchParams.set('section', sectionTabToParam(targetSection));
            window.history.replaceState({}, '', url.toString());
        } catch (error) {
            // Silent fail - do not block tab switching if URL manipulation fails
        }
    }

    function syncMitigationSectionWithUrl() {
        try {
            const url = new URL(window.location.href);
            const sectionFromUrl = url.searchParams.get('section');

            if (!sectionFromUrl) {
                return false;
            }

            const tabFromUrl = url.searchParams.get('tab');
            const pageFromUrl = url.searchParams.get('page');
            const activeTopTab = $('.siem-wordpress-tab.active').attr('data-tab');
            const isMitigationContext = activeTopTab === 'mitigation' || tabFromUrl === 'mitigation' || pageFromUrl === tabPageMap.mitigation;

            if (!isMitigationContext) {
                return false;
            }

            setActiveMitigationSection(sectionFromUrl, false);
            return true;
        } catch (error) {
            // Ignore URL parsing issues and rely on rendered active section
        }

        return false;
    }

    function setActiveTab(targetTab, updateUrl = true) {
        if (!targetTab) {
            return;
        }

        const $tabButton = $('.siem-wordpress-tab[data-tab="' + targetTab + '"]');
        const $tabContent = $('#tab-' + targetTab);

        if (!$tabButton.length || !$tabContent.length) {
            return;
        }

        $('.siem-wordpress-tab').removeClass('active');
        $('.siem-wordpress-tab-content').removeClass('active').attr('hidden', true);

        $tabButton.addClass('active');
        $tabContent.addClass('active').removeAttr('hidden');

        if (!updateUrl) {
            return;
        }

        try {
            const url = new URL(window.location.href);

            if (tabPageMap[targetTab]) {
                url.searchParams.set('page', tabPageMap[targetTab]);
            }

            url.searchParams.set('tab', targetTab);

            if (targetTab === 'mitigation') {
                url.searchParams.set('section', sectionTabToParam(getActiveMitigationSection()));
            } else {
                url.searchParams.delete('section');
            }

            window.history.replaceState({}, '', url.toString());
        } catch (error) {
            // Silent fail - do not block tab switching if URL manipulation fails
        }
    }

    $('.siem-wordpress-tab').on('click', function(e) {
        e.preventDefault();

        const tab = $(this).attr('data-tab');
        setActiveTab(tab, true);
    });

    function syncTabWithUrl() {
        try {
            const url = new URL(window.location.href);
            const tabFromUrl = url.searchParams.get('tab');
            const pageFromUrl = url.searchParams.get('page');

            if (tabFromUrl) {
                setActiveTab(tabFromUrl, false);
                return true;
            } else if (pageFromUrl) {
                const derivedTab = Object.entries(tabPageMap).find(([, page]) => page === pageFromUrl);

                if (derivedTab && derivedTab[0]) {
                    setActiveTab(derivedTab[0], false);
                    return true;
                }
            }
        } catch (error) {
            // Ignore URL parsing issues and rely on server-rendered active tab
        }

        return false;
    }

    const syncedFromUrl = syncTabWithUrl();

    if (!syncedFromUrl) {
        const initialActiveTab = $('.siem-wordpress-tab.active').data('tab') || 'dashboard';
        setActiveTab(initialActiveTab, false);
    }

    const syncedMitigationSection = syncMitigationSectionWithUrl();
    if (!syncedMitigationSection && ($('.siem-wordpress-tab.active').data('tab') === 'mitigation' || $('.siem-wordpress-mitigation-tab').length)) {
        setActiveMitigationSection(getActiveMitigationSection(), false);
    }

    function normalizeSettingsVisualLanguage(language) {
        const raw = String(language || '').trim().toLowerCase();
        return settingsVisualLanguageText[raw] ? raw : 'en';
    }

    function formatVisualMessage(template, replacements) {
        const safeTemplate = String(template || '');
        const vars = replacements || {};

        return safeTemplate.replace(/\{([a-z0-9_]+)\}/gi, function(match, key) {
            return Object.prototype.hasOwnProperty.call(vars, key) ? String(vars[key]) : match;
        });
    }

    function getVisualMessage(key, replacements) {
        const safeKey = String(key || '');
        const catalog = visualMessageText[currentVisualLanguage] || visualMessageText.en;
        const fallbackCatalog = visualMessageText.en || {};
        const template = Object.prototype.hasOwnProperty.call(catalog, safeKey)
            ? catalog[safeKey]
            : fallbackCatalog[safeKey] || safeKey;

        return formatVisualMessage(template, replacements);
    }

    function translateSettingKeys(language) {
        const $settingsTab = $('#tab-settings');
        if (!$settingsTab.length) {
            return;
        }

        const selectedLanguage = normalizeSettingsVisualLanguage(language);
        const languageText = settingsVisualLanguageText[selectedLanguage];

        $settingsTab.find('[data-siem-wordpress-i18n]').each(function() {
            const key = $(this).attr('data-siem-wordpress-i18n');
            if (key && Object.prototype.hasOwnProperty.call(languageText, key)) {
                $(this).text(languageText[key]);
            }
        });

        $settingsTab.attr('data-siem-wordpress-language', selectedLanguage);
        $('#siem-wordpress-language-current').text(selectedLanguage === 'es' ? languageText['settings.lang_es'] : languageText['settings.lang_en']);

        $settingsTab.find('.siem-wordpress-language-option')
            .removeClass('is-active')
            .attr('aria-pressed', 'false');

        $settingsTab.find('.siem-wordpress-language-option[data-siem-wordpress-lang="' + selectedLanguage + '"]')
            .addClass('is-active')
            .attr('aria-pressed', 'true');
    }

    function translateTextValue(rawValue, targetLanguage) {
        const sourceText = String(rawValue || '');
        const trimmed = sourceText.trim();

        if (!trimmed) {
            return sourceText;
        }

        // Templates wrap long texts over several lines; the dictionaries do not.
        const normalized = trimmed.replace(/\s+/g, ' ');
        const dictionary = targetLanguage === 'es' ? globalVisualTextEnToEs : globalVisualTextEsToEn;
        let translated = Object.prototype.hasOwnProperty.call(dictionary, normalized) ? dictionary[normalized] : normalized;

        if (translated === normalized) {
            visualTextPatterns[targetLanguage === 'es' ? 'es' : 'en'].forEach(function(rule) {
                translated = translated.replace(rule[0], rule[1]);
            });
        }

        if (translated === normalized) {
            return sourceText;
        }

        const leading = sourceText.match(/^\s*/);
        const trailing = sourceText.match(/\s*$/);
        return (leading ? leading[0] : '') + translated + (trailing ? trailing[0] : '');
    }

    function localizeVisualText(value) {
        if (typeof value !== 'string') {
            return value;
        }

        return translateTextValue(value, currentVisualLanguage);
    }

    function getAttributeSourceValue(element, attribute, currentValue) {
        const sourceMap = attributeSourceCache.get(element) || {};
        if (!Object.prototype.hasOwnProperty.call(sourceMap, attribute)) {
            sourceMap[attribute] = String(currentValue || '');
            attributeSourceCache.set(element, sourceMap);
        }
        return sourceMap[attribute];
    }

    function translateTextNodesInElement(element, targetLanguage) {
        if (!element) {
            return;
        }

        const blockedTags = { SCRIPT: true, STYLE: true, PRE: true, CODE: true, TEXTAREA: true };
        if (typeof NodeFilter === 'undefined' || blockedTags[element.tagName]) {
            return;
        }

        const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT, null);
        const nodes = [];
        let node = walker.nextNode();

        while (node) {
            nodes.push(node);
            node = walker.nextNode();
        }

        nodes.forEach(function(textNode) {
            const parent = textNode.parentElement;
            if (!parent || blockedTags[parent.tagName]) {
                return;
            }

            if (!textNodeSourceCache.has(textNode)) {
                textNodeSourceCache.set(textNode, textNode.nodeValue);
            }

            const sourceValue = textNodeSourceCache.get(textNode);
            const translatedValue = translateTextValue(sourceValue, targetLanguage);
            if (translatedValue !== textNode.nodeValue) {
                textNode.nodeValue = translatedValue;
            }
        });

        ['placeholder', 'title', 'aria-label', 'value'].forEach(function(attribute) {
            element.querySelectorAll('[' + attribute + ']').forEach(function(target) {
                const currentValue = target.getAttribute(attribute);
                if (!currentValue) {
                    return;
                }

                if (attribute === 'value') {
                    const targetTag = (target.tagName || '').toUpperCase();
                    const inputType = String(target.getAttribute('type') || '').toLowerCase();
                    const isButtonValue = targetTag === 'INPUT' && (inputType === 'button' || inputType === 'submit' || inputType === 'reset');
                    if (!isButtonValue) {
                        return;
                    }
                }

                const sourceValue = getAttributeSourceValue(target, attribute, currentValue);
                const translatedValue = translateTextValue(sourceValue, targetLanguage).trim();
                if (translatedValue && translatedValue !== target.getAttribute(attribute)) {
                    target.setAttribute(attribute, translatedValue);
                }
            });
        });
    }

    function translateAddedNode(node, targetLanguage) {
        if (!node) {
            return;
        }

        if (node.nodeType === 1) {
            translateTextNodesInElement(node, targetLanguage);
        } else if (node.nodeType === 3 && node.parentElement) {
            translateTextNodesInElement(node.parentElement, targetLanguage);
        }
    }

    function ensureVisualLanguageObserver() {
        if (visualLanguageObserver || typeof MutationObserver === 'undefined' || !document.body) {
            return;
        }

        visualLanguageObserver = new MutationObserver(function(mutations) {
            mutations.forEach(function(mutation) {
                if (!mutation.addedNodes || mutation.addedNodes.length === 0) {
                    return;
                }

                mutation.addedNodes.forEach(function(addedNode) {
                    translateAddedNode(addedNode, currentVisualLanguage);
                });
            });
        });

        visualLanguageObserver.observe(document.body, { childList: true, subtree: true });
    }

    function applyGlobalVisualLanguage(language) {
        const selectedLanguage = normalizeSettingsVisualLanguage(language);
        currentVisualLanguage = selectedLanguage;
        document.documentElement.setAttribute('data-siem-wordpress-language', selectedLanguage);

        const roots = document.querySelectorAll('.siem-wordpress-tabs, .siem-wordpress-tab-content, .siem-wordpress-mitigation-wrap, .siem-wordpress-setup-wrap, .siem-wordpress-visual-text, .settings-error');
        roots.forEach(function(root) {
            translateTextNodesInElement(root, selectedLanguage);
        });

        translateSettingKeys(selectedLanguage);

        // Reflect the active language on the Settings tab buttons.
        document.querySelectorAll('.siem-wordpress-language-option').forEach(function(btn) {
            const isActive = btn.getAttribute('data-siem-wordpress-lang') === selectedLanguage;
            btn.classList.toggle('is-active', isActive);
            btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
        });
    }

    function initializeVisualLanguage() {
        let initialLanguage = 'en';
        try {
            initialLanguage = normalizeSettingsVisualLanguage(window.localStorage.getItem(settingsVisualLanguageStorageKey));
        } catch (error) {
            initialLanguage = 'en';
        }

        applyGlobalVisualLanguage(initialLanguage);
        ensureVisualLanguageObserver();

        $(document).on('click', '#tab-settings .siem-wordpress-language-option', function(e) {
            e.preventDefault();
            const selectedLanguage = normalizeSettingsVisualLanguage($(this).attr('data-siem-wordpress-lang'));
            applyGlobalVisualLanguage(selectedLanguage);

            try {
                window.localStorage.setItem(settingsVisualLanguageStorageKey, selectedLanguage);
            } catch (error) {
                // Ignore storage errors in private mode or restricted environments
            }
        });
    }

    window.siemwpTranslateMessage = getVisualMessage;
    // The global functions at the end of this file run outside this closure.
    window.siemwpLocalizeVisualText = localizeVisualText;
    window.siemwpApplyVisualLanguage = applyGlobalVisualLanguage;
    window.siemwpGetVisualLanguage = function() {
        return currentVisualLanguage;
    };

    initializeVisualLanguage();
    
    $('#siem-wordpress-form').on('submit', function(e) {
        e.preventDefault();
        
        const $btn = $(this).find('button[type="submit"]');
        const siteId = $(this).find('input[name="site_id"]').val().trim();
        const pairCode = $(this).find('input[name="pair_code"]').val().trim();
        const publicIpWhitelist = $(this).find('input[name="public_ip_whitelist"]').val().trim();
        const nonceField = $(this).find('input[name="nonce"]').val();
        const ajaxNonce = nonceField || (typeof siemwp_ajax !== 'undefined' ? siemwp_ajax.nonce : '');
        
        if (!siteId || !pairCode) {
            showMessage('error', getVisualMessage('required_pairing'));
            return;
        }
        
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(siteId)) {
            showMessage('error', getVisualMessage('invalid_site_id'));
            return;
        }
        
        if (!/^.{8}$/.test(pairCode)) {
            showMessage('error', getVisualMessage('invalid_pair_code'));
            return;
        }
        
        $btn.prop('disabled', true).text(getVisualMessage('connecting'));
        
        const storageMode = ($(this).find('input[name="storage_mode"]:hidden').val() || $(this).find('input[name="storage_mode"]:checked').val() || '');

        $.post(siemwp_ajax.ajaxurl, {
            action: 'siemwp_pair',
            nonce: ajaxNonce,
            site_id: siteId,
            pair_code: pairCode,
            public_ip_whitelist: publicIpWhitelist,
            storage_mode: storageMode
        })
        .done(function(response) {
            if (response.success) {
                showMessage('success', response.data);
                setTimeout(() => location.reload(), 2000);
            } else {
                let errorMessage = response.data;
                if (typeof errorMessage === 'string' && errorMessage.toLowerCase().indexOf('invalid public ip format') !== -1) {
                    errorMessage = getVisualMessage('invalid_public_ip');
                }

                showMessage('error', errorMessage);
            }
        })
        .fail(function() {
            showMessage('error', getVisualMessage('connection_failed'));
        })
        .always(function() {
            $btn.prop('disabled', false).text(getVisualMessage('connect_plugin'));
        });
    });

    function showMessage(type, text) {
        const className = type === 'success' ? 'notice-success' : 'notice-error';
        const $notice = $('<div>').addClass('notice ' + className + ' is-dismissible').append($('<p>').text(localizeVisualText(text)));

        $('#siem-wordpress-messages').empty().append($notice);
        $('html, body').animate({scrollTop: 0}, 300);

        if (type === 'success') {
            setTimeout(() => $('.notice').fadeOut(), 5000);
        }
    }

    $('.siem-wordpress-mitigation-tab').on('click', function(e) {
        e.preventDefault();

        const tab = $(this).attr('data-tab');
        setActiveMitigationSection(tab, true);
    });

    const $manualBlockForm = $('#manual-block-form');
    if ($manualBlockForm.length) {
        $manualBlockForm.on('submit', function(e) {
            e.preventDefault();

            const $ipField = $('#block-ip');
            const ip = $ipField.val();
            const reason = $('#block-reason').val() || getVisualMessage('manual_block');
            const duration = $('#block-duration').val();
            const nonceField = $(this).find('input[name="nonce"]').val();
            const ajaxNonce = nonceField || (typeof siemwp_ajax !== 'undefined' ? siemwp_ajax.nonce : '');


            if (!ip) {
                alert(getVisualMessage('enter_ip'));
                return;
            }

            // Strict IPv4/IPv6/CIDR validation is authoritative on the server.

            const durationLabel = $('#block-duration option:selected').text();

            if (confirm(getVisualMessage('confirm_block', { ip: ip, duration: durationLabel }))) {
                $.post(siemwp_ajax.ajaxurl, {
                    action: 'siemwp_block_ip',
                    nonce: ajaxNonce,
                    ip: ip,
                    reason: reason,
                    duration: duration
                }, function(response) {
                    if (response.success) {
                        $ipField.val('');
                        $('#block-reason').val('');
                        $('#block-duration').val('1h');

                        alert(getVisualMessage('ip_blocked_success'));
                        location.reload();
                    } else {
                        alert(getVisualMessage('error_prefix') + localizeVisualText(response.data));
                    }
                });
            }
        });
    }

    const $bulkUnblockBtn = $('#bulk-unblock-btn');
    if ($bulkUnblockBtn.length) {
        const $selectionCount = $('#bulk-selection-count');
        const formatSelectionText = (count) => (
            count === 1
                ? getVisualMessage('one_ip_selected')
                : getVisualMessage('many_ips_selected', { count: count })
        );

        const updateBulkSelection = () => {
            const selectedCount = $('.blocked-select:checked').length;
            const total = $('.blocked-select').length;

            $selectionCount.text(formatSelectionText(selectedCount));
            $bulkUnblockBtn.prop('disabled', selectedCount === 0);

            if (total > 0) {
                $('#blocked-select-all').prop('checked', selectedCount === total);
            }
        };

        $('#blocked-select-all').on('change', function() {
            const checked = $(this).is(':checked');
            $('.blocked-select').prop('checked', checked);
            updateBulkSelection();
        });

        $(document).on('change', '.blocked-select', function() {
            updateBulkSelection();
        });

        $bulkUnblockBtn.on('click', function() {
            const selectedIps = $('.blocked-select:checked').map(function() {
                return $(this).val();
            }).get();

            if (!selectedIps.length) {
                return;
            }

            if (!confirm(getVisualMessage('confirm_bulk_unblock', { count: selectedIps.length }))) {
                return;
            }

            const originalText = $bulkUnblockBtn.text();
            $bulkUnblockBtn.prop('disabled', true).text(getVisualMessage('unblocking'));

            $.post(siemwp_ajax.ajaxurl, {
                action: 'siemwp_bulk_unblock_ips',
                nonce: siemwp_ajax.nonce,
                ips: selectedIps
            }, function(response) {
                if (response.success) {
                    const data = response.data || {};
                    const message = localizeVisualText(data.message || getVisualMessage('unblocked_success', { count: selectedIps.length }));
                    const $successMsg = $('<div>').addClass('notice notice-success is-dismissible').append($('<p>').text(message));
                    $('.siem-wordpress-mitigation-wrap').prepend($successMsg);

                    setTimeout(function() {
                        location.reload();
                    }, 1500);
                } else {
                    alert(getVisualMessage('error_prefix') + localizeVisualText(response.data));
                    $bulkUnblockBtn.prop('disabled', false).text(originalText);
                }
            }).fail(function() {
                alert(getVisualMessage('request_failed'));
                $bulkUnblockBtn.prop('disabled', false).text(originalText);
            });
        });

        updateBulkSelection();
    }
});

function siemwpMsg(key, fallback, replacements) {
    if (window.siemwpTranslateMessage && typeof window.siemwpTranslateMessage === 'function') {
        return window.siemwpTranslateMessage(key, replacements || {});
    }

    let output = String(fallback || '');
    const vars = replacements || {};
    Object.keys(vars).forEach(function(name) {
        output = output.replace(new RegExp('\\{' + name + '\\}', 'g'), String(vars[name]));
    });
    return output;
}

// Translates a text sent by the server, or returns it as is when the translator
// is not ready.
function siemwpLocalize(value) {
    if (typeof window.siemwpLocalizeVisualText === 'function') {
        return window.siemwpLocalizeVisualText(value);
    }

    return value;
}

function siemwpMarkViewed(alertId) {
    jQuery.post(siemwp_ajax.ajaxurl, {
        action: 'siemwp_mark_viewed',
        nonce: siemwp_ajax.nonce,
        alert_id: alertId
    }, function(response) {
        if (response.success) {
            location.reload();
        }
    });
}

function siemwpMarkAllViewed() {
    jQuery.post(siemwp_ajax.ajaxurl, {
        action: 'siemwp_mark_viewed',
        nonce: siemwp_ajax.nonce,
        mark_all: true
    }, function(response) {
        if (response.success) {
            location.reload();
        }
    });
}

function siemwpClearAlerts() {
    if (!confirm(siemwpMsg('clear_alerts_confirm', 'Are you sure you want to clear all alerts?'))) {
        return;
    }
    
    jQuery.post(siemwp_ajax.ajaxurl, {
        action: 'siemwp_clear_alerts',
        nonce: siemwp_ajax.nonce
    }, function(response) {
        if (response.success) {
            location.reload();
        }
    });
}

function siemwpTestConnection() {
    const $result = jQuery('#connection-test-result');

    // A previous fadeOut leaves an inline display:none: cancel its timer.
    if (siemwpTestConnection.fadeTimer) {
        clearTimeout(siemwpTestConnection.fadeTimer);
        siemwpTestConnection.fadeTimer = null;
    }

    // With two requests in flight, only the most recent one updates the page.
    const generation = siemwpTestConnection.generation = (siemwpTestConnection.generation || 0) + 1;
    const isCurrent = function() {
        return generation === siemwpTestConnection.generation;
    };

    $result.stop(true, true).show().html(siemwpMsg('testing', 'Testing...'));

    const scheduleFade = function() {
        if (siemwpTestConnection.fadeTimer) {
            clearTimeout(siemwpTestConnection.fadeTimer);
        }
        siemwpTestConnection.fadeTimer = setTimeout(function() {
            siemwpTestConnection.fadeTimer = null;
            if (isCurrent()) {
                $result.fadeOut();
            }
        }, 5000);
    };

    jQuery.post(siemwp_ajax.ajaxurl, {
        action: 'siemwp_test_connection',
        nonce: siemwp_ajax.nonce
    }, function(response) {
        if (!isCurrent()) {
            return;
        }
        if (response.success) {
            $result.empty().append(jQuery('<span>').css('color', 'green').text(siemwpMsg('sent', 'Sent') + ': ' + siemwpLocalize(response.data)));
        } else {
            $result.empty().append(jQuery('<span>').css('color', 'red').text(siemwpMsg('failed', 'Failed') + ': ' + siemwpLocalize(response.data)));
        }

        scheduleFade();
    }).fail(function() {
        if (!isCurrent()) {
            return;
        }
        $result.empty().append(jQuery('<span>').css('color', 'red').text(siemwpMsg('request_failed', 'Request failed. Please try again.')));
        scheduleFade();
    });
}

function siemwpUnpair() {
    if (!confirm(siemwpMsg('unpair_confirm', 'Are you sure you want to disconnect from SIEM WordPress Core?'))) {
        return;
    }

    // Any response other than success is shown and enables the button again.
    var $btn = jQuery('button[onclick="siemwpUnpair()"]');
    var originalText = $btn.text();
    $btn.prop('disabled', true).text(siemwpMsg('unpair_working', 'Disconnecting...'));

    jQuery.post(siemwp_ajax.ajaxurl, {
        action: 'siemwp_unpair',
        nonce: siemwp_ajax.nonce
    }).done(function(response) {
        if (response && response.success) {
            // Disconnected here, but the panel was not notified: tell the user.
            if (response.data && response.data.siem_notified === false) {
                alert(response.data.message ? siemwpLocalize(response.data.message) : siemwpMsg('unpair_local_only', 'Plugin disconnected on this site, but we could not reach the SIEM WordPress panel.'));
            }
            location.reload();
            return;
        }

        $btn.prop('disabled', false).text(originalText);
        var message = (response && response.data && response.data.message)
            ? response.data.message
            : (response && typeof response.data === 'string' ? response.data : '');
        alert(message ? siemwpLocalize(message) : siemwpMsg('unpair_failed', 'Could not disconnect. Reload the page and try again.'));
    }).fail(function() {
        $btn.prop('disabled', false).text(originalText);
        alert(siemwpMsg('unpair_failed', 'Could not disconnect. Reload the page and try again.'));
    });
}

function siemwpRetryAlert(alertId) {
    const $btn = jQuery(`#retry-${alertId}`);
    $btn.prop('disabled', true).text(siemwpMsg('retrying', 'Retrying...'));
    
    jQuery.post(siemwp_ajax.ajaxurl, {
        action: 'siemwp_retry_alert',
        nonce: siemwp_ajax.nonce,
        alert_id: alertId
    }, function(response) {
        if (response.success) {
            $btn.text(siemwpMsg('sent', 'Sent')).addClass('button-primary');
            setTimeout(() => location.reload(), 1000);
        } else {
            $btn.text(siemwpMsg('failed', 'Failed')).removeClass('button-primary').addClass('button-secondary');
            alert(siemwpMsg('failed_to_send', 'Failed to send alert: {error}', { error: siemwpLocalize(response.data) }));
        }
    }).always(function() {
        $btn.prop('disabled', false);
    });
}

function siemwpRetryAllFailedAlerts() {
    if (!confirm(siemwpMsg('retry_all_confirm', 'Retry sending all failed alerts to SIEM?'))) {
        return;
    }

    const $btn = jQuery('#retry-all-failed-btn');
    $btn.prop('disabled', true).text(siemwpMsg('processing', 'Processing...'));

    jQuery.post(siemwp_ajax.ajaxurl, {
        action: 'siemwp_retry_all_failed',
        nonce: siemwp_ajax.nonce
    }, function(response) {
        if (response.success) {
            alert(siemwpLocalize(response.data));
            location.reload();
        } else {
            alert(siemwpMsg('error_prefix', 'Error: ') + siemwpLocalize(response.data));
        }
    }).always(function() {
        $btn.prop('disabled', false).text(siemwpMsg('retry_all_failed', 'Retry All Failed'));
    });
}

function siemwpUnblockIP(ip) {
    if (!confirm(siemwpMsg('unblock_ip_confirm', 'Are you sure you want to unblock {ip}? This IP will be able to access the site immediately.', { ip: ip }))) {
        return;
    }

    jQuery.post(siemwp_ajax.ajaxurl, {
        action: 'siemwp_unblock_ip',
        nonce: siemwp_ajax.nonce,
        ip: ip
    }, function(response) {
        if (response.success) {
            const successMsg = jQuery('<div class="notice notice-success is-dismissible"><p>' + siemwpMsg('unblock_ip_success_notice', 'IP {ip} has been unblocked successfully.', { ip: ip }) + '</p></div>');
            jQuery('.siem-wordpress-mitigation-wrap').prepend(successMsg);

            setTimeout(function() {
                location.reload();
            }, 1500);
        } else {
            alert(siemwpMsg('error_prefix', 'Error: ') + siemwpLocalize(response.data));
        }
    });
}
