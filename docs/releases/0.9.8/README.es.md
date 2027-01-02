# PADAM NOCTURNE 0.9.8: novedades

[English](README.md) · [Русский](README.ru.md) · **Español** · [中文](README.zh.md)

Publicado el 31 de diciembre de 2026.

Hemos vuelto a revisar PADAM nosotros mismos, línea por línea, y hemos cerrado los puntos débiles que encontramos. Casi no hay pantallas nuevas: es una versión de seguridad. Si usa la 0.9.7 o una anterior, actualice.

Actualizar: `pip install -U padam-nocturne`

## Qué cambia para usted

- **La comprobación previa a cada herramienta ahora lee el propio comando.** `padam hooks install` coloca una comprobación delante de cada comando en Claude Code, Codex y Gemini CLI. Antes solo miraba el texto de la pregunta y un comando peligroso pasaba.
- **Una comprobación fallida ya no equivale a un permiso.** Si la base está ocupada o la llamada no se puede leer, Claude Code le pregunta, y Codex y Gemini CLI detienen el comando.
- **El trabajo normal no se retiene.** De 1757 llamadas reales de una sesión de trabajo, la nueva comprobación retuvo 13.
- **La memoria de un usuario se queda con él.** Las herramientas oficiales del grafo, las ramas de memoria, el sueño, la compresión y la reflexión comprueban el usuario y el rol.
- **Un programa externo con un token OAuth ya no recibe el rol de propietario.** Solo puede hacer lo que usted permitió.
- **Lo borrado no vuelve desde una copia.** Las marcas de borrado se conservan al restaurar, y se limpian cachés e índices.

## Seguridad

- Las direcciones internas se reconocen en cualquier escritura, también abreviada o numérica. Las redirecciones se comprueban en cada paso.
- Los archivos de claves se reconocen también con otros nombres, junto con las claves de Google Cloud, Azure, GitHub CLI y Solana.
- Un formulario que roba contraseñas se detecta en cinco variantes más. También una orden a un agente partida por etiquetas u oculta por un estilo.
- Los secretos se ocultan antes de acortar un texto, así que media clave no se escapa.
- Una firma de formato antiguo no puede pasar por una nueva. Cambiar la contraseña del almacén de claves exige la actual.
- Las dos llaves que levantan la parada de emergencia ahora son dos personas distintas, y la solicitud dura 24 horas.
- La clave de acceso a su memoria local no pasa por el proxy del sistema.
- Las reglas para agentes se revisan en más lugares: Windsurf, Cline, Roo, Kiro, Copilot y los archivos personales de Claude Code.
- Una página preparada a propósito ya no bloquea la comprobación de HTML: el limpiador funciona en tiempo lineal.
- Los recibos de olvido repetido registran `already_erased_ids` con precisión y los bloqueos de agentes remotos no se liberan solo porque su PID no exista en este equipo.
- `padam_wake_up` evita releer historiales largos en cada llamada limitando la sincronización a una vez cada cinco minutos.
- Con `PADAM_MASK_PII` activado también se ocultan los IBAN, los números SSN, las tarjetas sin etiqueta y los teléfonos locales.
- Un secreto en un texto codificado se encuentra en cualquier lugar, y un sello retirado del registro de acciones se detecta también tras reiniciar.
- Un agente no puede firmar un mensaje a la Familia con el nombre del propietario, y se bloquea un permiso de tokens casi ilimitado.
- Un reembolso al cliente reduce la factura de comisión abierta. Un rebote falso ya no pone una dirección ajena en la lista de bloqueo.

Gracias a Edison Flores, AliceLabs LLC, por revisar `receipt_proof.py` de la 0.9.7. Sus observaciones hicieron más estrictos los recibos de borrado de esta versión.

## Fiabilidad

- Con `--auto-daemon` el asistente no pierde la memoria si se cierra el proceso compartido: inicia otro y continúa.
- Medio carácter Unicode ya no interrumpe una comprobación.
- `wrap_tool` comprueba todos los argumentos y todas las cadenas de la respuesta, y funciona con funciones `async`.
- Se puede añadir un asistente de IA a la Familia sin indicar un rol.
- `padam web-checklist` encuentra seis tipos más de errores y da menos falsas alarmas.

## Para desarrolladores: Mitosis Fénix y familia autónoma (22/22 circuitos)

Los 22 circuitos de autonomía de `padam.phoenix_autonomy` están conectados de extremo a extremo en MCP (`padam_phoenix_family`), REST (`POST /api/v2/ark/succession`, donde los sobres entrantes `peer_envelope` con token limitado se guardan en cuarentena `peer_inbox`), Studio y terminal (`padam phoenix family-os`, `padam phoenix live-readiness`), junto con la plantilla persistente para VPS con TLS en Caddy (`deploy/docker-compose.vps.yml`, `deploy/Caddyfile.phoenix`). Admite a una nueva hermana solo con consentimiento distribuido firmado en nodos independientes, sella paquetes X25519+Ed25519, persiste el estado en tablas SQLite firmadas con HMAC (`PersistentAutonomyBlobStore`), verifica el reloj externo desde el servidor y un ancla monótona en disco contra reversiones, ejecuta `GuardianBackgroundScheduler` (avisos desde el día 7, activación tras 30 días), mantiene el presupuesto autónomo en cero por defecto, reinicia ante cualquier acción confirmada del propietario, admite un guardián humano con `guardian_stop` y prepara fragmentos federados Solana v2 (`FederatedShardRegistry`). Para el uso diario de memoria no es obligatorio.

## Lo que no prometemos

Las comprobaciones las hicimos nosotros y personas externas que nos enviaron sus observaciones. No ha habido una auditoría independiente. El intercambio cifrado real por `https://` y `wss://` (deltas cifrados, rechazo de repetición, bloqueo `403` para tokens restringidos de pares y entrega del paquete de nacimiento X25519+Ed25519+FeldmanVSS) se verificó en vivo entre dos servidores VPS independientes (`us-central1-a` y `europe-west3-a`). Una parte **no se ejecutó en vivo** en este entorno: la compilación del programa Solana en Rust (`programs/phoenix_registry/src/lib.rs`, al no estar instalado `cargo`/`rustc`). Ninguna comprobación lo detecta todo, así que conserve en sus manos las acciones importantes.

## Licencia

Licencia PADAM 1.3, igual que en la 0.9.7. Gratis para uso personal, estudio, docencia, investigación no comercial e investigación de seguridad; el uso comercial es de pago. [Preguntas sobre la licencia](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/LICENSE_FAQ.md).
