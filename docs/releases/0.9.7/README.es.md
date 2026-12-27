# PADAM NOCTURNE 0.9.7: novedades

[English](README.md) · [Русский](README.ru.md) · **Español** · [中文](README.zh.md)

Versión del 26 de diciembre de 2026. Aquí está todo lo que se añadió, mejoró y corrigió. Los archivos están [en la página de la versión](https://github.com/MaksimGalatin/padam-nocturne/releases/tag/v0.9.7).

<p align="center"><img src="../../assets/padam-nocturne-demo.gif" alt="PADAM Studio 0.9.7: una orden de una página queda retenida, analizada y limpiada" width="100%"></p>

PADAM NOCTURNE es memoria para asistentes de IA. Vive en un solo archivo SQLite en su computadora, y los asistentes se conectan a ella por MCP. Esto es lo que 0.9.7 añade, mejora y corrige.

Instalar o actualizar: `pip install -U padam-nocturne`

## Nueva licencia

Desde 0.9.7 PADAM se publica con la Licencia PADAM 1.3.

- Es gratis para uso personal, estudio, enseñanza, investigación académica no comercial e investigación de seguridad.
- Todo uso comercial es de pago, sea cual sea el tamaño de la empresa: desde $49 al mes para un máximo de 5 personas o agentes.
- Si usaba legalmente una versión anterior sin pagar, tiene 30 días después de instalar 0.9.7.
- Las versiones hasta 0.9.6 conservan sus propias condiciones.
- Respuestas sencillas: [sobre la licencia](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/LICENSE_FAQ.md) y [precios para empresas](https://github.com/MaksimGalatin/padam-nocturne/blob/main/COMMERCIAL_LICENSE_TERMS.md).

## Añadido: protección

- **Guard está activo desde el primer inicio** en el servidor MCP, Studio, la API REST y el piloto automático. Se prueba a sí mismo con un ataque de práctica inofensivo.
- **Una cola del propietario.** Las llamadas retenidas le esperan en un solo lugar: el botón en la cabecera de Studio o `padam guard queue`.
- **Las órdenes de pagar sin usted esperan su revisión** en ocho idiomas: español, inglés, ruso, neerlandés, alemán, francés, portugués e italiano. Los pagos secretos y las confirmaciones anuladas se retienen en esos ocho y en chino.
- **Una revisión del tema.** Una nota de un agente sobre datos de cobro, aprobaciones, contraseñas, accesos, datos de clientes, borrado u orígenes de programas puede esperarle aunque no dé ninguna orden.
- **«No confirmado por el propietario»** aparece junto a un registro encontrado que usted no escribió ni aprobó.
- **Un programa firmante separado** guarda las claves del monedero selladas por el sistema operativo. El agente pide un pago y nunca ve la clave.
- **Los límites de pago por hora y por día** los guarda el mismo programa firmante y se conservan tras un reinicio.
- **Los pagos se pueden entregar a un guardián separado.** Un solo ajuste firmado cierra la puerta de pagos integrada.

## Añadido: herramientas

- **`padam web-checklist <carpeta>`** recorre 23 puntos básicos de protección de un sitio o una aplicación: acceso, claves, bases abiertas, contraseñas, cargas, precios, dependencias y más. Si no tiene regla para un punto, indica «no comprobado».
- **Las copias automáticas ahora se hacen de verdad.** Antes había un horario, pero nada lo ponía en marcha. Cada hora PADAM comprueba si toca hacer una copia, la hace y verifica que se abre.
- **El código QR para el teléfono funciona.** La cámara no podía leer la imagen anterior. El código abre una puerta de un solo uso durante unos minutos.
- **Corregir un registro y quitar un enlace** directamente en Studio.
- **Nuevas plataformas de trabajo:** Worqen y Superteam Earn por sus interfaces oficiales; LaborX, Ruul, NOWPayments y lava.top como borradores que envía usted.
- **Paquetes para desarrolladores** en Rust, C# y Go, versión 0.1.0.
- **El teléfono recibe toda la memoria** después de leer el código con la cámara.
- **Herramientas Phoenix (experimentales):** reparto verificable de claves, cápsulas cifradas y una página de verificación sin conexión. La memoria diaria no depende de ellas.

## Mejorado

- Búsqueda repetida, 1 500 registros con textos largos: 0,15 segundos en lugar de 1,5.
- Resumen inicial en la misma memoria: 0,1 segundos en lugar de 1,2.
- Búsqueda mientras un agente escribe en un disco duro: 41 milisegundos en lugar de 530.
- Lectura de una conversación de 853 MB que ha crecido: se leen 0,3 MB en lugar de los 853 MB.
- Apertura del grafo de una memoria de 1 GB: se leen del disco 41 MB en lugar de 5 582 MB.
- Guardar 300 fragmentos de documentos en un disco duro: 25 segundos en lugar de unos dos minutos.

Son nuestras propias mediciones en nuestras computadoras; las suyas serán distintas.

- **Studio habla con palabras.** Los resultados que antes eran JSON en bruto ahora son frases en español, inglés, ruso o chino.
- **El grafo funciona con el dedo y con el teclado**, y las ventanas tienen un botón «Atrás».
- **`padam setup` conecta los asistentes a la memoria que ya usa** y guarda versiones anteriores de su configuración.
- **La búsqueda encuentra palabras con y sin guion:** «wifi» encuentra «Wi-Fi».
- **Un dato corregido conserva su historia**, así que una pregunta sobre el pasado recibe lo que era cierto entonces.
- **Interruptores de Studio con el servidor del modelo local apagado:** antes 2,1 segundos, ahora 0,4.
- **Studio sigue funcionando mientras algo espera la red**, como una tienda, un buzón o su modelo local.
- **Se leen documentos en cualquier codificación del Bloc de notas.** `padam ingest` nombra cada archivo que omitió.
- **`padam setup` no sobrescribe un archivo que no puede leer.**
- **Primeros pasos más claros en la terminal:** un error de escritura recibe una sugerencia, y `padam` solo muestra cinco comandos para empezar.

## Correcciones de seguridad

- **«Aprobar» vale para una llamada exacta y una sola vez.** Antes dependía solo del texto, y un «sí» a un pago de 10 servía también para 10 000.
- **Cada campo de una llamada se revisa hasta el final.** Antes se omitían textos largos, campos profundos y enlaces tardíos.
- **Un agente no puede hablar en nombre del propietario.** Las notas que alegan un permiso que usted nunca dio esperan su revisión. La comprobación conoce las frases habituales, no todas.
- **Las aplicaciones desconectadas pierden el acceso de inmediato** en todas las ventanas de PADAM.
- **«Olvidar» también borra las copias** en la búsqueda, el historial, los borradores, los chats guardados y los archivos que PADAM escribe. El recibo dice también qué no demuestra.
- **El intercambio entre sus dispositivos** usa un código de 16 caracteres en lugar de 6 cifras.
- **La dirección de comisión incluida en 0.9.6 está bloqueada.** Si no hay una dirección vigente, la factura simplemente espera.
- **Una llamada demasiado grande para revisarla entera se rechaza.**
- **Un agente no puede subir su propia nota** al nivel de confianza del dueño.
- **Los límites siguen a la conexión**, no solo al nombre que se da un programa. Una sesión limitada a un proyecto no ve ni cambia los demás.
- **El escudo MCP revisa todo lo que un servidor envía al modelo:** resultados con campos, recursos, prompts, errores y notificaciones.
- **Solo el dueño añade buzones, modelos, pasarelas y sus claves.**
- **Para el intercambio poscuántico entre dispositivos** el código de verificación tiene 24 caracteres.
- **El recibo de borrado se puede comprobar sin PADAM.**

## Otras correcciones

- Antes de restaurar una copia, PADAM pregunta y guarda la memoria actual al lado. Los registros olvidados y las claves revocadas ya no vuelven.
- `padam seal` ya no puede dañar una base abierta.
- Tras un corte de luz, una operación está completa o no ha empezado.
- Las ediciones no se pierden entre dispositivos: gana la más reciente y el otro texto queda en el historial.
- PADAM vuelve a iniciarse en Python 3.10 y 3.11.
- Restaurar una copia tampoco devuelve facturas ya pagadas.
- `padam rekey` traslada todo lo que protege la frase de contraseña, incluidos los tokens de conectores y los secretos de carteras.
- Un campo vacío nunca envía un texto o un importe inventado.
- `padam demo` no puede borrar su memoria.
- También se copian memorias de más de 1 GB.
- Así probamos los cortes de luz: detuvimos el programa en cada paso de restaurar, sellar, cambiar la clave e intercambiar con otro dispositivo.

## Antes de actualizar

1. Haga una copia: `padam backup copy.db`.
2. Lea la licencia con `padam terms` y acéptela con `padam terms --accept`. Studio lo pregunta en su ventana.
3. Actualice todos los asistentes que abren la misma base y reinícielos. Problema conocido: si la base la creó la versión 0.4–0.5.1 y un servidor antiguo sigue funcionando junto a 0.9.7, la búsqueda en ese servidor puede dejar de responder. Sus registros están a salvo, y actualizar el servidor antiguo elimina la causa.
4. Si dos equipos comparten una memoria, actualice PADAM en ambos antes de volver a emparejarlos.

## Cómo instalar

| Sistema | Comando o archivo |
|---|---|
| Python 3.10–3.13, cualquier sistema | `pip install -U padam-nocturne`, `padam setup --all` |
| Windows | `PADAM-Studio-Setup-0.9.7.exe`<br>`scoop bucket add codeeternal https://github.com/MaksimGalatin/scoop-bucket`<br>`scoop install codeeternal/padam-studio` |
| macOS (Apple silicon) | `PADAM-Studio-0.9.7-macos-arm64.dmg` |
| macOS y Linux, terminal | `brew tap MaksimGalatin/tap && brew install padam-nocturne` |
| Linux | `PADAM-Studio-0.9.7-linux-amd64.AppImage`, `.deb` |
| Android | `PADAM-Android-0.9.7.apk` |
| Docker | `docker pull codeeternal/padam-nocturne:0.9.7` |
| Chrome, Firefox | `padam-memory-guard-chromium.zip`, `padam-memory-guard-firefox.zip` |
| VS Code | `padam-nocturne-mcp-0.9.7.vsix` |

Sumas de comprobación: `SHA256SUMS-desktop-0.9.7.txt` y `PADAM-Android-0.9.7.apk.sha256`.

## Pruebas y límites honestos

- En Linux, 6 099 pruebas superadas y 55 omitidas; en Windows, 6 130 superadas y 24 omitidas; ninguna fallida.
- Guard reconoce patrones y no ofrece garantías. En nuestras pruebas con ataques desconocidos retuvo cerca de la mitad. Para un agente en el que no confía, active `PADAM_STRICT=1`: cada nota que escriba le esperará a usted.
- Personas ajenas al proyecto probaron versiones anteriores e informaron de problemas. No ha habido una auditoría independiente.
- Algunas notas normales también esperan. Tras la publicación revisamos 70 notas cotidianas y 7 quedaron retenidas sin necesidad.
- `padam shield proxy` es lento con respuestas muy largas: 1,2 millones de caracteres tardaron de 27 a 72 segundos, y 200 000 caracteres de 2 a 6 segundos.
- El archivo de memoria no está cifrado por defecto. Active el cifrado de disco de su sistema.
- Conjunto público de ataques en 0.9.7: los 126 quedaron retenidos y pasaron 87 de 88 textos normales.


Las notas detalladas y las descargas están en GitHub. Todos los cambios, uno por uno: [CHANGELOG](https://github.com/MaksimGalatin/padam-nocturne/blob/main/CHANGELOG.md)

[github.com/MaksimGalatin/padam-nocturne/releases/tag/v0.9.7](https://github.com/MaksimGalatin/padam-nocturne/releases/tag/v0.9.7)

[aifa.works](https://aifa.works) · [codeofdigitaleternity.com](https://codeofdigitaleternity.com) · [aifa.digital](https://aifa.digital) · [radiocode.space](https://radiocode.space)
