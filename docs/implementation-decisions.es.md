# Decisiones de implementación

*[English](implementation-decisions.md)*

Registro de dónde el código se aparta del
[documento técnico](technical-document.es.md), y por qué. El documento
técnico sigue siendo el diseño; esto es lo que se encontró al construirlo.

Las secciones (§) se refieren al documento técnico.

---

## 1. `access_by_lua` en lugar de `auth_request` (§3.2, §4.4, §7.2)

**El documento:** Nginx invoca al motor mediante una subpetición interna
`auth_request`.

**El código:** `access_by_lua` con lectura acotada del cuerpo.

**Por qué:** el módulo `auth_request` de Nginx **descarta el cuerpo de la
petición** — la subpetición de autorización solo recibe cabeceras. RF-03 exige
filtrar payloads de SQLi y XSS, y en un `POST` esos payloads viajan en el
cuerpo. Con `auth_request`, las reglas `sqli` y `xss` habrían sido ciegas ante
el vector más común.

La decisión tecnológica del §4.4 no cambia: sigue siendo Lua sobre
Nginx/OpenResty, con el proxy como capa delgada que delega. Solo cambia el
mecanismo de invocación, que además ahorra la subpetición interna.

El test que lo verifica está en `scripts/smoke.sh`:
`XSS en el cuerpo del POST → 403`.

**Consecuencia operativa:** el cuerpo se lee hasta
`OS_MAX_BODY_INSPECT_BYTES` (8 KiB por defecto). Más allá de
`client_body_buffer_size`, Nginx vuelca el cuerpo a disco y el motor lo recibe
marcado como truncado en lugar de leerlo de vuelta desde el sistema de archivos
en el camino de la petición.

---

## 2. La función de hash del §6.2 no es determinista

**El documento:**

```go
raw := e.PrevHash + e.Timestamp.String() + fmt.Sprint(e.Payload)
```

**El problema:** `Payload` es un `map[string]any`, y Go aleatoriza el orden de
iteración de los mapas en cada ejecución. El mismo registro produce un hash
distinto cada vez que se calcula. Es decir: `VerifyChain` reportaría
manipulación sobre una cadena perfectamente intacta, y todo el mecanismo
forense del §6 — que es el aporte central de la propuesta — no funcionaría.

`Timestamp.String()` añade un segundo problema menor: su salida depende de la
zona horaria y de si el `time.Time` lleva lectura monotónica adjunta.

**El código:** codificación canónica en `internal/model/canonical.go`.

```
hash = sha256( prevHash | id | requestID | ts | kind | canonicalJSON(payload) )
```

- JSON canónico: claves ordenadas recursivamente, sin espacios, sin escape HTML.
- Timestamp en `RFC3339Nano` normalizado a UTC.
- Cada campo va precedido de su longitud en 8 bytes, para que ninguna
  combinación de valores pueda reinterpretarse como un conjunto distinto de
  campos (`{"ab","c"}` y `{"a","bc"}` deben dar hashes distintos).
- `ID`, `RequestID` y `Kind` entran en el hash. En el boceto quedaban fuera y
  podían reescribirse sin romper la cadena.

Los tests en `internal/model/audit_test.go` cubren cada una de estas
propiedades, incluido el determinismo sobre 1.000 recálculos.

### 2.1 Normalización antes de sellar

El payload se normaliza (`NormalizePayload`) antes de calcular el hash: todo
número pasa a `json.Number`, conservando su literal. Sin esto, un `float64`
sellado como `1.50` podría releerse de PostgreSQL como `1.5` y romper la
verificación sin que nadie hubiera tocado nada.

### 2.2 Truncado a microsegundos

`timestamptz` de PostgreSQL guarda microsegundos. El escritor trunca la marca
de tiempo a microsegundos **antes** de sellar, para que el valor que se hashea
sea exactamente el que vuelve en una lectura.

---

## 3. `audit` sube de `engine/internal/` a `internal/` de la raíz (§7)

**El documento:** `engine/internal/audit/`.

**El problema:** en Go, un paquete bajo `engine/internal/` solo puede
importarse desde `engine/…`. El dashboard necesita `AuditEntry` y la
verificación de cadena para la vista forense, así que el árbol propuesto no
compila.

**El código:** los paquetes compartidos (`model`, `audit`, `events`, `config`,
`migrate`, `rulestore`) están en `internal/` de la raíz del módulo. Los que son
privados del motor (`rules`, `ratelimit`) se quedan en `engine/internal/`. La
separación conceptual del documento se conserva.

La interfaz se llama `audit.Repository` en vez de `AuditRepository`, para no
repetir el nombre del paquete. Sus dos métodos del §5.3 están intactos;
`VerifyChain` devuelve un `VerifyResult` en lugar de un `bool` porque, ante una
cadena rota, la primera pregunta del operador es *dónde*, y solo el store puede
responderla mientras recorre el histórico.

---

## 4. Un único escritor del log, y es asíncrono

El documento no lo fija. Es una decisión con dos motivos y una consecuencia.

**Correctitud.** El hash de cada entrada cubre el de la anterior, así que los
`append` tienen que ocurrir en orden estricto. Dos goroutines sellando contra
el mismo head bifurcarían la cadena en dos ramas que ya no verifican. El
escritor es un único goroutine detrás de un canal (`internal/audit/writer.go`).

**Latencia.** El §8.2 fija un presupuesto de 50 ms añadidos. Bloquear la
petición en un `INSERT` gastaría ese presupuesto en contabilidad. El veredicto
vuelve al proxy en cuanto las reglas deciden, y la entrada se escribe detrás.

**Consecuencia:** existe una ventana breve en la que una decisión se sirvió pero
aún no es durable. `Close` drena la cola al apagar, de modo que la ventana está
acotada por el apagado y no por una pérdida. Si la cola se llena, las entradas
se descartan y se cuentan — nunca a costa de bloquear una petición — y el
contador es visible.

### 4.1 El dashboard no escribe en la cadena

Por lo mismo: dos procesos escribiendo la bifurcarían. El dashboard registra
sus acciones administrativas llamando a `POST /v1/audit` del motor, que es
síncrono.

Y lo hace **antes** de aplicar el cambio. Si la entrada no puede confirmarse,
el cambio no se aplica y la API responde 503. Un cambio en lo que el proxy
bloquea del que nadie pueda dar cuenta después es peor que un cambio que no
ocurrió.

La excepción es el inicio de sesión, que se registra en modo best-effort:
negar el acceso al panel porque el motor no responde dejaría al operador sin la
herramienta que necesita justamente para averiguar por qué no responde.

---

## 5. Política ante motor caído: `OS_FAIL_MODE`

El documento no lo fija. Por defecto **`open`**: si el motor no responde dentro
de `OS_DECIDE_TIMEOUT_MS`, la petición pasa y el fallo se registra.

Una capa de protección que tumba el sitio protegido cada vez que su propio
plano de control parpadea ha invertido su propósito, y el §8.2 fija un objetivo
de disponibilidad ≥99% que ningún requisito de filtrado supera. `closed`
invierte el criterio donde una petición sin filtrar sea peor que una petición
sin servicio.

El mismo criterio se aplica dentro del motor: si Redis no responde, la regla de
rate limiting permite la petición y cuenta el fallo, en vez de rechazar todo el
tráfico porque el contador está caído.

---

## 6. Qué no se registra

El §6.1 pide registrar «cabeceras relevantes». La implementación decide qué es
relevante excluyendo lo que no debe persistirse:

- **El cuerpo de la petición no se almacena.** Se inspecciona y se descarta. Un
  log append-only con retención larga es el peor sitio posible para las
  contraseñas y datos personales que viajan en un `POST`.
- **`Cookie` y `Authorization` no se almacenan.** Un log de auditoría que
  guarda tokens de sesión se convierte en un almacén de credenciales.

Lo que sí queda es el fragmento acotado (60 caracteres alrededor de la
coincidencia, sin caracteres de control) que disparó el bloqueo. Es la
evidencia de *por qué* se bloqueó, que es lo que el §6 pide.

---

## 7. Detalles menores

**Orden de la cadena de reglas.** `ipblock → ratelimit → sqli → xss`. Lo más
barato primero: una comparación de prefijos, luego un viaje a Redis, y solo
entonces el escaneo del contenido. Un cliente ya conocido nunca llega a las
comprobaciones caras.

**`Decide` recibe el contexto como parámetro.** El §5.2 lo guarda en el motor
(`e.ctx`). El contexto pertenece a la petición que se está decidiendo y lleva
su plazo; guardarlo en la estructura es un antipatrón en Go. La interfaz `Rule`
queda literal como en el documento.

**Status HTTP por regla.** El rate limiting responde 429 y el resto 403, a
través de una interfaz opcional `BlockStatus()`. La distinción no es cosmética:
un cliente correcto lee 429 como «espera y reintenta», mientras que 403 le dice
que se rinda.

**Sin backreferences en las firmas.** Go usa RE2, que no las soporta. La firma
`bare_tautology` detecta cualquier comparación numérica (`or 1=2` además de
`or 1=1`), que sigue siendo un intento de inyección.

**Ordenación por `seq`, no por marca de tiempo.** Dos peticiones pueden caer en
el mismo microsegundo y `timestamptz` no las distinguiría. El orden de la
cadena es el orden de inserción.

**Anclaje al verificar un rango.** Verificar desde una fecha usa como ancla el
hash de la entrada inmediatamente anterior al rango. Sin ese ancla, una primera
entrada reescrita de forma internamente consistente pasaría la verificación.

**Un `$` en el hash bcrypt rompe la instalación.** Docker Compose interpreta
`$` en un `.env` como referencia a variable, así que `$2a$10$…` llega vacío al
contenedor sin ningún error visible. `-hash-password` imprime la línea ya
escapada con `$$`, y `.env.example` lo advierte.

**Ruta del módulo Go.** `github.com/open-shield/open-shield`. Si el
repositorio acaba publicado bajo otro propietario, es un `sed` sobre los
imports y una línea en `go.mod`.

---

## 8. El árbol `test/` no aparece en el §7

El §7 del documento técnico dibuja la estructura del repositorio y no contempla
un directorio de pruebas: los tests unitarios de Go viven junto al código, y con
eso bastaba mientras solo hubiera tests unitarios.

La batería completa necesita cosas que no son ficheros `_test.go` junto a un
paquete:

```
test/
├── corpus/        vectores de ataque y tráfico legítimo, en JSON
├── harness/       fixtures compartidas de la batería de integración
├── integration/   //go:build integration
├── e2e/           //go:build e2e
└── load/k6/       los scripts de carga, que no son Go
```

`test/corpus` es un paquete Go de verdad, no una carpeta de datos, porque el
corpus lo consumen tres niveles distintos y los ficheros van embebidos con
`//go:embed`. Los scripts de k6 leen los mismos JSON directamente.

Ver `docs/testing-strategy.es.md` para qué defiende cada nivel.

### 8.1 Etiquetas de compilación, no `testing.Short()`

Integración y end-to-end van tras `//go:build integration` y `//go:build e2e`.

`testing.Short()` habría sido menos maquinaria, pero deja los ficheros dentro de
la compilación: sus imports —el pool de PostgreSQL, el cliente de Redis, el
servidor HTTP— entran en el grafo de dependencias de `go test ./...` aunque el
test se salte. Con etiquetas, `make test` es genuinamente sin dependencias, y
quien ejecute el target por defecto no tiene que saber por qué pasó.

### 8.2 La regla `internal` reparte la batería en tres sitios

Esta es la consecuencia práctica de la desviación del §3, y sorprende la primera
vez.

Go solo permite importar `engine/internal/…` desde `engine/…`, y
`dashboard/api/internal/…` desde `dashboard/api/…`. Un test de integración para
el rate limiter o para el router del dashboard **no puede vivir en
`test/integration/`**: tiene que estar junto al paquete que ejercita, tras la
misma etiqueta.

Queda así:

| Dónde | Qué cubre |
|---|---|
| `test/integration/` | todo lo alcanzable desde el `internal/` de la raíz: `audit`, `rulestore`, `migrate`, `events` |
| `engine/internal/ratelimit/integration_test.go` | la ventana deslizante contra Redis real |
| `dashboard/api/internal/httpapi/integration_test.go` | `/rules` e `/ipblock` contra PostgreSQL real |

`test/harness/` es la parte que los tres comparten. No está bajo `internal/`
precisamente para que los tres puedan importarla.

Los tres comparten además **una sola base de datos**, así que la batería se
ejecuta con `-p 1`: sin eso los binarios de test corren en paralelo y se vacían
las tablas unos a otros a mitad de ejecución.

---

## 9. El Lua se prueba de extremo a extremo, no en aislamiento

`proxy/lua/openshield.lua` es el único componente sin tests propios.

Montar un arnés de Lua —busted, o `resty -e`— dentro de la imagen de OpenResty
es posible, pero el fichero son 194 líneas que no contienen lógica de filtrado:
recogen lo que el motor necesita, preguntan y actúan sobre la respuesta. Toda la
decisión está en Go, donde ya se prueba exhaustivamente.

Lo que sí puede fallar en el Lua es que deje de rellenar un campo, y eso se
detecta desde fuera: `TestTheProxyPopulatesTheFieldsTheEngineDependsOn` exige
que `ip`, `method`, `path` y `host` lleguen poblados a la entrada de auditoría.
Un hook que dejara de enviarlos volvería ciega a la regla que los lee, y el test
lo dice.

---

## 10. Magnitudes numéricas fuera del rango de la cadena

Un límite conocido, documentado en lugar de arreglado.

`encoding/json` escribe un `float64` en notación exponencial en cuanto su
exponente alcanza 21 o baja de −6. `1e21` se serializa como `"1e+21"`;
PostgreSQL guarda el número como `numeric` y lo devuelve como
`"1000000000000000000000"`. Los dos textos canonicalizan distinto, así que el
hash recalculado al leer no coincide con el que se selló, y `VerifyChain`
reporta manipulación sobre un log que nadie ha tocado.

No es alcanzable hoy: `decision_ms` son milisegundos de un dígito y `status`
tiene tres. La trampa es para quien añada el siguiente campo numérico.

**Por qué no se arregla.** Cualquier arreglo cambia lo que entra en el hash —
normalizar el literal numérico a la forma que emite `jsonb`, por ejemplo — y eso
invalida **toda cadena ya existente**. El log no se puede podar ni recalcular:
borrar filas lo rompe exactamente igual que lo haría un atacante. Cambiar la
función de hash es una migración con exportación completa y reinicio del
volumen, no un parche.

Queda fijado por `TestExtremeMagnitudesAreOutsideTheChainsRange`
(`test/integration/audit_test.go`), que falla si el comportamiento cambia en
cualquier dirección. Si algún día se arregla, ese test avisará de que hay que
actualizar esta sección.

---

## 11. La dirección del cliente solo se cree desde un borde declarado

**Lo que dice el documento.** El §8.1 indexa RF-05 por la dirección de origen, y
RF-06 registra "cada conexión con su dirección, resultado y motivo". Ninguno
dice de dónde sale esa dirección, porque en un solo VPS la pregunta no existe:
la dirección que abre la conexión es la del cliente.

**Lo que hace el código.** Tanto el proxy como el dashboard leen ahora la
dirección de la cabecera que nombra `OS_REAL_IP_HEADER`, y únicamente cuando la
conexión llega desde una red declarada en `OS_TRUSTED_PROXY`. `X-Forwarded-For`,
el valor por defecto, se recorre desde la derecha hasta la primera dirección que
quede fuera de ese conjunto; cualquier otra cabecera debe contener una sola
dirección. Sin ninguna red declarada —el valor por defecto— la cabecera se
ignora por completo y prevalece la dirección del par.

**Por qué.** Detrás de un borde que termina la conexión, cada petición lleva la
dirección de ese borde. Indexados por ella, `ipblock` y `ratelimit` cuentan
internet entero como un único cliente, y el limitador de acceso del dashboard
deja fuera a todos los operadores a la vez. Ambos fallos son silenciosos: las
reglas siguen evaluándose, el dashboard sigue reportando, y nada en ninguno de
los dos indica que el control esté inerte.

La reparación evidente —creerse la cabecera— es peor que la enfermedad, y el
dashboard se publicó con ella. `clientIP` tomaba la **primera** entrada de
`X-Forwarded-For` de quien fuera, que es el extremo de la lista que controla el
cliente. Eso convertía diez intentos de acceso cada quince minutos en un oráculo
de contraseñas sin límite contra la única cuenta de administrador, porque una
dirección falsificada distinta daba a cada intento un contador nuevo. Además
permitía a un atacante elegir la dirección que queda registrada como autora de
un cambio administrativo — y esa dirección se sella en la cadena de hashes, así
que la falsificación sale de la verificación con aspecto de evidencia
autenticada.

Elegir la cabecera tampoco es un detalle. En el primer despliegue escogimos
`X-Envoy-External-Address`, razonando que una cabecera escrita por el borde no
puede ser extendida por un cliente. La medición dijo otra cosa: una petición con
un valor puesto a mano quedó registrada tal cual, lo que demuestra que el borde
no la escribe, y que una cabecera que *debería* escribir un borde no vale nada
si ese borde no lo hace.

Pasamos entonces a `X-Forwarded-For` con un rango de confianza estrecho,
razonando que el recorrido de derecha a izquierda vuelve inalcanzables las
entradas del atacante sea cual sea la procedencia de la cabecera. Eso es cierto,
pero supone que todos los saltos del borde están dentro del rango. El borde de
Railway conecta desde `100.64.0.0/10` y además añade una dirección pública
propia, que rota. El 2026-12-29 su registro HTTP y el registro de acceso del
proxy discrepaban sobre la misma petición: el recorrido se había detenido en
`152.233.23.194`, un salto del borde. No se podía falsificar nada, y tampoco se
protegía nada: el límite de tasa y las reglas de IP actuaban sobre direcciones
de Railway.

Por eso en Railway la cabecera es `X-Real-IP`, que la plataforma documenta como
la dirección del cliente y que su borde sobrescribe: en otro servicio de la
plataforma, un limitador de acceso indexado por ella se activó al sexto intento
con ambas cabeceras falsificadas. No es el valor por defecto, porque un borde que
se limite a dejar pasar `X-Real-IP` se la entrega al cliente. Por la misma razón,
un valor ausente o malformado recurre a la dirección del par, nunca a otra
cabecera.

Hasta este cambio el dashboard ignoraba `OS_REAL_IP_HEADER` y leía siempre
`X-Forwarded-For`, así que los dos componentes podían atribuir una misma petición
a dos direcciones. Ahora comparten ambos ajustes.

**La regla que queda.** Una dirección sirve como entrada de un control solo
cuando un borde de confianza la escribe y el cliente no puede extenderla más
allá de ese punto. El documento técnico lo enuncia para RF-11; aplica allí donde
una dirección decida algo, que es toda la cadena de reglas y la puerta de
entrada del dashboard.

---

## 12. La contraseña del administrador puede darse en claro

**Qué dice el documento.** Nada sobre la forma de la credencial; la
implementación eligió desde el principio un hash bcrypt en
`OS_ADMIN_PASSWORD_HASH`, de modo que en un despliegue no existe ninguna
contraseña en claro.

**Qué hace el código.** Se acepta `OS_ADMIN_PASSWORD` como alternativa. El
cargador de configuración la hashea con bcrypt una sola vez, al arrancar, y solo
el hash sale del cargador; el dashboard registra un aviso siempre que se usa
esta forma. Definir ambas variables impide el arranque, igual que un hash bcrypt
pegado en la variable en claro y una contraseña de más de los 72 bytes que
admite bcrypt.

**Por qué.** En una plataforma gestionada, la forma con hash convierte el primer
paso de una instalación de un botón en "ejecuta una herramienta en otra
máquina", y es el paso que ha fallado en la práctica: Compose exige doblar cada
`$` y Railway no, así que la línea escapada pegada en la plataforma produjo un
hash que no correspondía a ninguna contraseña. La forma en claro elimina tanto
el paso fuera de la plataforma como el escapado.

El coste es un secreto en claro en el almacén de variables de la plataforma. Ese
almacén ya guarda `OS_SESSION_SECRET`, que falsifica una sesión de administrador
sin contraseña alguna, y las credenciales de la base de datos, que llegan
directamente al registro de auditoría; la contraseña del administrador no añade
un alcance que esas no tengan ya. En un host propio el balance es otro —la
contraseña en claro quedaría en `deploy/.env` en disco—, así que el hash sigue
siendo el valor documentado por defecto y el aviso lo recuerda. Rechazar ambas a
la vez en lugar de elegir una es deliberado: con dos fuentes, la que el operador
no quería es la que ganaría en silencio. Ver `platform-deployment-plan.es.md`
§3.3.

---

## Fuera de alcance en esta versión

Con su punto de anclaje ya preparado:

| Requisito | Estado | Anclaje |
|---|---|---|
| RF-04 · TLS y certbot | Diferido | Bloque `443` y webroot ACME comentados en `proxy/conf.d/openshield.conf.template` |
| RF-07 · Notificación de anomalías | Diferido | Los eventos ya se publican en Redis; falta el suscriptor |
| RF-08 · Balanceo de carga | Diferido | `proxy_pass` sobre variable; falta el bloque `upstream` con varios miembros |
| Geo-IP | Diferido | El payload de auditoría es un mapa abierto |
| SQLite | Diferido | `audit.Repository` ya tiene dos implementaciones (Postgres y memoria) |
| Control-plane multi-VPS | Excluido en el §2 | — |
