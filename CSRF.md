# CSRF (Cross-Site Request Forgery)

**Módulo 6 · Objetivo 1**

---

## 1. ¿Qué es CSRF?

CSRF ("falsificación de peticiones entre sitios") es un ataque en el que **un sitio malicioso hace que el navegador de la víctima mande una petición a otro sitio donde ella ya inició sesión**, sin que se dé cuenta. El sitio legítimo recibe esa petición con la cookie de sesión de la víctima y la trata como si la hubiera hecho ella a propósito.

Un ejemplo: estoy logueado en `mibanco.com`. En otra pestaña abro un blog que tiene un formulario oculto que se envía solo a `mibanco.com/transferir?destino=atacante&monto=1000`. Mi navegador agrega la cookie de `mibanco.com` y el banco ejecuta la transferencia, porque ve que la petición viene con mi sesión.

- **¿Quién es la víctima?** El usuario autenticado, que sin querer termina ejecutando la acción. Indirectamente también lo es la aplicación, que hace algo que su usuario no pidió.
- **¿Qué confianza se abusa?** La que el **servidor tiene en el navegador**. El servidor supone que si una petición trae una cookie de sesión válida, el usuario quiso hacerla. Pero la cookie solo dice *quién* es el usuario, no *desde dónde* ni *por qué* salió la petición. El navegador adjunta las cookies de un dominio a cualquier petición hacia ese dominio, sin importar qué página la disparó.
- **¿Por qué el atacante no necesita robar la cookie?** Porque no la usa él. La usa el navegador de la víctima, que la adjunta solo. El atacante no puede leer la cookie ni la respuesta (lo impide la Same-Origin Policy), pero no le hace falta: le alcanza con que la petición llegue y produzca su efecto (transferir, cambiar el email, borrar algo). Por eso a CSRF se lo llama un ataque **"a ciegas"**: el atacante puede escribir pero no leer.

---

## 2. CWE-352 y OWASP Top 10

- **CWE-352: Cross-Site Request Forgery (CSRF).** Es la entrada de MITRE que describe la debilidad: *"la aplicación web no verifica, o no puede verificar suficientemente, si una petición bien formada, válida y consistente fue enviada intencionalmente por el usuario que la hizo"*.
- **OWASP Top 10 2021 → A01:2021 Broken Access Control.** CSRF tuvo categoría propia en ediciones anteriores (A5 en 2007 y 2010, A8 en 2013), pero en 2017 salió de la lista porque los frameworks empezaron a incluir protección por defecto. En 2021 CWE-352 quedó dentro de A01, junto a otras fallas en las que alguien termina ejecutando acciones que no debería. La edición 2025 la sigue dejando dentro de Broken Access Control (A01:2025).

**¿Por qué es una falla de autenticidad de la petición y no de autenticación?**

Porque la **autenticación funciona bien**: el usuario es quien dice ser y la cookie de sesión es legítima. Lo que falla es otra cosa: el servidor no comprueba que **esa petición en particular** haya salido de la intención del usuario y de la interfaz propia de la aplicación.

| Pregunta | ¿La responde la cookie de sesión? |
|---|---|
| ¿Quién es el usuario? (autenticación) | Sí |
| ¿Tiene permiso para esta acción? (autorización) | Sí, se puede verificar |
| ¿La petición la generó él, desde nuestro sitio? (autenticidad / intención) | **No** |

CSRF ataca justamente esa tercera pregunta. Por eso las defensas (tokens anti-CSRF, SameSite, verificación de `Origin`) no tocan el login: agregan una prueba de que la petición es auténtica.

---

## 3. Las tres condiciones para que CSRF sea posible

Según OWASP / PortSwigger, se tienen que dar las tres a la vez:

1. **Una acción relevante.** Tiene que existir algo que valga la pena forzar: cambiar el email o la contraseña, transferir dinero, cambiar permisos, borrar datos, etc.
2. **Sesión basada en cookies que el navegador envía solo.** La aplicación identifica al usuario solo por cookies (o por otro mecanismo que el navegador agrega automáticamente, como HTTP Basic Auth o certificados de cliente), y no hay ningún otro dato que demuestre la intención.
3. **Parámetros predecibles.** El atacante puede armar la petición completa de antemano porque conoce o adivina todos sus valores. Si, por ejemplo, para cambiar la contraseña hay que mandar la contraseña actual, el atacante no la conoce y no puede armar la petición.

**¿Qué pasa si falta una?** El ataque deja de ser viable:

| Falta… | Resultado |
|---|---|
| Acción relevante | El atacante puede forzar peticiones, pero no logra nada útil (por ejemplo, solo puede forzar una consulta cuya respuesta no puede leer). |
| Cookies automáticas | La petición falsificada llega **sin credenciales**: el servidor la ve como anónima y la rechaza. Es lo que pasa con un token en el header `Authorization` (ver punto 6). |
| Parámetros predecibles | El atacante no puede construir una petición válida. **Esto es exactamente lo que hace un token anti-CSRF**: agrega un parámetro secreto e impredecible que rompe la tercera condición. |

---

## 4. Atributo `SameSite` de las cookies

`SameSite` le indica al navegador **si debe enviar la cookie cuando la petición se origina en otro sitio** (cross-site). Ojo: "sitio" significa dominio registrable + esquema (`https://app.ejemplo.com` y `https://blog.ejemplo.com` son el **mismo sitio**, aunque sean orígenes distintos).

| Valor | Comportamiento | ¿Un `<form method="POST">` de otro sitio envía la cookie? |
|---|---|---|
| **Strict** | La cookie solo se envía en peticiones que salen del mismo sitio. Ni siquiera se manda al seguir un link desde otro sitio (por eso, si llegás desde un mail, aparecés como deslogueado en la primera carga). | **No** |
| **Lax** | No se envía en peticiones cross-site de fondo (imágenes, iframes, `fetch`, POST de formularios), **pero sí en navegaciones de nivel superior con métodos "seguros"** (GET): hacer clic en un link, `window.location = ...`, un `<form method="GET">`. Es el valor por defecto en Chrome/Edge cuando la cookie no declara `SameSite`. | **No** |
| **None** | Se envía siempre, incluso cross-site. Obliga a usar también `Secure` (solo HTTPS). Sirve para casos legítimos de terceros (widgets, SSO, iframes embebidos). | **Sí** → sin otra defensa, es vulnerable a CSRF |

> Detalle: Chrome tiene una excepción temporal ("Lax + POST"): durante los primeros 2 minutos de vida de una cookie **sin** `SameSite` explícito, permite que viaje en un POST cross-site de nivel superior. Si el atributo se pone explícitamente en `Lax`, esa excepción no aplica.

**¿Por qué `Lax` no alcanza si un endpoint modifica datos con GET?**

Porque `Lax` **sí manda la cookie en navegaciones GET de nivel superior**. Si la app tiene algo como:

```
GET https://mibanco.com/transferir?destino=atacante&monto=1000
```

el atacante solo necesita que la víctima navegue a esa URL:

```html
<script>window.location = "https://mibanco.com/transferir?destino=atacante&monto=1000";</script>
<!-- o un link, o <form method="GET"> autoenviado -->
```

Es una navegación de nivel superior con método GET, así que el navegador adjunta la cookie `Lax` y la acción se ejecuta. `Lax` supone que **GET no tiene efectos secundarios** (que es lo que dice la semántica de HTTP). Si la app no respeta eso, la protección se cae. Además, algunos frameworks aceptan `_method=POST` en la query string (method override), lo que tiene el mismo problema.

**Otras limitaciones de SameSite:** no protege contra ataques desde un subdominio del mismo sitio (un subdominio comprometido o con XSS cuenta como *same-site*), y depende de que el navegador lo implemente. Por eso OWASP lo considera una **defensa en profundidad**, no un reemplazo del token anti-CSRF.

---

## 5. Tokens anti-CSRF

La idea es agregar a cada petición que cambia estado un **valor secreto e impredecible** que el atacante no puede conocer. Así se rompe la condición 3.

### 5.1 Synchronizer Token Pattern (con estado)

| Paso | Detalle |
|---|---|
| **¿Quién lo genera?** | El **servidor**, con un generador criptográficamente seguro (por ejemplo, 128+ bits aleatorios). Puede ser uno por sesión o uno por petición. |
| **¿Dónde se guarda?** | En la **sesión del lado del servidor**, asociado al usuario. |
| **¿Cómo lo manda el cliente?** | El servidor lo incluye en el HTML (campo oculto `<input type="hidden" name="csrf_token" value="...">` o en un `<meta>`). El cliente lo devuelve en el cuerpo del formulario o en un header personalizado (`X-CSRF-Token`) en peticiones AJAX. |
| **Validación** | El servidor compara el token recibido con el guardado en la sesión (en tiempo constante). Si falta o no coincide, rechaza la petición (403). |

No conviene mandarlo en la URL (GET), porque queda en logs, historial y el header `Referer`.

### 5.2 Double Submit Cookie (sin estado)

| Paso | Detalle |
|---|---|
| **¿Quién lo genera?** | El **servidor** (en la versión recomendada). |
| **¿Dónde se guarda?** | En una **cookie** del cliente (sin `HttpOnly`, porque el JavaScript propio la tiene que poder leer). El servidor no guarda nada en la sesión. |
| **¿Cómo lo manda el cliente?** | El JS de la app lee la cookie y copia el valor en un **header** (`X-CSRF-Token`) o en un campo del formulario. La petición lleva el token **dos veces**: en la cookie (automático) y en el header/cuerpo (explícito). |
| **Validación** | El servidor compara ambos valores. Si coinciden, acepta. |

**Versión recomendada: Signed Double Submit Cookie.** La versión "ingenua" es débil: si el atacante logra **escribir** una cookie en el dominio (desde un subdominio comprometido, o por HTTP sin `Secure`), puede fijar la cookie y el parámetro con el mismo valor. Para evitarlo, el token se firma con HMAC y se ata a la sesión: `token = HMAC(secreto_servidor, id_sesión + valor_aleatorio)`. Además conviene usar el prefijo `__Host-` en el nombre de la cookie, para que un subdominio no la pueda pisar.

### 5.3 ¿Por qué el sitio atacante no puede leer el token? (Same-Origin Policy)

La **Same-Origin Policy (SOP)** del navegador impide que el código de `atacante.com`:

- **lea la respuesta** de una petición a `mibanco.com`. Puede *enviarla* (formulario, `fetch` con `no-cors`), pero no ver el HTML donde está el token.
- **lea las cookies** de `mibanco.com` (`document.cookie` solo muestra las del propio origen).
- **acceda al DOM** de una pestaña o `iframe` de otro origen.

Además, para mandar un **header personalizado** como `X-CSRF-Token` hacia otro origen, el navegador primero hace un **preflight CORS** (`OPTIONS`), y si el servidor no autoriza explícitamente a `atacante.com`, la petición real nunca sale.

Resultado: el atacante puede hacer que el navegador **envíe** cookies, pero no puede **conocer** el token para ponerlo en el formulario o en el header. La petición llega sin token (o con uno incorrecto) y se rechaza.

> Esto depende de que CORS esté bien configurado. Un `Access-Control-Allow-Origin` que refleja cualquier origen junto con `Access-Control-Allow-Credentials: true` le permitiría al atacante leer respuestas, y con ellas el token.

---

## 6. JWT y CSRF

### JWT en el header `Authorization: Bearer <token>` → **No es vulnerable a CSRF** (en principio)

- El navegador **nunca agrega solo** el header `Authorization` con un Bearer token. Lo tiene que poner el JavaScript de la aplicación en cada petición.
- El sitio atacante no puede leer el token, que está en memoria o en el `localStorage` / `sessionStorage` de *otro origen* (SOP).
- Un formulario HTML no puede agregar headers, y un `fetch` cross-origin con `Authorization` dispara un preflight CORS.
- Entonces **falta la condición 2** (credenciales que viajan solas): la petición falsificada llega sin autenticar y se rechaza con 401.

Salvedades:
- Si la API **también** acepta la sesión por cookie (por ejemplo, como "respaldo"), vuelve a ser vulnerable.
- Guardar el JWT en `localStorage` elimina CSRF pero lo **expone a XSS**: cualquier script inyectado lo puede robar y usar desde afuera. Se cambia un riesgo por otro.

### El mismo JWT guardado en una cookie → **Sí es vulnerable a CSRF**

- A CSRF no le importa el **formato** de la credencial (cookie de sesión opaca, JWT u otra cosa) sino **cómo viaja**. Si está en una cookie, el navegador la adjunta automáticamente en peticiones a ese dominio y se cumplen las tres condiciones.
- El servidor valida la firma del JWT, que es auténtica porque es el token real de la víctima, y ejecuta la acción.
- `HttpOnly` **no ayuda contra CSRF**: evita que JS lea la cookie (protege contra robo por XSS), pero el navegador la sigue enviando.
- Mitigación: `SameSite=Lax` o `Strict` + token anti-CSRF (por ejemplo, Signed Double Submit) + verificación de los headers `Origin` / `Sec-Fetch-Site` + no hacer cambios de estado con GET.

---

## 7. ¿Un XSS permite saltear un token anti-CSRF?

**Sí. Un XSS anula todas las defensas contra CSRF.**

Las defensas anti-CSRF se basan en que el atacante está **fuera del origen** y la SOP no lo deja leer nada. Con XSS, el código del atacante se ejecuta **dentro** del origen legítimo (`mibanco.com`), así que tiene los mismos privilegios que el JavaScript de la aplicación:

1. **Lee el token** del DOM (`<input type="hidden">`, `<meta name="csrf-token">`) o de la cookie del Double Submit (que no puede ser `HttpOnly`).
2. Si el token no está en la página actual, **pide otra página** con `fetch('/perfil')` y lo saca de la respuesta. Es una petición del mismo origen, así que la SOP lo permite.
3. **Manda la petición maliciosa** con el token correcto, la cookie de sesión y, si hace falta, los headers personalizados. Para el servidor es idéntica a una legítima.
4. **SameSite tampoco sirve**: la petición sale del mismo sitio, así que la cookie se envía aunque sea `Strict`. Lo mismo con la verificación de `Origin`/`Referer`: el origen es el correcto.

Esquema:

```js
// Código inyectado por XSS, ejecutándose en https://mibanco.com
const html  = await (await fetch('/configuracion')).text();
const token = html.match(/name="csrf_token" value="([^"]+)"/)[1];
await fetch('/cambiar-email', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: `email=atacante@evil.com&csrf_token=${token}`
});
```

**Conclusión:** el token anti-CSRF protege contra peticiones que vienen de **otros sitios**, no contra código malicioso que ya corre **en el propio sitio**. Por eso hay que eliminar el XSS: codificar la salida según el contexto, validar la entrada, usar Content Security Policy (CSP) y cookies `HttpOnly`. Para acciones críticas (cambiar contraseña, transferencias) conviene pedir una **reautenticación o un segundo factor**, que un script no puede completar sin interacción del usuario.

---

