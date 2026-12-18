# GEN2FA v0.4.1 — Integración de autenticadores TOTP/HOTP

## Objetivo

Conectar el motor OTP validado en v0.4.0 a la bóveda cifrada existente, sin cambiar el identificador de bóveda, la clave de datos (DEK), la contraseña maestra ni el mecanismo de recuperación.

## Cambios principales

- `vaultcrypto.OpenWithPasswordAndKey` y `OpenWithRecoveryCodeAndKey` devuelven el contenido descifrado y la DEK. La DEK se conserva únicamente en el servicio Go mientras la bóveda está desbloqueada.
- `vaultcrypto.EncryptPayloadWithKey` cifra un payload actualizado con la misma DEK y un nonce AES-GCM nuevo. Conserva los wraps de contraseña y recuperación.
- `vaultstore.ReplaceAtomic` escribe a un temporal restringido en el mismo directorio y reemplaza el archivo de la bóveda de forma atómica. En Windows usa `MoveFileEx` con `REPLACE_EXISTING` y `WRITE_THROUGH`.
- `VaultService` incorpora alta, importación de URI, listado sin semillas, eliminación, favoritos y avance explícito del contador HOTP.
- El servicio detecta si el archivo cifrado cambió externamente desde que se desbloqueó y rechaza la escritura para evitar sobrescribir cambios externos.
- React recibe metadatos y códigos actuales, nunca el campo `secret` de las cuentas.

## Compatibilidad de la bóveda existente

Se conserva `schema_version: 1`. Las bóvedas v0.3.0 con `accounts: []` son compatibles sin migración. La primera modificación de una cuenta actualiza únicamente el ciphertext y el nonce de datos; conserva la clave de datos envuelta por contraseña y recuperación.

No se debe eliminar ni recrear `vault.g2fa` para instalar esta versión.

## Almacenamiento

En Windows el archivo permanece en:

`%APPDATA%\GEN2FA\vault.g2fa`

La bóveda contiene el payload completo cifrado con AES-256-GCM. El payload incluye las semillas Base32 normalizadas y metadatos de cada cuenta.

## API del servicio

- `ListAccounts() ([]AccountView, error)` — devuelve códigos actuales y datos de presentación; no devuelve semillas.
- `AddAccount(kind, issuer, accountName, secret, algorithm, digits, period, counter)` — crea TOTP/HOTP desde los parámetros manuales.
- `ImportOTPAuthURI(rawURI)` — analiza `otpauth://` en Go y guarda la cuenta.
- `SetAccountFavorite(id, favorite)` — actualiza favorito.
- `DeleteAccount(id)` — elimina la cuenta.
- `AdvanceHOTP(id)` — avanza explícitamente un contador HOTP. Listar o ver una cuenta nunca consume un contador.

## Tratamiento de información sensible

La semilla se introduce manualmente o mediante el URI pegado en el formulario. Durante el envío existe transitoriamente en memoria de la interfaz y en los argumentos de la llamada Wails; no se guarda en `localStorage`, no se escribe en logs y no se devuelve desde Go al frontend después de guardarla. El backend conserva el secreto únicamente dentro del payload cifrado y de las estructuras de sesión en memoria.

La interfaz recibe el código OTP actual, porque necesita mostrarlo. El portapapeles usa Clipboard API del WebView2 y un fallback local; esta versión todavía no implementa limpieza automática del portapapeles.

Go no garantiza el borrado físico de todas las copias de strings ni de memoria interna del runtime. El servicio hace limpieza best-effort de los buffers de bytes bajo su control.

## Pruebas incluidas

- Re-cifrado con la misma DEK y apertura posterior con contraseña y recuperación.
- Rechazo de claves de datos con longitud incorrecta.
- Reemplazo atómico de archivo cifrado y rechazo de destinos inexistentes/no regulares.
- Alta y persistencia de TOTP.
- Verificación de que `AccountView` y el archivo cifrado no exponen la semilla en claro.
- Favoritos, eliminación y re-apertura con contraseña/recuperación.
- HOTP no avanza al listar; solo avanza mediante `AdvanceHOTP`.
- Importación de URI `otpauth://`.
- Detección de cambios externos en el archivo durante una sesión desbloqueada.

## Limitaciones explícitas de v0.4.1

- La importación es por URI pegado; el escaneo de QR desde imagen/cámara va en una versión posterior.
- No incluye edición de una cuenta existente, grupos ni etiquetas.
- No implementa bloqueo automático por inactividad.
- No implementa borrado automático del portapapeles.
- Los cambios de cuenta se guardan inmediatamente; no hay una cola de cambios pendientes.
- La seguridad de los secretos en memoria depende de las limitaciones del runtime Go y WebView2.
