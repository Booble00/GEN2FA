# Changelog

Los cambios relevantes de GEN2FA se documentan en este archivo.

## [0.10.0] - 2026-12-24

### Añadido

- Importación de exportaciones Aegis JSON protegidas con contraseña.
- Importación de exportaciones 2FAS `.2fas` protegidas con contraseña.
- Desbloqueo de copias cifradas y vista previa sin exponer semillas OTP al frontend.
- Solicitud de contraseña nuevamente antes de confirmar la importación cifrada.
- Verificación SHA-256 del archivo de origen entre la vista previa y la confirmación.
- Límites explícitos para archivos, lotes, cuentas, contraseñas y parámetros scrypt.
- Pruebas de interoperabilidad con fixtures de Aegis y 2FAS.
- Pruebas de contraseña incorrecta, reintento, integridad, archivo modificado y cancelación.
- Documentación de seguridad para importaciones cifradas y tratamiento de secretos.

### Seguridad

- Descifrado Aegis en memoria con scrypt y AES-256-GCM.
- Validación del slot Aegis protegido por contraseña y límites de recursos para scrypt.
- Descifrado 2FAS con PBKDF2-HMAC-SHA256 y AES-256-GCM.
- Autenticación del bloque `reference` de 2FAS antes de procesar los servicios.
- Limpieza best-effort de buffers mutables con `runtime.KeepAlive`.
- Limpieza de buffers ciphertext, claves derivadas y datos descifrados bajo control de Go.
- Invalidación de referencias pendientes después de cancelar una importación.
- Reprocesamiento del archivo y verificación de su huella antes de persistir cuentas.

### Compatibilidad y límites

- Aegis: se admiten exportaciones que incluyan un slot de contraseña compatible. Los slots exclusivamente biométricos o no compatibles no pueden desbloquearse mediante este flujo.
- 2FAS: se admiten los esquemas 1 a 4 reconocidos por el importador.
- Se importan únicamente tipos y parámetros OTP compatibles con el motor GEN2FA.
- Los servicios no compatibles se muestran en la vista previa y no se guardan.
- La limpieza de memoria es best-effort. Go, WebView2 y JavaScript pueden mantener copias internas de strings y otros datos que la aplicación no puede borrar físicamente de forma garantizada.

### Validación realizada durante el desarrollo

- `go test ./... -count=1`
- `go vet ./...`
- `git diff --check`
- `npm run build`
- Pruebas manuales de Aegis cifrado en `wails3 dev`.
- Pruebas manuales de 2FAS cifrado en `wails3 dev`.
- Pruebas de cancelación de importaciones Aegis y 2FAS.

La distribución de Windows x64 se compiló y se verificó mediante instalación local de esta versión. Las distribuciones para macOS, iOS y Linux no se han construido ni probado como parte de esta validación.