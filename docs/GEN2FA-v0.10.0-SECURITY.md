# GEN2FA v0.10.0 — Revisión de seguridad de importaciones cifradas

**Estado:** documentación de la rama de desarrollo. No representa una certificación ni una auditoría externa.

## 1. Alcance

Este documento describe los controles y limitaciones de los flujos de importación de archivos de GEN2FA:

- Aegis JSON, cifrado y sin cifrar.
- 2FAS `.2fas`, cifrado y sin cifrar.
- Lectura, vista previa, desbloqueo, confirmación y cancelación.
- Tratamiento de contraseñas, semillas OTP y buffers temporales.

La bóveda continúa utilizando el mecanismo de cifrado y persistencia propio de GEN2FA. Esta documentación no pretende sustituir su análisis independiente.

## 2. Límites de entrada

El importador aplica límites para reducir el riesgo de archivos malformados o diseñados para consumir recursos excesivos:

| Recurso | Límite |
|---|---:|
| Tamaño máximo por archivo | 12 MiB |
| Archivos por lote | 128 |
| Cuentas por lote | 2000 |
| Contraseña de importación | 1024 bytes |
| Slots de contraseña Aegis | 16 |
| Memoria máxima admitida para scrypt | 128 MiB |
| Coste de trabajo máximo de scrypt (`N × r × p`) | 4 Mi |

Los límites se comprueban antes o durante el procesamiento correspondiente. El límite de memoria scrypt se aplica a los parámetros del slot, no al consumo total de memoria del proceso.

La lectura usa un archivo regular, comprueba el archivo abierto y limita la cantidad de bytes leídos. Los formatos y extensiones admitidos se validan antes del análisis.

## 3. Aegis cifrado

### Formato y compatibilidad

GEN2FA reconoce el contenedor Aegis de versión 1 y las versiones de base de datos 1 a 3 admitidas por el parser.

El flujo de contraseña utiliza slots Aegis de tipo 1. Un archivo que solo contenga slots biométricos, raw o no compatibles no puede desbloquearse mediante este procedimiento.

### Cifrado y derivación de clave

- Derivación: scrypt con los parámetros contenidos en el slot.
- Los valores de `N`, `r` y `p` se validan y limitan antes de derivar la clave.
- El slot de contraseña se descifra con AES-256-GCM.
- La base de datos se descifra con AES-256-GCM mediante la clave maestra obtenida del slot.
- El nonce y el tag de la base de datos se procesan conforme al contenedor Aegis.

El tag GCM se autentica antes de aceptar la base de datos descifrada. Una contraseña incorrecta o una modificación del ciphertext impide completar la autenticación.

## 4. 2FAS cifrado

### Formato y compatibilidad

GEN2FA reconoce las versiones de esquema 1 a 4 admitidas por el descifrador.

El campo `servicesEncrypted` contiene tres segmentos Base64 separados por dos puntos:

```text
ciphertext:sal:IV
```

El campo `reference` contiene otro bloque cifrado con la misma estructura y su propio IV. Se usa para autenticar la clave derivada antes de procesar la colección de servicios.

### Derivación y cifrado

- KDF: PBKDF2-HMAC-SHA256.
- Iteraciones: 10 000.
- Longitud de clave derivada: 32 bytes.
- Tamaño de sal: 256 bytes.
- IV AES-GCM: 12 bytes.
- Tag de autenticación GCM: 16 bytes, incluido en los bytes cifrados.

El descifrador valida la estructura de ambos bloques y comprueba que las sales coinciden. Después deriva la clave, autentica `reference` y compara su texto claro con el valor estático esperado por el formato. Solo entonces descifra `servicesEncrypted`.

Una contraseña incorrecta, un tag inválido o una modificación de los datos provoca el rechazo de la importación.

### Tipos de autenticador

La importación utiliza el parser 2FAS existente y las reglas de compatibilidad de GEN2FA. Los servicios TOTP/HOTP que no cumplan las reglas de parámetros admitidos se muestran como no compatibles y no se guardan.

No se amplía automáticamente el motor OTP para aceptar tipos, algoritmos o longitudes que no soporta.

## 5. Integridad entre vista previa y confirmación

El proceso de importación sigue estas etapas:

1. Se selecciona un archivo local.
2. Se valida su extensión, tipo de archivo y tamaño.
3. Se calcula una huella SHA-256.
4. Si el archivo está cifrado, se presenta una entrada de contraseña y se genera una vista previa de metadatos.
5. Los secretos OTP no se devuelven a React.
6. La contraseña se solicita nuevamente antes de confirmar.
7. El archivo se vuelve a leer y su SHA-256 se compara con el valor de la vista previa.
8. Se descifra y analiza de nuevo el contenido seleccionado.
9. Se validan duplicados, parámetros y capacidad de la bóveda.
10. Las cuentas se guardan mediante una actualización de la bóveda cifrada.

Si el archivo cambió, la vista previa expiró, la contraseña no es correcta o la validación falla, no se completa la persistencia.

## 6. Cancelación

`CancelImport()` invalida el lote y elimina las referencias pendientes del servicio.

Las pruebas de cancelación comprueban que una vista previa previamente desbloqueada no puede volver a utilizarse para desbloquear o confirmar una importación después de cancelar, y que la bóveda no cambia.

La cancelación no es una interrupción criptográfica instantánea. Si una operación de derivación de clave o descifrado ya está ejecutándose, puede terminar su trabajo en memoria; las comprobaciones posteriores de estado impiden continuar con una vista previa invalidada o confirmar una importación cancelada.

## 7. Tratamiento y limpieza de memoria

### Buffers mutables

Los buffers `[]byte` bajo control de la aplicación se limpian mediante escritura de ceros. Los limpiadores utilizan `runtime.KeepAlive` para mantener la referencia viva hasta después de la operación de limpieza.

Se limpian, cuando están bajo control de los módulos de importación:

- Contraseñas convertidas temporalmente a `[]byte`.
- Claves derivadas.
- Claves maestras temporales.
- Nonces, tags, sales y ciphertext decodificados cuando ya no se necesitan.
- Datos descifrados.
- Buffers JSON temporales y colecciones de servicios en formato `json.RawMessage`.

### Cadenas y memoria administrada

Go representa las cadenas como valores inmutables. React y JavaScript también utilizan strings inmutables. Por esta razón:

- Asignar `""` o eliminar una entrada de un mapa limpia la referencia lógica, no garantiza el borrado físico de sus bytes.
- La contraseña recibida como argumento de una llamada Wails puede permanecer en memoria administrada hasta que el runtime la libere.
- Las semillas almacenadas en campos `string` de estructuras Go no se pueden borrar físicamente con una asignación vacía.
- El runtime, el recolector de basura, las bibliotecas criptográficas y WebView2 pueden crear copias internas que la aplicación no controla.

La limpieza aplicada es **best-effort**, reduce el tiempo de exposición de buffers mutables y no constituye una garantía de borrado físico de toda la memoria.

### Interfaz

La interfaz elimina la contraseña del estado después de un desbloqueo correcto y solicita que se introduzca nuevamente antes de confirmar. También limpia el estado de contraseña al cerrar o cancelar el diálogo y después del intento de confirmación.

Esto no permite garantizar el borrado físico de las copias internas de strings del motor JavaScript.

## 8. Datos locales y registros

Los archivos se procesan localmente en el equipo. El flujo de importación descrito no requiere subir el archivo ni sus semillas a un servicio remoto.

Las contraseñas, claves derivadas, URI OTP y semillas no deben incluirse en logs, mensajes de error, telemetría ni capturas de diagnóstico.

Los mensajes de error del importador deben limitarse a información operativa y no incluir contenido descifrado.

Los archivos exportados sin cifrar deben tratarse como secretos equivalentes a las semillas OTP originales.

## 9. Pruebas de seguridad incluidas

Las pruebas de migración y servicio cubren:

- Descifrado de fixture Aegis y 2FAS.
- Contraseña incorrecta.
- Reintentos después de una contraseña incorrecta.
- Autenticación GCM y modificación de ciphertext.
- Validación del bloque `reference` de 2FAS.
- Rechazo de campos cifrados malformados.
- Límites y versiones de formatos.
- Detección de archivo modificado entre vista previa y confirmación.
- Cancelación e invalidación de vistas previas.
- Ausencia de cambios en la bóveda cuando se rechaza una importación.

La suite general también prueba el almacenamiento cifrado, la persistencia y el motor OTP.

Comandos de validación:

```powershell
go test ./... -count=1
go vet ./...
git diff --check

Push-Location .\frontend
npm run build
Pop-Location
```

Las pruebas automatizadas no equivalen a una auditoría externa ni cubren todas las combinaciones posibles de archivos hostiles, condiciones de carrera, copias internas de memoria o fallos del sistema operativo.

## 10. Limitaciones conocidas

- El borrado físico de strings y de copias internas de memoria no está garantizado.
- La cancelación invalida el lote, pero no interrumpe de inmediato un KDF que ya esté ejecutándose.
- La compatibilidad se limita a versiones, slots, tipos OTP y parámetros explícitamente admitidos.
- Una copia cifrada no sustituye una copia de seguridad verificada de la bóveda.
- La publicación de v0.10.0 requiere una revisión final del repositorio y la validación del instalador de Windows en un entorno limpio.

## 11. Estado de validación de desarrollo

Durante el desarrollo de esta rama se han ejecutado satisfactoriamente:

- `go test ./... -count=1`
- `go vet ./...`
- `git diff --check`
- `npm run build`
- Pruebas manuales de importación cifrada Aegis y 2FAS en `wails3 dev`.
- Pruebas de cancelación, contraseña incorrecta, reintento e integridad.

Estos resultados describen las verificaciones realizadas en el entorno de desarrollo del proyecto. No constituyen una certificación de seguridad ni una validación de todas las plataformas y paquetes de distribución.