# GEN2FA

**Versión 0.11.0.**

GEN2FA es una aplicación de escritorio para administrar códigos de autenticación en dos pasos (2FA) mediante una bóveda local cifrada. Está construida con Go, Wails 3, React y TypeScript.

Repositorio: <https://github.com/Booble00/GEN2FA>

> **Estado del proyecto:** la compilación, ejecución e instalación de Windows se han verificado en el entorno de desarrollo del proyecto. La configuración de otros sistemas operativos no implica que esas distribuciones estén construidas o probadas.

## Características

### Bóveda local

- Creación de una bóveda protegida por contraseña maestra.
- Clave de recuperación independiente.
- Bloqueo y desbloqueo de la bóveda.
- Almacenamiento cifrado de las cuentas y sus parámetros OTP.
- Cambio de contraseña maestra.
- Validación de los datos antes de guardar cambios.

La clave de recuperación se muestra durante la configuración inicial. GEN2FA no puede volver a mostrarla después; debe guardarse en un lugar seguro y separado de la bóveda.

### Códigos de autenticación

- TOTP basado en tiempo y HOTP basado en contador.
- Algoritmos HMAC-SHA1, HMAC-SHA256 y HMAC-SHA512.
- Códigos de 6 u 8 dígitos.
- Parámetros TOTP y contador HOTP asociados a cada cuenta.
- Importación de URI `otpauth://`.

### Organización de cuentas

- Nombre personalizado e icono por cuenta.
- Reordenación manual.
- Favoritos.
- Grupos personalizados con nombre e icono.
- Etiquetas por cuenta.
- Organización y operaciones en lote para varias cuentas.

## Centro de migración e importación

GEN2FA permite importar imágenes QR y exportaciones locales de otros autenticadores. La vista previa muestra metadatos de las cuentas, no las semillas secretas.

### Importación desde QR

- QR estándar con URI `otpauth://`.
- QR de migración de Google Authenticator (`otpauth-migration://`).
- Lectura de imágenes PNG, JPEG y GIF.
- Importaciones de Google divididas en varias partes: deben seleccionarse todas las partes necesarias para completar la exportación.

### Importación desde archivos

- **Aegis:** JSON sin cifrar y exportaciones JSON cifradas con contraseña.
- **2FAS:** archivos `.2fas` sin cifrar y exportaciones cifradas con contraseña.
- Bitwarden JSON y CSV.
- LastPass Authenticator JSON.
- Raivo JSON descifrado.
- Archivos TXT que contienen URI `otpauth`.

Las exportaciones cifradas compatibles se desbloquean localmente. GEN2FA solicita la contraseña para generar la vista previa y vuelve a solicitarla antes de guardar las cuentas seleccionadas.

La compatibilidad con Aegis cifrado requiere un slot protegido por contraseña. Las copias que solo utilizan mecanismos biométricos o slots no compatibles no se pueden desbloquear mediante este flujo.

Para 2FAS cifrado se admiten las versiones de esquema 1 a 4 reconocidas por el importador. La compatibilidad de cada cuenta depende de los tipos y parámetros OTP que admite GEN2FA.

Los servicios que contienen parámetros no compatibles se muestran como no compatibles y no se importan.

### Límites del importador de archivos

- Tamaño máximo por archivo: 12 MiB.
- Máximo de archivos por lote: 128.
- Máximo de cuentas por lote: 2000.
- Tamaño máximo de contraseña de importación: 1024 bytes.

Estos límites se aplican además de las validaciones estructurales y criptográficas propias de cada formato.

### Detección de duplicados

La vista previa clasifica los resultados antes de guardarlos:

- Los duplicados exactos se bloquean.
- Las posibles coincidencias se marcan para revisión y requieren selección expresa.
- Las cuentas nuevas se identifican como listas para importar.
- Los elementos no compatibles o no válidos no se importan.

Antes de confirmar, GEN2FA vuelve a leer los archivos y comprueba su huella SHA-256. Si un archivo cambió desde la vista previa, se rechaza la operación.

La importación confirmada se guarda en una única actualización de la bóveda cifrada.

Los archivos de exportación pueden contener semillas en texto claro. Deben mantenerse protegidos y eliminarse cuando ya no sean necesarios.

## Copias de seguridad y restauración

- Creación y administración de copias cifradas.
- Importación y exportación de copias GEN2FA con extensión `.g2fabak`.
- Restauración mediante contraseña maestra o clave de recuperación.
- Validación de la copia y sus datos antes de sustituir la bóveda.
- Creación de una copia de seguridad de la bóveda actual antes de completar una restauración.

Una copia cifrada no sustituye la necesidad de conservar la contraseña maestra o la clave de recuperación correspondiente.

## Controles de seguridad

- Bloqueo manual de la bóveda.
- Configuración de bloqueo por inactividad y al perder el foco de la ventana.
- Configuración de limpieza del portapapeles después de copiar un código.
- Procesamiento local de las imágenes y archivos en los flujos descritos.
- Las vistas previas de importación no muestran ni devuelven las semillas secretas.
- Validación del contenido y límites de los archivos antes de procesarlos.
- Verificación de integridad del archivo entre la vista previa y la confirmación.
- Limpieza best-effort de buffers mutables de memoria bajo control de Go.

La limpieza de memoria no garantiza el borrado físico de todas las copias de secretos. Consulta `docs/GEN2FA-v0.10.0-SECURITY.md`.

## Requisitos

### Para utilizar la aplicación en Windows

- Windows compatible con la aplicación de escritorio Wails.
- WebView2 Runtime.
- El ejecutable de Windows generado por la compilación del proyecto.

### Para desarrollar y compilar

- Go 1.26.0 o posterior, de acuerdo con `go.mod`.
- Node.js y npm compatibles con la versión declarada en `frontend/package.json`.
- Wails 3 CLI, versión 3.0.0.
- Herramientas de compilación de Go para Windows.

Las versiones utilizadas durante la verificación incluyen Go 1.27.3, Node.js 24, npm 11 y Wails 3.0.0.

## Uso en Windows

1. Ejecuta `GEN2FA.exe`.
2. En el primer inicio, crea la bóveda y define una contraseña maestra.
3. Guarda la clave de recuperación que se muestra durante la configuración inicial. No la guardes junto al archivo de la bóveda.
4. Desbloquea la bóveda para consultar, añadir y organizar tus autenticadores.
5. Crea y conserva copias cifradas de forma periódica.

La ubicación de datos de usuario utilizada por la aplicación en Windows es:

```text
%APPDATA%\GEN2FA\
```

El archivo de la bóveda se denomina:

```text
vault.g2fa
```

No elimines esta carpeta al actualizar la aplicación. Antes de reinstalar Windows, cambiar de equipo o realizar operaciones de mantenimiento, crea y comprueba una copia cifrada de la bóveda.

## Compilación desde el código fuente

Abre PowerShell en la raíz del repositorio.

### 1. Descargar dependencias de Go

```powershell
go mod tidy
```

### 2. Instalar dependencias del frontend

```powershell
Push-Location .\frontend
npm install
npm run build
Pop-Location
```

### 3. Ejecutar las pruebas de Go

```powershell
go test -count=1 ./...
go vet ./...
```

### 4. Comprobar el formato de los cambios

```powershell
git diff --check
```

### 5. Compilar para Windows

```powershell
wails3 task windows:build
```

El ejecutable se genera en:

```text
bin\GEN2FA.exe
```

Para comprobar que existe y obtener su huella SHA-256:

```powershell
if (!(Test-Path .\bin\GEN2FA.exe)) {
    throw "No se encontró bin\GEN2FA.exe"
}

Get-Item .\bin\GEN2FA.exe |
    Select-Object FullName, Length, LastWriteTime

Get-FileHash .\bin\GEN2FA.exe -Algorithm SHA256
```

### 6. Ejecutar en modo desarrollo

```powershell
wails3 dev
```

## Estructura del proyecto

```text
GEN2FA/
├── build/                   # Configuración y recursos de compilación
├── docs/                    # Documentación técnica y de seguridad
├── frontend/
│   ├── src/                 # Interfaz React y TypeScript
│   └── bindings/             # Bindings generados por Wails
├── internal/
│   ├── backupfile/          # Formato y validación de copias
│   ├── migration/            # Adaptadores y descifrado de importaciones
│   ├── otp/                  # Generación y validación OTP
│   ├── sessionidle/          # Gestión de inactividad
│   ├── vaultcrypto/          # Cifrado y recuperación de la bóveda
│   └── vaultstore/           # Persistencia local
├── backupservice.go         # Copias y restauración
├── fileimportservice.go     # Importación desde archivos
├── fileimportservice_encrypted.go
├── qrimportservice.go       # Importación desde imágenes QR
├── securityservice.go       # Preferencias y controles de seguridad
├── vaultservice.go          # Ciclo de vida y operaciones de bóveda
├── vaultgroups.go           # Grupos y etiquetas
├── vaultbulk.go             # Operaciones por lote
├── main.go                  # Inicio de Wails
└── go.mod                   # Módulo y dependencias de Go
```

Los archivos de `frontend/bindings/` son generados por Wails. Regénéralos cuando cambien los servicios o modelos de Go. No mantengas cambios manuales en esos archivos.

## Pruebas

La suite incluye pruebas para:

- Generación y validación TOTP/HOTP.
- Cifrado, recuperación y almacenamiento de la bóveda.
- Creación, importación, exportación y restauración de copias.
- Importación QR y migración de Google Authenticator.
- Importación Aegis cifrada y sin cifrar.
- Importación 2FAS cifrada y sin cifrar.
- Contraseñas incorrectas, reintentos y autenticación de datos cifrados.
- Detección de cambios de archivos entre vista previa y confirmación.
- Cancelación de importaciones cifradas.
- Detección de duplicados.
- Grupos, etiquetas, favoritos y operaciones en lote.
- Preferencias y controles de seguridad.

Ejecuta la suite completa con:

```powershell
go test -count=1 ./...
```

Ejecuta también:

```powershell
go vet ./...
```

## Seguridad y buenas prácticas

- Utiliza una contraseña maestra robusta y única.
- Conserva la clave de recuperación fuera del equipo y separada de la bóveda.
- Guarda copias cifradas en un destino seguro y comprueba periódicamente que puedes restaurarlas.
- No compartas capturas, archivos de exportación ni registros que puedan contener secretos.
- Trata los archivos de exportación como información sensible, incluso cuando estén cifrados.
- Antes de importar, revisa cuidadosamente las cuentas nuevas y las que aparecen marcadas para revisión.
- Bloquea la bóveda cuando termines de utilizarla, especialmente en equipos compartidos.
- No consideres la eliminación de un archivo como sustituto de una copia de seguridad verificada.

## Estado de v0.11.0

La rama de desarrollo v0.11.0 incorpora gestión de múltiples bóvedas cifradas independientes, creación recuperable, cambio seguro entre bóvedas, renombrado y eliminación individual o múltiple.

El almacenamiento añade reconciliación de operaciones interrumpidas, validación de rutas durante el descubrimiento del catálogo y rechazo de enlaces simbólicos y junctions de Windows en las rutas protegidas.

La versión 0.11.0 está publicada como distribución para Windows, con instalador y paquete portable. El código está etiquetado como v0.11.0 y su integración en main está pendiente de revisión y aprobación del Pull Request.
