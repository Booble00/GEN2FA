# GEN2FA

**GEN2FA 0.8.0** es una aplicación de escritorio para administrar códigos de autenticación en dos pasos (2FA) mediante una bóveda local cifrada. Está construida con Go, Wails 3, React y TypeScript.

Repositorio: <https://github.com/Booble00/GEN2FA>

> **Estado del proyecto:** la compilación de Windows y la apertura del ejecutable `bin/GEN2FA.exe` se han verificado en el entorno de desarrollo del proyecto. La configuración de otros paquetes o sistemas operativos no implica que esas distribuciones hayan sido probadas.

## Características

### Bóveda local

- Creación de una bóveda protegida por contraseña maestra.
- Clave de recuperación independiente para recuperar el acceso.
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

### Centro de migración e importación

GEN2FA puede analizar imágenes QR y exportaciones locales de otros autenticadores. La vista previa muestra metadatos de las cuentas, no las semillas secretas.

**Importación desde QR:**

- QR estándar con URI `otpauth://`.
- QR de migración de Google Authenticator (`otpauth-migration://`).
- Lectura de imágenes PNG, JPEG y GIF.
- Importaciones de Google divididas en varias partes: deben seleccionarse todas las partes necesarias para completar la exportación.

**Importación desde archivos:**

- Aegis JSON sin cifrar.
- 2FAS sin contraseña.
- Bitwarden JSON y CSV.
- LastPass Authenticator JSON.
- Raivo JSON descifrado.
- Archivos TXT que contienen URI `otpauth`.

Las exportaciones protegidas por contraseña que el importador no puede descifrar se marcan como no compatibles. En particular, GEN2FA no debe considerarse capaz de abrir automáticamente cualquier archivo de exportación de terceros.

#### Detección de duplicados

La vista previa clasifica los resultados antes de guardarlos:

- Los duplicados exactos se bloquean.
- Las posibles coincidencias se marcan para revisión y requieren selección expresa.
- Las cuentas nuevas se identifican como listas para importar.
- Los elementos no compatibles o no válidos no se importan.

La importación confirmada se guarda en una única actualización de la bóveda. Si un archivo de origen contiene semillas en texto claro, debe mantenerse protegido y eliminarse de forma segura cuando ya no sea necesario.

### Copias de seguridad y restauración

- Creación y administración de copias cifradas.
- Importación y exportación de copias GEN2FA con extensión `.g2fabak`.
- Restauración mediante contraseña maestra o clave de recuperación.
- Validación de la copia y de sus datos antes de sustituir la bóveda.
- Creación de una copia de seguridad de la bóveda actual antes de completar una restauración.

Una copia cifrada no sustituye la necesidad de conservar la contraseña maestra o la clave de recuperación correspondiente.

### Controles de seguridad

- Bloqueo manual de la bóveda.
- Configuración de bloqueo por inactividad y al perder el foco de la ventana.
- Configuración de limpieza del portapapeles después de copiar un código.
- Procesamiento local de las imágenes y archivos en los flujos de importación descritos.
- Las vistas previas de importación no muestran ni devuelven las semillas secretas.

## Requisitos

### Para utilizar la aplicación en Windows

- Windows compatible con la aplicación de escritorio Wails y WebView2.
- El ejecutable de Windows generado por la compilación del proyecto.

### Para desarrollar y compilar

- Go **1.26.0 o posterior**, de acuerdo con `go.mod`.
- Node.js y npm compatibles con la versión de Vite declarada en `frontend/package.json`.
- Wails 3 CLI, versión **3.0.0**.
- Herramientas de compilación de Go para Windows.

Las versiones utilizadas durante la verificación de este proyecto incluyen Go 1.27.3, Node.js 24, npm 11 y Wails 3.0.0.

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
cd .\frontend
npm install
npm run build
cd ..
```

### 3. Ejecutar las pruebas de Go

Desde la raíz del repositorio:

```powershell
go test -count=1 ./...
```

### 4. Compilar para Windows

Desde la raíz del repositorio:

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

### 5. Ejecutar en modo desarrollo

La configuración del proyecto utiliza tareas Wails. Para iniciar el flujo de desarrollo configurado:

```powershell
wails3 dev
```

## Estructura del proyecto

```text
GEN2FA/
├── build/                  # Configuración y recursos de compilación
├── frontend/
│   ├── src/                # Interfaz React y TypeScript
│   └── bindings/            # Bindings generados por Wails; no editar manualmente
├── internal/
│   ├── backupfile/         # Formato y validación de copias
│   ├── migration/          # Adaptadores de importación y parser de Google
│   ├── otp/                # Generación y validación OTP
│   ├── vaultcrypto/        # Cifrado y recuperación de la bóveda
│   └── vaultstore/         # Persistencia local
├── backupservice.go        # Copias, importación, exportación y restauración
├── fileimportservice.go    # Importación desde archivos
├── qrimportservice.go      # Importación desde imágenes QR
├── securityservice.go      # Preferencias y controles de seguridad
├── vaultservice.go         # Ciclo de vida y operaciones de la bóveda
├── vaultgroups.go          # Grupos y etiquetas
├── vaultbulk.go            # Operaciones por lote
├── main.go                 # Inicio de la aplicación Wails
└── go.mod                  # Módulo y dependencias de Go
```

Los archivos de `frontend/bindings/` son generados por Wails. Regénéralos mediante las tareas de Wails cuando cambien los servicios o modelos de Go; no mantengas cambios manuales en esos archivos.

## Pruebas

El proyecto incluye pruebas para, entre otros aspectos:

- Generación y validación TOTP/HOTP.
- Cifrado, recuperación y almacenamiento de la bóveda.
- Creación, importación, exportación y restauración de copias.
- Importación QR y migración de Google Authenticator.
- Importación desde archivos y detección de duplicados.
- Grupos, etiquetas, favoritos y operaciones en lote.
- Preferencias y controles de seguridad.

Ejecuta la suite completa con:

```powershell
go test -count=1 ./...
```

## Seguridad y buenas prácticas

- Utiliza una contraseña maestra robusta y única.
- Conserva la clave de recuperación fuera del equipo y separada de la bóveda.
- Guarda copias cifradas en un destino seguro y comprueba periódicamente que puedes restaurarlas.
- No compartas capturas, archivos de exportación ni registros que puedan contener secretos.
- Trata los archivos de exportación de otros autenticadores como información sensible: algunos pueden contener semillas en texto claro.
- Antes de importar, revisa cuidadosamente las cuentas nuevas y las que aparecen marcadas para revisión.
- Bloquea la bóveda cuando termines de utilizarla, especialmente en equipos compartidos.
- No consideres la eliminación de un archivo como sustituto de una copia de seguridad verificada.

## Estado de la versión 0.8.0

La versión 0.8.0 reúne la bóveda cifrada, administración de cuentas, organización avanzada, importación QR y desde archivos, detección de duplicados, controles de seguridad y gestión de copias cifradas.

La compilación de Windows y la generación del frontend forman parte de la verificación de esta versión. Antes de publicar una distribución, ejecuta las pruebas completas y valida el ejecutable en un entorno limpio, además de comprobar manualmente los flujos de creación, desbloqueo, recuperación, importación y restauración.
