<div align="center">
  <img src="crates/shield-gui/assets/shieldos.png" alt="ShieldOS Logo" width="110" />
  <h1>ShieldOS</h1>
  <p>
    <strong>Escáner antimalware de huella ultrabaja para Windows: 0% CPU en standby, IA integrada en Rust, análisis de procesos/criptominers, escudo de portapapeles en segundo plano y correlación con 14 plataformas de Threat Intelligence.</strong>
  </p>

  <p>
    <img src="https://img.shields.io/badge/Rust-Edition%202024-111111?style=flat-square&logo=rust" alt="Rust Edition 2024" />
    <img src="https://img.shields.io/badge/Platform-Windows%20x64-111111?style=flat-square&logo=windows" alt="Windows x64" />
    <img src="https://img.shields.io/badge/Idle%20CPU-0%25%20Standby-2E7D32?style=flat-square" alt="0% Idle CPU" />
    <img src="https://img.shields.io/badge/CLI%20RAM-~5.9%20MB-1565C0?style=flat-square" alt="~5.9 MB Working Set" />
    <img src="https://img.shields.io/badge/AI%20Engine-ML%20%2B%20LLM%20Triage-111111?style=flat-square" alt="Embedded ML + LLM Triage" />
    <img src="https://img.shields.io/badge/Threat%20Intel-14%20Fuentes-6A1B9A?style=flat-square" alt="14 Threat Intel Sources" />
    <img src="https://img.shields.io/badge/License-MIT-444444?style=flat-square" alt="MIT License" />
  </p>

  <p>
    <a href="#-funciones-insignia">Funciones Insignia</a> ·
    <a href="#-comparativa-con-otros-escáneres">Comparativa</a> ·
    <a href="#-arquitectura">Arquitectura</a> ·
    <a href="#-inteligencia-de-amenazas-14-plataformas">14 Repositorios TI</a> ·
    <a href="#-instalación-y-uso">Instalación y Uso</a>
  </p>
</div>

---

## ¿Por qué ShieldOS?

La mayoría de soluciones de seguridad obligan a elegir entre **antivirus pesados residentes en kernel** (alto consumo de RAM, procesos constantes en segundo plano) o **herramientas puras de línea de comandos** sin monitoreo vivo, sin UI y sin contexto de amenazas.

**ShieldOS** está construido desde cero en **Rust** sobre APIs nativas de Windows (`Win32` + `WinHTTP`) para ofrecer protección activa con consumo mínimo:

- **Binarios compactos y nativos**: `shieldos.exe` (`2.95 MB`), `shieldos-service.exe` (`2.24 MB`) y `shieldos-gui.exe` (`8.18 MB`).
- **Memoria mínima en ejecución**: `~5.85–5.93 MB` de *Working Set* en ejecución CLI (`shieldos status`).
- **0% CPU en standby**: bloqueo por eventos del kernel Win32 (`OVERLAPPED` + `WaitForMultipleObjects` + `AddClipboardFormatListener`), sin bucles de sondeo (*polling*) ni hilos ociosos consumiendo batería.
- **IA sin runtimes pesados**: clasificadores ML/léxicos compilados en Rust puro (0 MB extra en reposo) más triaje explicable bajo demanda.
- **Privacidad por diseño**: los archivos locales **nunca se suben** a la nube; solo se consultan hashes SHA-256, IoCs o telemetría JSON resumida.

---

## Funciones Insignia

### 1. Escaneo Rápido del Equipo, Servicios y Criptominers (`quick-scan`)
Audita en un solo barrido el estado vivo del sistema Windows para detectar **malware residente** y **cryptojacking**:
- **Procesos vivos (`CreateToolhelp32Snapshot`)**: inspecciona ejecutables activos y líneas de comando en busca de banderas de minería (`Stratum TCP/SSL`, `RandomX rx/0`, `XMRig`, `CryptoNight`, pools públicos), PowerShell oculto/codificado (`-EncodedCommand` + `Hidden`/`Bypass`) y ejecución desde rutas volátiles (`\AppData\Local\Temp\`, `\Users\Public\`).
- **Servicios Windows (`OpenSCManagerW` / `EnumServicesStatusExW`)** y **entradas de inicio (`HKCU` / `HKLM\...\Run`)**: extrae binarios referenciados y analiza carpetas de descarga temporal.
- **Doble validación automática**: cada binario único encontrado pasa por el motor heurístico + reglas y por la capa `shield-intel` con mapeo **MITRE ATT&CK `T1496` (*Resource Hijacking*)**.

### 2. Escudo en Segundo Plano y Escaneo de Portapapeles (`shieldos-service`)
Un servicio ligero (`2.24 MB`) configurable para arrancar automáticamente al iniciar sesión en Windows (`shieldos service enable`):
- **Monitor de archivos en 0% CPU standby** mediante `ReadDirectoryChangesW` con *debounce* de `350 ms` y prioridad `BELOW_NORMAL_PRIORITY_CLASS`.
- **Captura automática del portapapeles (`AddClipboardFormatListener`)**: cada vez que copias una URL (`http://` / `https://`), la analiza al instante contra clasificadores léxicos/DGA, heurísticas y bases de datos como **URLhaus**, **ThreatFox**, **AlienVault OTX**, **VirusTotal** y **MISP**.
- **Ventana emergente animada no bloqueante**: muestra animación de carga en la esquina inferior derecha mientras coteja los repositorios y despliega el veredicto final con puntuación de **fiabilidad (`0–100`)**.

### 3. Inteligencia Artificial Integrada (`shield-engine` + `shield-vault` + `shield-intel`)
Diseñada para cero dependencias externas y consumo mínimo (`0 MB` extra en standby):
- **Clasificador ML de PE sin firma (`AI-PE-ML-001`)**: modelo logístico en Rust puro (`PeMlClassifierDetector`) sobre entropía, secciones `RWX`, firma Authenticode y clústeres de APIs de `PeSummary`.
- **Anti-Phishing y detección de DGA (`AI-URL-DGA-001` / `AI-URL-TYPO-002`)**: analiza entropía léxica de subdominios, secuencias de consonantes, *homoglyphs* y distancia de edición frente a marcas suplantadas sin penalizar dominios oficiales.
- **Desofuscación semántica de scripts (`AI-CMD-OBF-001` / `AI-SCRIPT-INTENT-001`)**: limpia escapes (`^`), decodifica PowerShell Base64 UTF-16LE (`-EncodedCommand`) y evalúa intención maliciosa encadenada en `quick-scan`.
- **Línea Base Conductual Adaptativa (`AI-BEHAVIOR-ANOM-001` / `002`)**: tabla `behavior_baseline` persistente en `redb` (`BaselineStore`) que aprende rutas habituales del host y alerta si un binario crítico de Windows (`svchost.exe`, `lsass.exe`, etc.) o proceso conocido ejecuta sin firma desde rutas volátiles.
- **Copiloto de Triaje Explicable (`shieldos explain` / botón *Explain with AI*)**: analiza el JSON resumido (sin subir archivos binarios) vía **Gemini**, **OpenAI** u **Ollama local**, o mediante el analista determinista integrado (`local-ai-analyst`) en modo offline, estimando probabilidad de falso positivo y acciones recomendadas.

### 4. Motor Streaming de Baja Huella (`shield-engine`)
- **Consumo constante de RAM**: cálculo de `SHA-256` y entropía de Shannon en bloques fijos de `64 KiB` sin cargar archivos completos en memoria.
- **Emparejamiento Aho-Corasick multi-patrón**: reglas ASCII, *case-insensitive*, UTF-16LE y secuencias hexadecimales (`rules/default_rules.json`), enmascaradas con XOR `0x5A` en tiempo de compilación (`build.rs`) y en `detector.rs` para evitar autodetección en disco y falsos positivos.
- **Inspección estructural PE32/PE32+ (`goblin`)**: detecta secciones `RWX`, alta entropía empaquetada, presencia de firma Authenticode e imports sospechosos (`T1055`, `T1622`, `T1543.003`).

### 5. Bóveda ACID y Cuarentena Cifrada (`shield-vault`)
- **Caché embebida `redb` + Baseline Conductual**: indexada por ruta, tamaño, marca temporal (`mtime_ns`), versión de motor y versión de reglas para omitir archivos limpios sin cambios.
- **Cuarentena cifrada con `ChaCha20-Poly1305`**: aísla amenazas en bloques autenticados (`*.qtn`) permitiendo restauración segura o purga irreversible bajo confirmación explícita (`--yes`).

### 6. Dual Frontend: CLI AI-Native + GUI Minimalista
- **CLI (`shieldos`)**: salida **JSON estructurada por defecto** para automatización e integración con agentes, o modo legible (`--human`), con `--dry-run`, `--yes` para acciones destructivas y código de salida `3` cuando hay detecciones.
- **GUI (`shieldos-gui`)**: interfaz monocroma cálida en `eframe`/`egui` (`#F7F6F3` / `#FFFFFF`), repintado reactivo sin consumo en reposo y acceso a escaneo local, escaneo rápido de equipo/servicios, analizador de URLs, monitoreo vivo, bóveda/cuarentena y panel **AI Triage Explanation**.

---

## Comparativa con Otros Escáneres Existentes

> Comparativa basada en arquitectura, diseño de ejecución y capacidades verificables de cada categoría de herramienta.

| Característica | **ShieldOS** | **Microsoft Defender** | **ClamAV (`clamscan`)** | **VirusTotal CLI / Web** | **YARA CLI** | **Sandboxes Cloud** *(ANY.RUN / Hybrid)* |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Lenguaje / Runtime** | **Rust nativo (sin VM/GC)** | C/C++ (driver kernel) | C (demonio `clamd`) | Go / Web API | C | VMs remotas en la nube |
| **Huella típica en reposo / CLI** | **0% CPU standby · ~5.9 MB RAM** | Servicio kernel siempre residente | Carga alta de firmas en RAM | Solo bajo demanda (HTTP) | Solo bajo demanda | Infraestructura remota |
| **Privacidad (sin subir archivos)** | **Sí (hashes/IoCs/JSON resumido)** | Telemetría configurable | **Sí (100% local)** | No al analizar archivos nuevos | **Sí (100% local)** | No (sube muestras) |
| **CLI estructurada (JSON) + GUI** | **Ambos incluidos (`2.95` / `8.18 MB`)** | PowerShell + GUI Windows | CLI únicamente | CLI JSON / Web UI | CLI únicamente | Web UI / API |
| **IA embebida + Triaje explicable** | **Sí (ML PE + DGA + Baseline + LLM)** | ML propietario en la nube | No (firmas clásicas) | IA resumida en plataforma web | No | Solo análisis cloud |
| **Escaneo de procesos + servicios + mineros** | **Sí (`quick-scan`, MITRE `T1496`)** | Sí (protección residente) | Limitado a memoria básica | No (hash/archivo/URL) | Escaneo manual de PID | Solo en VM remota |
| **Escudo de portapapeles (URLs en vivo)** | **Sí (`shieldos-service` + popup)** | SmartScreen en navegador | No | Extensión de navegador | No | No |
| **Correlación multi-fuente (14 plataformas)** | **Sí (local + APIs + MITRE/CVE)** | Nube propia Microsoft | Base de firmas ClamAV | Motores AV (~70) | Solo tus reglas `.yar` | Informe del propio sandbox |
| **Cuarentena cifrada integrada** | **Sí (`ChaCha20-Poly1305`)** | Sí | Mover/eliminar básico | No | No | No |

---

## Arquitectura

```mermaid
flowchart LR
    U["Usuario / Agente / Sistema"] --> CLI["shieldos CLI (JSON / --human)"]
    U --> GUI["shieldos-gui (egui minimalista)"]
    U --> SVC["shieldos-service (Clipboard + Watcher)"]

    CLI & GUI & SVC --> ENG["shield-engine (64 KiB + PE ML + URL DGA + Desofuscación)"]
    CLI & GUI & SVC --> MON["shield-monitor (ReadDirectoryChangesW + QuickScan Win32)"]

    ENG --> VLT["shield-vault (Caché redb + Baseline + ChaCha20-Poly1305)"]
    ENG --> INT["shield-intel (14 Repositorios + AI Triage Gemini/OpenAI/Ollama)"]
    MON --> ENG
    MON --> VLT

    INT --> TI["14 Plataformas: MalwareBazaar, VT, OTX, URLhaus, ThreatFox, Triage, MITRE, CVE"]
```

---

## Inteligencia de Amenazas (14 Plataformas)

Todo archivo, enlace o binario analizado por ShieldOS se contrasta con su feed local curado (`rules/threat_intel.json`) y opcionalmente en vivo (con caché local `redb` de 24 h):

| Categoría | Plataformas integradas | Uso en ShieldOS |
| :--- | :--- | :--- |
| **Repositorios de Malware** | **VirusTotal**, **MalwareBazaar** (`abuse.ch`), **VirusShare**, **theZoo** | Cotejo por SHA-256 (sin subir binarios) y cálculo de fiabilidad |
| **Sandboxes Dinámicos** | **ANY.RUN**, **Hybrid Analysis**, **Joe Sandbox**, **Hatching Triage** | Enriquecimiento de veredictos, familias y enlaces de reporte |
| **Threat Intelligence** | **AlienVault OTX**, **MISP**, **URLhaus**, **ThreatFox** | Validación de URLs en portapapeles, dominios, IPs y falsos positivos |
| **Contexto TTP y Vulnerabilidades** | **MITRE ATT&CK**, **CVE / NVD** | Etiquetado automático de técnicas (`T1496`, `T1055`, `T1622`, `T1059.001`) |

> Las consultas públicas a feeds abiertos (`URLhaus`, `ThreatFox`, `AlienVault OTX` y catálogo local) y el analista IA offline (`local-ai-analyst`) funcionan sin API key. Para ampliar cobertura con **VirusTotal**, **Hybrid Analysis**, **ANY.RUN**, **Joe Sandbox**, **Triage**, **MISP** o habilitar triaje LLM externo/local (**Gemini**, **OpenAI**, **Ollama**), configura `<vault_dir>/intel_keys.json` o variables de entorno (`SHIELDOS_VT_API_KEY`, `SHIELDOS_ABUSECH_KEY`, `SHIELDOS_OTX_API_KEY`, `SHIELDOS_HA_API_KEY`, `SHIELDOS_ANYRUN_API_KEY`, `SHIELDOS_JOE_API_KEY`, `SHIELDOS_TRIAGE_API_KEY`, `SHIELDOS_MISP_URL`, `SHIELDOS_MISP_API_KEY`, `SHIELDOS_NVD_API_KEY`, `SHIELDOS_GEMINI_API_KEY`, `SHIELDOS_OPENAI_API_KEY`, `SHIELDOS_OLLAMA_URL`, `SHIELDOS_OLLAMA_MODEL`).

---

## Instalación y Uso

> Los artefactos compilados en `target/` y `dist/` están excluidos de Git mediante `.gitignore` para mantener el repositorio ligero en GitHub. Los ejecutables portables listos para descargar se distribuyen como adjuntos en **GitHub Releases** (`.zip`).

### Compilación desde código fuente (Windows + Rust)

```powershell
git clone https://github.com/Drhapso/ShieldOS.git
cd ShieldOS
cargo test --workspace
cargo build --release --workspace --locked
```

### Compilar un paquete portable para GitHub Releases (sin depender de Rust en el equipo destino)

Los ejecutables de **ShieldOS** pueden compilarse con el runtime C enlazado estáticamente (`+crt-static`) para ejecutarse en cualquier **Windows x64** limpio **sin instalar Rust, Visual Studio ni Visual C++ Redistributable (`VCRUNTIME140.dll`)**.

#### Opción A — Compilación portable local en Windows (para subir a GitHub Releases)

**Requisitos en el equipo de compilación:**
- Rust (`x86_64-pc-windows-msvc`).
- Visual Studio 2022 / Build Tools con la carga *Desarrollo para el escritorio con C++* y *Windows 10/11 SDK* (o bien el target `x86_64-pc-windows-gnu` con MinGW-w64/WinLibs).

**1. Inicializa el entorno de compilación y compila en modo estático (`+crt-static`):**

Desde *x64 Native Tools Command Prompt* (o cargando `vcvars64.bat`):

```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
set RUSTFLAGS=-C target-feature=+crt-static
cargo build --release --workspace --locked
```

> **Alternativa sin Visual Studio (target GNU):**
> ```powershell
> rustup target add x86_64-pc-windows-gnu
> cargo build --release --workspace --locked --target x86_64-pc-windows-gnu
> ```
> *(Requiere `gcc.exe` y `windres.exe` de MinGW-w64/WinLibs en `PATH`.)*

**2. Verifica que los binarios no dependan de DLLs externas (opcional):**

```bat
dumpbin /dependents target\release\shieldos.exe target\release\shieldos-service.exe target\release\shieldos-gui.exe
```

Deben aparecer únicamente DLLs estándar de Windows (`kernel32.dll`, `user32.dll`, `winhttp.dll`, `OPENGL32.dll`, etc.), sin `VCRUNTIME140.dll` ni `MSVCP140.dll`.

**3. Empaqueta la estructura portable y genera `ShieldOS-Portable.zip`:**

> **Importante:** `shieldos.exe`, `shieldos-gui.exe` y `shieldos-service.exe` deben convivir en la misma carpeta porque `shieldos gui` y `shieldos service` localizan a los otros ejecutables junto al binario actual.

```powershell
$dist = "dist\ShieldOS-Portable"
New-Item -ItemType Directory -Force -Path $dist, "$dist\rules", "$dist\agent\rules", "$dist\portable_data\ShieldOS\vault" | Out-Null

Copy-Item -Force target\release\shieldos.exe, target\release\shieldos-gui.exe, target\release\shieldos-service.exe $dist
Copy-Item -Force rules\default_rules.json, rules\threat_intel.json "$dist\rules"
Copy-Item -Force agent\brief.md "$dist\agent"
Copy-Item -Force agent\rules\workflow.md "$dist\agent\rules"
Copy-Item -Force README.md $dist

# Lanzador GUI portable (mantiene caché, cuarentena e intel_keys.json dentro de portable_data\)
@'
@echo off
setlocal
set "LOCALAPPDATA=%~dp0portable_data"
if not exist "%LOCALAPPDATA%\ShieldOS\vault" mkdir "%LOCALAPPDATA%\ShieldOS\vault"
start "" "%~dp0shieldos-gui.exe"
endlocal
'@ | Set-Content -Encoding ASCII "$dist\ShieldOS-GUI.bat"

# Lanzador CLI portable
@'
@echo off
setlocal
set "LOCALAPPDATA=%~dp0portable_data"
if not exist "%LOCALAPPDATA%\ShieldOS\vault" mkdir "%LOCALAPPDATA%\ShieldOS\vault"
set "PATH=%~dp0;%PATH%"
if "%~1"=="" (
    cmd /k
) else (
    "%~dp0shieldos.exe" %*
    exit /b %ERRORLEVEL%
)
endlocal
'@ | Set-Content -Encoding ASCII "$dist\ShieldOS-CLI.bat"

Compress-Archive -Path "$dist\*" -DestinationPath "dist\ShieldOS-Portable.zip" -Force
```

Sube `dist\ShieldOS-Portable.zip` como asset en **GitHub → Releases → Draft a new release** (sin incluir `target/` ni `dist/` en los commits).

#### Opción B — Compilación automática en GitHub Actions (`.github/workflows/release-portable.yml`)

Para generar el `.zip` portable automáticamente desde GitHub al publicar un tag (`v*`) o ejecutarlo manualmente:

```yaml
name: Build Portable Windows Release

on:
  push:
    tags: ["v*"]
  workflow_dispatch:

jobs:
  build-portable:
    runs-on: windows-latest
    env:
      RUSTFLAGS: "-C target-feature=+crt-static"
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable

      - name: Run unit tests
        run: cargo test --workspace --locked

      - name: Build static release binaries
        run: cargo build --release --workspace --locked

      - name: Package ShieldOS-Portable
        shell: pwsh
        run: |
          $dist = "dist/ShieldOS-Portable"
          New-Item -ItemType Directory -Force -Path $dist, "$dist/rules", "$dist/agent/rules", "$dist/portable_data/ShieldOS/vault" | Out-Null
          Copy-Item target/release/shieldos.exe, target/release/shieldos-gui.exe, target/release/shieldos-service.exe $dist
          Copy-Item rules/default_rules.json, rules/threat_intel.json "$dist/rules"
          Copy-Item agent/brief.md "$dist/agent"
          Copy-Item agent/rules/workflow.md "$dist/agent/rules"
          Copy-Item README.md $dist
          Compress-Archive -Path "$dist/*" -DestinationPath "dist/ShieldOS-Portable.zip" -Force

      - uses: actions/upload-artifact@v4
        with:
          name: ShieldOS-Portable
          path: dist/ShieldOS-Portable.zip

      - uses: softprops/action-gh-release@v2
        if: startsWith(github.ref, 'refs/tags/')
        with:
          files: dist/ShieldOS-Portable.zip
```

#### Uso en la máquina destino (sin Rust)
1. Descomprime `ShieldOS-Portable.zip` en cualquier carpeta o unidad USB.
2. Ejecuta `ShieldOS-GUI.bat` o `ShieldOS-CLI.bat` para mantener toda la bóveda (`portable_data\ShieldOS\vault\`) dentro de la carpeta portable, o abre `shieldos-gui.exe` / `shieldos.exe` directamente para usar `%LOCALAPPDATA%\ShieldOS\vault`.

### Ejemplos rápidos de CLI (`shieldos.exe`)

```powershell
# Ver estado del motor, caché y consumo real de RAM (JSON por defecto)
.\target\release\shieldos.exe status

# Escaneo rápido del equipo: procesos activos, servicios Windows, inicio y criptominers
.\target\release\shieldos.exe quick-scan --human

# Escanear una carpeta o archivo con reglas locales y Threat Intel
.\target\release\shieldos.exe scan --path C:\Ruta\Objetivo --online --human

# Analizar una URL sospechosa (clasificador DGA/phishing + repositorios)
.\target\release\shieldos.exe scan-url --url https://ejemplo.com --human

# Triaje explicable con IA integrada (archivo, URL o quick-scan; nunca sube binarios)
.\target\release\shieldos.exe explain --file .\target\release\shieldos.exe --human
.\target\release\shieldos.exe explain --url https://paypa1-verify.com/login --offline --human
.\target\release\shieldos.exe explain --quick-scan --offline --human

# Activar servicio en segundo plano al iniciar Windows (watcher + portapapeles)
.\target\release\shieldos.exe service enable --watch-dir C:\Users\TuUsuario\Downloads --yes --human
.\target\release\shieldos.exe service status --human

# Consultar los 14 repositorios anclados o sincronizar feeds públicos locales
.\target\release\shieldos.exe intel sources --human
.\target\release\shieldos.exe intel sync --human

# Gestionar cuarentena cifrada (ChaCha20-Poly1305)
.\target\release\shieldos.exe quarantine list --human
```

### Interfaz Gráfica (`shieldos-gui.exe`)

```powershell
.\target\release\shieldos-gui.exe
```

Opcionalmente, si quieres ver una demostración de la tarjeta emergente animada en la esquina inferior derecha:

```powershell
.\target\release\shieldos.exe popup-demo
```
