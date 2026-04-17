# Compliation Guidles

## Windows

### Direct Run (standalone App)
- Navigate to the build output folder (typically `build\Release`).
- Ensure the following files are present next to `dplsec_chat.exe`:
  - `Main.html` and `Chat.html` (UI files).
  - `libcrypto-3-x64.dll` — OpenSSL Crypto library providing RSA, AES-GCM, SHA1, Base64 utilities used by the app.
  - `libssl-3-x64.dll` — OpenSSL SSL/TLS library; linked as part of OpenSSL 3.x.
- Double-click `dplsec_chat.exe` and select the IPv4 address when prompted.
- Why it is standalone: with the required DLLs and UI files in the same folder and VC++ runtime installed, no additional setup or source tree is needed.

### From Source Code
- Prerequisites:
  - Install Microsoft Visual C++ Redistributables (matching your MSVC version).
  - Install Win64 OpenSSL v3.6.0 (EXE, ~248MB) from https://slproweb.com/products/Win32OpenSSL.html and install to `C:\OpenSSL-Win64`.
  - Install Boost 1.90.0 prebuilt binary matching MSVC (e.g., `boost_1_90_0-msvc-14.2-64.exe`) from https://www.boost.org/releases/latest/ and install/extract under `C:\boost_1_90_0`. Pick the MSVC version that matches your Visual Studio (e.g., 14.2 for VS2019) and the correct 64-bit architecture.
  - Install CMake 4.2.1 (`cmake-4.2.1-windows-x86_64.msi`) from https://cmake.org/download/ (default path `C:\Program Files\CMake`).
- Configure and build:
  - Open PowerShell in the project root.
  - Option A:
    - `cmake -S . -B build`
    - `cmake --build build --config Release`
  - Option B (explicit paths if needed):
    - `cmake -S . -B build -DOPENSSL_ROOT_DIR="C:/OpenSSL-Win64" -DBOOST_ROOT="C:/boost_1_90_0"`
    - `cmake --build build --config Release`
- Output:
  - `build\Release\dplsec_chat.exe`
  - The build copies `Main.html`, `Chat.html`, and OpenSSL DLLs to the output folder automatically when present at the expected locations.

## Linux
- Not standalone: build from source is required on Linux.
- Requirements:
  - gcc/g++ 17 or newer
  - Internet access for package installs and Boost source download
- Steps:
  - Place `build_for_linux.sh` in your home directory (e.g., `~/build_for_linux.sh`).
  - Make it executable: `chmod +x ~/build_for_linux.sh`.
  - Run it: `./build_for_linux.sh`.
  - The script prepares modern CMake, builds Boost 1.90.0 from source, sets environment variables, and builds the app.
- Timing:
  - Boost download and compile: about 30 minutes (depends on CPU/network).
  - Total time to ready executable: around 50 minutes in typical environments.
