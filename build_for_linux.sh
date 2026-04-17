#!/usr/bin/env bash

# build_env.sh
#
# Purpose:
#   - Verify OpenSSL presence
#   - Install modern CMake from Kitware
#   - Build Boost 1.90.0 from source using dynamic paths
#
# Designed to be:
#   - Reproducible
#   - SSH-friendly
#   - Non-destructive to system libraries

set -e  # Exit immediately if any command fails

echo "===== [1] SYSTEM UPDATE ====="
sudo apt update -y
sudo apt upgrade -y

echo
echo "===== [2] OPENSSL VERIFICATION ====="

echo "[+] OpenSSL version:"
openssl version || echo "OpenSSL binary not found"

echo
echo "[+] OpenSSL binary location:"
which openssl || echo "OpenSSL not in PATH"

echo
echo "[+] OpenSSL headers:"
if [ -d /usr/include/openssl ]; then
    ls /usr/include/openssl | head -n 5
    echo "    (headers exist)"
else
    echo "    OpenSSL headers missing"
fi

echo
echo "===== [3] PREPARE FOR MODERN CMAKE ====="

sudo apt install -y software-properties-common

echo "[+] Removing old CMake (if present)"
sudo apt remove -y cmake || true

echo
echo "===== [4] ADD KITWARE (CMAKE) REPOSITORY ====="

wget -O - https://apt.kitware.com/keys/kitware-archive-latest.asc 2>/dev/null \
| sudo gpg --dearmor \
| sudo tee /usr/share/keyrings/kitware-archive-keyring.gpg >/dev/null

sudo apt-add-repository \
"deb [signed-by=/usr/share/keyrings/kitware-archive-keyring.gpg] https://apt.kitware.com/ubuntu/ focal main"

echo "deb [signed-by=/usr/share/keyrings/kitware-archive-keyring.gpg] https://apt.kitware.com/ubuntu/ focal main" \
| sudo tee /etc/apt/sources.list.d/kitware.list

sudo apt update -y
sudo apt install -y cmake

echo
echo "[+] CMake version:"
cmake --version

echo
echo "===== [5] BOOST 1.90.0 BUILD (DYNAMIC PATHS) ====="

# Move into Downloads dynamically
cd "$HOME/Downloads"

BOOST_VERSION="1.90.0"
BOOST_DIR="boost_1_90_0"
BOOST_ARCHIVE="${BOOST_DIR}.tar.bz2"

BOOST_SRC_PATH="$(pwd)/${BOOST_DIR}"
BOOST_INSTALL_PATH="${BOOST_SRC_PATH}/install"

echo "[+] Downloading Boost ${BOOST_VERSION}"
wget -nc "https://archives.boost.io/release/${BOOST_VERSION}/source/${BOOST_ARCHIVE}"

echo
echo "[+] Verifying archive:"
ls -lh "${BOOST_ARCHIVE}"

echo
echo "[+] Extracting Boost"
tar xf "${BOOST_ARCHIVE}"

cd "${BOOST_SRC_PATH}"

echo
echo "[+] Bootstrapping Boost with prefix:"
echo "    ${BOOST_INSTALL_PATH}"

./bootstrap.sh --prefix="${BOOST_INSTALL_PATH}"

echo
echo "[+] Building and installing Boost (shared, multithreaded)"
./b2 -j"$(nproc)" install threading=multi link=shared

echo
echo "===== [6] VERIFY BOOST INSTALL ====="

echo "[+] Installed Boost libraries:"
ls "${BOOST_INSTALL_PATH}/lib" | grep boost || echo "No Boost libs found"

echo
echo "[+] CMake config files:"
ls "${BOOST_INSTALL_PATH}/lib/cmake/Boost-${BOOST_VERSION}"

echo
echo "===== BUILD ENVIRONMENT READY ====="
echo "Boost install path: ${BOOST_INSTALL_PATH}"
echo "CMake ready. OpenSSL verified."

echo "===== [7] SET ENVIRONMENT VARIABLES ====="

# Export main Boost root (for CMake)
export BOOST_ROOT="${BOOST_INSTALL_PATH}"
echo "[+] BOOST_ROOT set to: $BOOST_ROOT"

# Update library path for dynamic linking
export LD_LIBRARY_PATH="${BOOST_ROOT}/lib:${LD_LIBRARY_PATH}"
echo "[+] LD_LIBRARY_PATH updated: $LD_LIBRARY_PATH"

# Optional: Another env variable for install path if needed separately
export BOOST_INSTALL="${BOOST_INSTALL_PATH}"
echo "[+] BOOST_INSTALL set to: $BOOST_INSTALL"

echo
echo "===== [8] BUILD DPLSecChat ====="

# Navigate to DPLSecChat build folder
DPLCHAT_BUILD="$HOME/Downloads/DPLSecChat/build"
mkdir -p "$DPLCHAT_BUILD"
cd "$DPLCHAT_BUILD"

# Clean previous build artifacts
echo "[+] Cleaning previous build files..."
rm -rf *

# Configure project with CMake
echo "[+] Running CMake configuration..."
cmake ..

# Build project using all CPU cores
echo "[+] Building project..."
cmake --build . -j"$(nproc)"

# Verify the executable exists
echo "[+] Build output:"
ls -l | grep dplsec_chat || echo "dplsec_chat executable not found"

echo
echo "===== DPLSecChat BUILD COMPLETE ====="
echo "You can now run the program using: ./dplsec_chat"