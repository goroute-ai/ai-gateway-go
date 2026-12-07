#!/bin/sh
# GoRoute AI Gateway Universal Installer
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/goroute-ai/ai-gateway-go/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/goroute-ai/ai-gateway-go/main/install.sh | sh -s -- v0.5.1
#   VERSION=v0.5.1 sh install.sh
#
# Security behavior:
#   - Fails closed when the latest release cannot be resolved; it never falls back
#     to a hardcoded version. Pass an explicit version for air-gapped or rate-limited use.
#   - Requires sha256sum or shasum and a checksums.txt entry that matches the exact
#     release archive filename before anything is extracted or installed.
#   - Set VERIFY_ATTESTATION=1 to also verify the SLSA build provenance attestation
#     with the GitHub CLI (gh attestation verify).

set -eu

REPO="goroute-ai/ai-gateway-go"
BINARY="ai-gateway"
REQUESTED_VERSION="${1:-${VERSION:-}}"

# Text formatting
BOLD="$(tput bold 2>/dev/null || echo '')"
GREEN="$(tput setaf 2 2>/dev/null || echo '')"
YELLOW="$(tput setaf 3 2>/dev/null || echo '')"
RED="$(tput setaf 1 2>/dev/null || echo '')"
RESET="$(tput sgr0 2>/dev/null || echo '')"

info() {
  printf "${BOLD}${GREEN}==>${RESET} %s\n" "$1"
}

warn() {
  printf "${BOLD}${YELLOW}WARN:${RESET} %s\n" "$1"
}

error() {
  printf "${BOLD}${RED}ERROR:${RESET} %s\n" "$1" >&2
  exit 1
}

is_semver() {
  printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$'
}

# 1. Detect Operating System
OS="$(uname -s)"
case "${OS}" in
  Darwin)
    TARGET_OS="darwin"
    ;;
  Linux)
    TARGET_OS="linux"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    TARGET_OS="windows"
    ;;
  *)
    error "Unsupported operating system: ${OS}"
    ;;
esac

# 2. Detect Architecture
ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64)
    TARGET_ARCH="amd64"
    ;;
  arm64|aarch64)
    TARGET_ARCH="arm64"
    ;;
  *)
    error "Unsupported architecture: ${ARCH}"
    ;;
esac

# 3. Resolve Target Version (fail closed; never silently downgrade)
if [ -z "${REQUESTED_VERSION}" ]; then
  info "Fetching latest release version from GitHub..."
  if ! RELEASE_JSON="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest")"; then
    error "Failed to query the latest release from GitHub (HTTP error, rate limit, or network failure). Pass an explicit version, for example: VERSION=v0.5.1 sh install.sh"
  fi
  if [ -z "${RELEASE_JSON}" ]; then
    error "GitHub returned an empty latest-release response. Pass an explicit version, for example: VERSION=v0.5.1 sh install.sh"
  fi
  LATEST_TAG="$(printf '%s\n' "${RELEASE_JSON}" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "${LATEST_TAG}" ]; then
    error "Could not parse a release tag from the GitHub response. Pass an explicit version, for example: VERSION=v0.5.1 sh install.sh"
  fi
  if ! is_semver "${LATEST_TAG}"; then
    error "GitHub returned an unexpected release tag '${LATEST_TAG}'. Pass an explicit version, for example: VERSION=v0.5.1 sh install.sh"
  fi
  VERSION="${LATEST_TAG}"
else
  case "${REQUESTED_VERSION}" in
    v*) VERSION="${REQUESTED_VERSION}" ;;
    *)  VERSION="v${REQUESTED_VERSION}" ;;
  esac
  if ! is_semver "${VERSION}"; then
    error "Invalid version '${REQUESTED_VERSION}'. Expected a semantic version such as v0.5.1."
  fi
fi

CLEAN_VERSION="${VERSION#v}"
info "Installing GoRoute AI Gateway ${VERSION} for ${TARGET_OS}/${TARGET_ARCH}..."

# 4. Require a SHA-256 implementation before downloading anything
if command -v sha256sum >/dev/null 2>&1; then
  SHA256_CMD="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA256_CMD="shasum"
else
  error "Neither sha256sum nor shasum was found on PATH. Refusing to install without cryptographic verification. Install coreutils (sha256sum) or Perl shasum and retry."
fi

# 5. Prepare Temporary Download Workspace
TMP_DIR=$(mktemp -d -t ai-gateway-install.XXXXXX)
trap 'rm -rf "${TMP_DIR}"' EXIT INT TERM

if [ "${TARGET_OS}" = "windows" ]; then
  ARCHIVE_NAME="ai-gateway_${CLEAN_VERSION}_${TARGET_OS}_${TARGET_ARCH}.zip"
else
  ARCHIVE_NAME="ai-gateway_${CLEAN_VERSION}_${TARGET_OS}_${TARGET_ARCH}.tar.gz"
fi

DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${VERSION}/${ARCHIVE_NAME}"
CHECKSUMS_URL="https://github.com/${REPO}/releases/download/${VERSION}/checksums.txt"

info "Downloading checksums.txt..."
if ! curl -fsSL -o "${TMP_DIR}/checksums.txt" "${CHECKSUMS_URL}"; then
  error "Failed to download checksums.txt from: ${CHECKSUMS_URL}. Refusing to install an unverified binary."
fi
if [ ! -s "${TMP_DIR}/checksums.txt" ]; then
  error "checksums.txt from ${CHECKSUMS_URL} is empty. Refusing to install an unverified binary."
fi

info "Downloading ${ARCHIVE_NAME}..."
if ! curl -fsSL -o "${TMP_DIR}/${ARCHIVE_NAME}" "${DOWNLOAD_URL}"; then
  error "Failed to download release archive from: ${DOWNLOAD_URL}"
fi

info "Verifying SHA-256 checksum..."
EXPECTED_SUM="$(awk -v file="${ARCHIVE_NAME}" '$2 == file || $2 == ("*" file) { print $1; exit }' "${TMP_DIR}/checksums.txt")"
if [ -z "${EXPECTED_SUM}" ]; then
  error "Checksum entry for ${ARCHIVE_NAME} not found in checksums.txt"
fi
case "${EXPECTED_SUM}" in
  *[!0-9a-f]*)
    error "Checksum entry for ${ARCHIVE_NAME} is not a lowercase hexadecimal SHA-256 digest"
    ;;
esac
if [ "${#EXPECTED_SUM}" -ne 64 ]; then
  error "Checksum entry for ${ARCHIVE_NAME} is not a 64-character SHA-256 digest"
fi

if [ "${SHA256_CMD}" = "sha256sum" ]; then
  ACTUAL_SUM="$(sha256sum "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{ print $1 }')"
else
  ACTUAL_SUM="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{ print $1 }')"
fi
if [ "${ACTUAL_SUM}" != "${EXPECTED_SUM}" ]; then
  error "Checksum mismatch for ${ARCHIVE_NAME}: expected ${EXPECTED_SUM}, got ${ACTUAL_SUM}. Refusing to install."
fi
info "Checksum verified."

if [ "${VERIFY_ATTESTATION:-0}" = "1" ]; then
  if ! command -v gh >/dev/null 2>&1; then
    error "VERIFY_ATTESTATION=1 requires the GitHub CLI (gh) on PATH"
  fi
  info "Verifying SLSA build provenance attestation..."
  if ! gh attestation verify "${TMP_DIR}/${ARCHIVE_NAME}" --repo "${REPO}"; then
    error "SLSA build provenance attestation verification failed for ${ARCHIVE_NAME}"
  fi
fi

# 6. Extract Archive
info "Extracting binary..."
if [ "${TARGET_OS}" = "windows" ]; then
  unzip -q "${TMP_DIR}/${ARCHIVE_NAME}" -d "${TMP_DIR}"
  EXTRACTED_BIN="${TMP_DIR}/ai-gateway.exe"
else
  tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "${TMP_DIR}"
  EXTRACTED_BIN="${TMP_DIR}/ai-gateway"
fi

if [ ! -f "${EXTRACTED_BIN}" ]; then
  error "Extracted binary ${EXTRACTED_BIN} not found."
fi
chmod +x "${EXTRACTED_BIN}"

# 7. Determine Target Directory
INSTALL_DIR="${INSTALL_DIR:-}"
USE_SUDO=0

if [ -n "${INSTALL_DIR}" ]; then
  mkdir -p "${INSTALL_DIR}"
  TARGET_PATH="${INSTALL_DIR}/${BINARY}"
elif [ -w "/usr/local/bin" ] || [ "$(id -u)" -eq 0 ]; then
  INSTALL_DIR="/usr/local/bin"
  TARGET_PATH="${INSTALL_DIR}/${BINARY}"
elif sudo -n true 2>/dev/null; then
  INSTALL_DIR="/usr/local/bin"
  USE_SUDO=1
  TARGET_PATH="${INSTALL_DIR}/${BINARY}"
else
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "${INSTALL_DIR}"
  TARGET_PATH="${INSTALL_DIR}/${BINARY}"
fi

info "Installing to ${TARGET_PATH}..."
if [ "${USE_SUDO}" -eq 1 ]; then
  sudo mv "${EXTRACTED_BIN}" "${TARGET_PATH}"
else
  mv "${EXTRACTED_BIN}" "${TARGET_PATH}"
fi

# 8. Post-Installation Verification
info "Verifying installation..."
if command -v "${BINARY}" >/dev/null 2>&1; then
  "${BINARY}" -version
  printf "\n${BOLD}${GREEN}✔ Successfully installed GoRoute AI Gateway!${RESET}\n"
  printf "Get started by running:\n"
  printf "  ${BOLD}%s -config configs/config.yaml${RESET}\n\n" "${BINARY}"
else
  printf "\n${BOLD}${GREEN}✔ Successfully installed GoRoute AI Gateway to ${TARGET_PATH}!${RESET}\n"
  printf "${YELLOW}NOTE:${RESET} ${INSTALL_DIR} is not in your PATH.\n"
  printf "Add it to your shell configuration file:\n"
  printf "  export PATH=\"%s:\$PATH\"\n\n" "${INSTALL_DIR}"
fi
