#!/bin/bash
# Rebased Installation Script
# This script detects your platform, downloads the appropriate binary,
# verifies it using the best available method, and installs it.

set -euo pipefail

VERSION="v0.4.0"
BASE_URL="https://zsubmesh.net/downloads/rebased"
PUBKEY_URL="https://zsubmesh.net/downloads/zsub-minisign.pub"
NPUB="npub1dvepsu7skk9tu84lkk0clw0p4m22tknge7mgfe52d464yk9g4p3qle9wdv"
SIGNER_KEY="zsub"  # Short prefix from build names

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Platform detection
detect_platform() {
    local os arch
    
    case "$(uname -s)" in
        Linux*)     os="linux";;
        Darwin*)    os="macos";;
        *)
            echo -e "${RED}❌ Unsupported OS: $(uname -s)${NC}"
            exit 1
            ;;
    esac
    
    case "$(uname -m)" in
        x86_64|amd64)   arch="x86_64";;
        aarch64|arm64)  arch="aarch64";;
        *)
            echo -e "${RED}❌ Unsupported architecture: $(uname -m)${NC}"
            exit 1
            ;;
    esac
    
    echo "${arch}-${os}"
}

# Construct build name
TRIPLE=$(detect_platform)
BUILD_NAME="rebased-${VERSION}-${TRIPLE}-${SIGNER_KEY}"
TARBALL="${BUILD_NAME}.tar.xz"
TARBALL_URL="${BASE_URL}/${TARBALL}"
SIG_URL="${TARBALL_URL}.minisig"
SHA_URL="${TARBALL_URL}.sha256"

echo -e "${BLUE}═══════════════════════════════════════════════════${NC}"
echo -e "${BLUE}    Rebased Installer ${VERSION}${NC}"
echo -e "${BLUE}═══════════════════════════════════════════════════${NC}"
echo ""
echo "Platform: ${TRIPLE}"
echo "Build:    ${BUILD_NAME}"
echo ""

# Create temporary directory
TMPDIR=$(mktemp -d)
cd "$TMPDIR"
trap 'cd /; rm -rf "$TMPDIR"' EXIT

# Download files
echo "📥 Downloading ${TARBALL}..."
if ! curl -fsSL -o "$TARBALL" "$TARBALL_URL"; then
    echo -e "${RED}❌ Failed to download binary${NC}"
    exit 1
fi

echo "📥 Downloading signature files..."
curl -fsSL -o "${TARBALL}.minisig" "$SIG_URL" 2>/dev/null || true
curl -fsSL -o "${TARBALL}.sha256" "$SHA_URL" 2>/dev/null || true
curl -fsSL -o zsub-minisign.pub "$PUBKEY_URL" 2>/dev/null || true

# Verification cascade
VERIFIED=false

# Method 1: git-based (best)
if command -v git-based &> /dev/null; then
    echo ""
    echo -e "${GREEN}🔐 Verifying with git-based (most secure)${NC}"
    
    if git-based minisign-verify "$TARBALL" zsub-minisign.pub 2>/dev/null; then
        echo -e "${GREEN}✅ git-based verification successful!${NC}"
        echo "   - Minisign signature verified"
        echo "   - Nostr signature verified"
        VERIFIED=true
    else
        echo -e "${YELLOW}⚠️  git-based verification failed${NC}"
    fi
fi

# Method 2: minisign (good)
if ! $VERIFIED && [ -f "${TARBALL}.minisig" ] && [ -f "zsub-minisign.pub" ]; then
    if ! command -v git-based &> /dev/null; then
        echo ""
        echo -e "${YELLOW}⚠️  git-based not found (most secure verification method)${NC}"
        echo "   Install rebased to enable dual-signature verification."
        echo ""
        echo "   Fall back to minisign-only verification? [y/N] "
        read -r response
        if [[ ! "$response" =~ ^[Yy]$ ]]; then
            echo "Installation aborted."
            exit 1
        fi
    fi
    
    if command -v minisign &> /dev/null; then
        echo ""
        echo -e "${BLUE}🔐 Verifying with minisign${NC}"
        
        if minisign -Vm "$TARBALL" -p zsub-minisign.pub 2>/dev/null; then
            echo -e "${GREEN}✅ Minisign verification successful!${NC}"
            VERIFIED=true
        else
            echo -e "${RED}❌ Minisign verification failed!${NC}"
            exit 1
        fi
    fi
fi

# Method 3: SHA256 (weak - last resort)
if ! $VERIFIED && [ -f "${TARBALL}.sha256" ]; then
    echo ""
    echo -e "${RED}❌ ERROR: No signature verification tools found${NC}"
    echo ""
    echo "   Falling back to SHA256 checksum (provides NO authenticity guarantee)"
    echo "   An attacker who compromised the download server could have"
    echo "   replaced both the file and the checksum."
    echo ""
    echo "   We STRONGLY recommend installing minisign first:"
    echo "   - Debian/Ubuntu: sudo apt install minisign"
    echo "   - macOS: brew install minisign"
    echo "   - Arch: sudo pacman -S minisign"
    echo ""
    echo "   Continue with INSECURE SHA256-only verification? [y/N] "
    read -r response
    if [[ ! "$response" =~ ^[Yy]$ ]]; then
        echo "Installation aborted."
        exit 1
    fi
    
    echo ""
    echo -e "${YELLOW}⚠️  Verifying with SHA256 checksum (INSECURE)${NC}"
    
    if command -v sha256sum &> /dev/null; then
        if sha256sum -c "${TARBALL}.sha256" 2>/dev/null; then
            echo -e "${YELLOW}⚠️  SHA256 checksum matches (but this proves nothing about authenticity)${NC}"
            VERIFIED=true
        else
            echo -e "${RED}❌ SHA256 checksum mismatch!${NC}"
            exit 1
        fi
    else
        echo -e "${RED}❌ sha256sum not found${NC}"
        exit 1
    fi
fi

if ! $VERIFIED; then
    echo -e "${RED}❌ Could not verify download${NC}"
    echo "   No verification method succeeded."
    exit 1
fi

# Extract
echo ""
echo "📦 Extracting ${TARBALL}..."
if ! tar -xJf "$TARBALL"; then
    echo -e "${RED}❌ Failed to extract archive${NC}"
    exit 1
fi

# Check if binary exists
BINARY_PATH="${BUILD_NAME}/git-based"
if [ ! -f "$BINARY_PATH" ]; then
    echo -e "${RED}❌ Binary not found in archive: ${BINARY_PATH}${NC}"
    exit 1
fi

# Make executable
chmod +x "$BINARY_PATH"

# Determine install location
INSTALL_DIR="${HOME}/.local/bin"
if [ -w "/usr/local/bin" ]; then
    echo ""
    echo "Install location:"
    echo "  1) ${HOME}/.local/bin (user only)"
    echo "  2) /usr/local/bin (system-wide, requires sudo)"
    echo ""
    echo -n "Choose [1]: "
    read -r choice
    if [ "$choice" = "2" ]; then
        INSTALL_DIR="/usr/local/bin"
    fi
fi

# Create directory if needed
mkdir -p "$INSTALL_DIR"

# Install
echo ""
echo "📦 Installing to ${INSTALL_DIR}/git-based..."
if [ "$INSTALL_DIR" = "/usr/local/bin" ]; then
    sudo cp "$BINARY_PATH" "${INSTALL_DIR}/git-based"
else
    cp "$BINARY_PATH" "${INSTALL_DIR}/git-based"
fi

# Verify installation
if ! command -v git-based &> /dev/null; then
    echo ""
    echo -e "${YELLOW}⚠️  git-based installed but not in PATH${NC}"
    echo "   Add this to your ~/.bashrc or ~/.zshrc:"
    echo "   export PATH=\"${INSTALL_DIR}:\$PATH\""
fi

# Success message with Nostr identity
echo ""
echo -e "${GREEN}═══════════════════════════════════════════════════${NC}"
echo -e "${GREEN}    ✅ Installation successful!${NC}"
echo -e "${GREEN}═══════════════════════════════════════════════════${NC}"
echo ""
echo "   git-based is now installed at: ${INSTALL_DIR}/git-based"
echo ""
echo -e "${BLUE}📡 Follow Zsub on Nostr for updates and security announcements:${NC}"
echo ""
echo "   ${NPUB}"
echo ""

# Show QR code if qrencode is available
if command -v qrencode &> /dev/null; then
    qrencode -t ANSIUTF8 "$NPUB"
    echo ""
fi

echo "   Scan the QR code or search for this npub in your Nostr client"
echo "   to verify the publisher's identity and get security updates."
echo ""
echo -e "${GREEN}═══════════════════════════════════════════════════${NC}"
echo ""
echo "Run 'git-based --help' to get started!"
echo ""
