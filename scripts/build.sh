#!/bin/bash

set -e

APP_NAME="zrh-scanner"
VERSION="1.0.0"
BUILD_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

LDFLAGS="-X main.version=${VERSION} -X main.buildTime=${BUILD_TIME} -s -w"

echo "🔨 Building ${APP_NAME} v${VERSION}..."

# Create output directory
mkdir -p dist

# Build for current platform
echo "📦 Building for current platform..."
go build -ldflags "${LDFLAGS}" -o "dist/${APP_NAME}" ./cmd/scanner

# Build for multiple platforms (optional)
# echo "📦 Building for Linux AMD64..."
# GOOS=linux GOARCH=amd64 go build -ldflags "${LDFLAGS}" -o "dist/${APP_NAME}-linux-amd64" ./cmd/scanner

# echo "📦 Building for Windows AMD64..."
# GOOS=windows GOARCH=amd64 go build -ldflags "${LDFLAGS}" -o "dist/${APP_NAME}-windows-amd64.exe" ./cmd/scanner

# echo "📦 Building for macOS AMD64..."
# GOOS=darwin GOARCH=amd64 go build -ldflags "${LDFLAGS}" -o "dist/${APP_NAME}-darwin-amd64" ./cmd/scanner

# echo "📦 Building for macOS ARM64..."
# GOOS=darwin GOARCH=arm64 go build -ldflags "${LDFLAGS}" -o "dist/${APP_NAME}-darwin-arm64" ./cmd/scanner

echo "✅ Build complete!"
echo "📂 Binary location: dist/${APP_NAME}"
echo ""
echo "Run with: ./dist/${APP_NAME} --help"
