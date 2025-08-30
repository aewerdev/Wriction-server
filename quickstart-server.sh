#!/bin/bash

# Wriction Server Quickstart Script
# This script automatically kills any processes on port 8081 and starts the Rust backend

echo "🚀 Wriction Server Quickstart"
echo "==============================="

# Check if we're in the correct directory
if [ ! -f "Cargo.toml" ]; then
    echo "❌ Error: Cargo.toml not found. Please run this script from the wriction root directory."
    exit 1
fi

# Kill any existing processes on port 8081 (HTTP server)
echo "🧹 Cleaning up existing processes on port 8081..."
if lsof -ti:8081 >/dev/null 2>&1; then
    echo "   Found processes on port 8081, killing them..."
    lsof -ti:8081 | xargs kill -9 2>/dev/null
    echo "   ✅ Port 8081 cleaned up"
else
    echo "   ✅ Port 8081 is already free"
fi

# Kill any existing processes on port 7071 (TCP server)
echo "🧹 Cleaning up existing processes on port 7071..."
if lsof -ti:7071 >/dev/null 2>&1; then
    echo "   Found processes on port 7071, killing them..."
    lsof -ti:7071 | xargs kill -9 2>/dev/null
    echo "   ✅ Port 7071 cleaned up"
else
    echo "   ✅ Port 7071 is already free"
fi

# Check if PostgreSQL is running
echo "🔍 Checking PostgreSQL connection..."
if ! pg_isready -h localhost -p 5432 >/dev/null 2>&1; then
    echo "⚠️  Warning: PostgreSQL doesn't seem to be running on localhost:5432"
    echo "   Please make sure PostgreSQL is running with database 'wriction'"
    echo "   You can start it with: brew services start postgresql@15"
    echo "   Or with Docker: docker run -d -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=wriction -p 5432:5432 postgres:15"
    echo ""
    read -p "Do you want to continue anyway? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
else
    echo "   ✅ PostgreSQL is running"
fi

# Check if .env file exists
if [ ! -f ".env" ]; then
    echo "📝 Creating .env file with default configuration..."
    cat > .env << 'EOF'
DATABASE_URL=postgres://postgres:postgres@localhost:5432/wriction
DB_MAX_CONNECTIONS=10
DB_MIN_CONNECTIONS=0
DB_ACQUIRE_TIMEOUT_MS=10000
HTTP_HOST=127.0.0.1
HTTP_PORT=8081
TCP_HOST=127.0.0.1
TCP_PORT=7071
RUST_LOG=info
EOF
    echo "   ✅ .env file created"
else
    echo "   ✅ .env file already exists"
fi

echo ""
echo "🔧 Building and starting Wriction server..."
echo "   - HTTP API will be available at: http://127.0.0.1:8081"
echo "   - TCP transport will be available at: 127.0.0.1:7071"
echo "   - Database: localhost:5432/wriction"
echo "   🔒 SECURITY: All messages are E2E encrypted with ChaCha20-Poly1305"
echo "   🛡️ PRIVACY: Server cannot decrypt message content"
echo ""
echo "📊 Server logs will appear below:"
echo "=================================="

# Start the server
cargo run