#!/bin/bash
#
# Blue/Green Management Wrapper Script
#
# This script provides a convenient wrapper for managing RES blue/green deployments
# by creating CNAME records for web and vdi endpoints.
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_SCRIPT="${SCRIPT_DIR}/blue_green_manager/manage_blue_green.py"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_info() {
    echo -e "${BLUE}ℹ${NC} $1"
}

print_success() {
    echo -e "${GREEN}✓${NC} $1"
}

print_error() {
    echo -e "${RED}✗${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}⚠${NC} $1"
}

# Check if Python script exists
if [ ! -f "$PYTHON_SCRIPT" ]; then
    print_error "Python script not found: $PYTHON_SCRIPT"
    exit 1
fi

# Check if Python is available
if ! command -v python3 &> /dev/null; then
    print_error "python3 is not installed or not in PATH"
    exit 1
fi

# Show usage if no arguments provided
if [ $# -eq 0 ]; then
    echo "RES Blue/Green Deployment Manager"
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Required Options:"
    echo "  --domain DOMAIN              Base domain name (e.g., example.com)"
    echo "  --environment ENV            Environment name (blue or green)"
    echo ""
    echo "Load Balancer Options (choose one):"
    echo "  --stack-name NAME            Get LB DNS from CloudFormation stack"
    echo "  OR"
    echo "  --web-lb DNS                 Web load balancer DNS name"
    echo "  --vdi-lb DNS                 VDI load balancer DNS name"
    echo ""
    echo "Optional:"
    echo "  --ttl SECONDS                DNS TTL in seconds (default: 300)"
    echo "  --dry-run                    Preview changes without applying"
    echo "  -h, --help                   Show detailed help"
    echo ""
    echo "Examples:"
    echo "  # Create CNAMEs from CloudFormation stack"
    echo "  $0 --domain example.com --environment blue --stack-name res-blue-stack"
    echo ""
    echo "  # Create CNAMEs with explicit load balancer DNS"
    echo "  $0 --domain example.com --environment green \\"
    echo "     --web-lb web-alb-123.us-east-1.elb.amazonaws.com \\"
    echo "     --vdi-lb vdi-alb-456.us-east-1.elb.amazonaws.com"
    echo ""
    echo "  # Dry run to preview changes"
    echo "  $0 --domain example.com --environment blue --stack-name res-blue --dry-run"
    echo ""
    exit 0
fi

# Show help from Python script if requested
if [[ "$1" == "-h" ]] || [[ "$1" == "--help" ]]; then
    python3 "$PYTHON_SCRIPT" --help
    exit 0
fi

# Execute the Python script with all arguments
print_info "Executing blue/green manager..."
echo ""

python3 "$PYTHON_SCRIPT" "$@"
exit_code=$?

echo ""
if [ $exit_code -eq 0 ]; then
    print_success "Blue/Green management completed successfully"
else
    print_error "Blue/Green management failed with exit code: $exit_code"
fi

exit $exit_code
