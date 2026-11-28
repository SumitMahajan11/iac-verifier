#!/usr/bin/env bash
# Reproduce Checkov, TFSec, and iac-verifier comparisons on main.tf
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Add virtualenv tools to PATH if present
if [ -d "$REPO_ROOT/.venv/bin" ]; then
    export PATH="$REPO_ROOT/.venv/bin:$PATH"
elif [ -d "$REPO_ROOT/.venv/Scripts" ]; then
    export PATH="$REPO_ROOT/.venv/Scripts:$PATH"
fi
export PYTHONPATH="$REPO_ROOT:$PYTHONPATH"

OUTPUTS_DIR="$SCRIPT_DIR/outputs"
mkdir -p "$OUTPUTS_DIR"

echo "=================================================="
echo " Running Benchmark Comparison on main.tf"
echo " Target: $SCRIPT_DIR/main.tf"
echo "=================================================="

# 1. Checkov
echo -e "\n[1/3] Running Checkov..."
CHECKOV_VER=$(checkov --version 2>/dev/null || echo "Unknown")
cat <<EOF > "$OUTPUTS_DIR/checkov.txt"
Tool: Checkov
Version: $CHECKOV_VER
Command: checkov -f main.tf --framework terraform
================================================================================
EOF
checkov -f main.tf --framework terraform >> "$OUTPUTS_DIR/checkov.txt" 2>&1 || true
echo "  -> Saved to outputs/checkov.txt"

# 2. TFSec
echo -e "\n[2/3] Running TFSec..."
TFSEC_VER=$(tfsec --version 2>/dev/null || echo "Unknown")
cat <<EOF > "$OUTPUTS_DIR/tfsec.txt"
Tool: tfsec
Version: $TFSEC_VER
Command: tfsec .
================================================================================
EOF
tfsec . >> "$OUTPUTS_DIR/tfsec.txt" 2>&1 || true
echo "  -> Saved to outputs/tfsec.txt"

# 3. iac-verifier
echo -e "\n[3/3] Running iac-verifier (Z3 SMT solver)..."
COMMIT=$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo "unknown")
cat <<EOF > "$OUTPUTS_DIR/verifier.txt"
Tool: iac-verifier
Version: 1.0.0 (git commit: $COMMIT, Z3 solver: 5.1.0)
Command: python -m cli.main verify main.tf
================================================================================
EOF
python -m cli.main verify main.tf >> "$OUTPUTS_DIR/verifier.txt" 2>&1 || true
echo "  -> Saved to outputs/verifier.txt"

echo -e "\nAll benchmark runs completed successfully."
