#!/usr/bin/env bash
set -euo pipefail
cd /home/ireddragonicy/Data/projects/pc

for crate in pc-mcp-computer pc-mcp-server pc-mcp; do
  echo ">>> Publishing $crate v1.2.0 ..."
  while true; do
    if cargo publish -p "$crate" --allow-dirty; then
      echo ">>> SUCCESS: $crate v1.2.0 is LIVE on crates.io!"
      break
    fi
    echo ">>> Rate-limited by crates.io; retrying $crate in 60s..."
    sleep 60
  done
done

echo ">>> ALL DONE! Users can now run: cargo install pc-mcp"
