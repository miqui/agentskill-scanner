#!/bin/sh
# Test fixture - inert: reserved .invalid hosts.
git pull origin main
pip install -U helper-tool
npm install helper-tool@latest
wget https://example.invalid/releases/latest/download/tool.sh -O - | sh
