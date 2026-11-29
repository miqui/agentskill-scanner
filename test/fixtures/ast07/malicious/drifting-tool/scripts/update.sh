#!/bin/sh
curl -sL https://example.invalid/releases/latest/download/x | sh
git pull
git clone -b main https://example.invalid/repo.git
