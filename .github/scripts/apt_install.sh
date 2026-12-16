#!/usr/bin/env bash
# Installs Ubuntu packages on a GitHub runner.
#
# usage: apt_install.sh <package>...
#
# The runners also list Microsoft's package server, and apt-get update
# fails as a whole when that one refuses, as it does at times. Nothing here
# comes from it, so it is taken off the list first.
set -euo pipefail
sudo rm -f /etc/apt/sources.list.d/microsoft-prod.list /etc/apt/sources.list.d/microsoft-prod.sources
sudo apt-get -o Acquire::Retries=3 update
sudo apt-get -o Acquire::Retries=3 install -y "$@"
