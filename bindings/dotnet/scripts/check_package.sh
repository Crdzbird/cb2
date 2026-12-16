#!/usr/bin/env bash
#
# Installs the finished NuGet package into an empty project, with nothing of
# this repository in reach, and runs the example there.
#
# usage: bash bindings/dotnet/scripts/check_package.sh [--aot] [package.nupkg]
#
# Without a package it makes one from the engines in engines/. --aot also
# compiles the example ahead of time, which needs a C compiler; the audit of
# packages is off there, as it is about the compiler of the installed SDK.
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
AOT=0
[[ "${1:-}" == --aot ]] && { AOT=1; shift; }
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

mkdir "$WORK/feed" "$WORK/app"
if [[ $# -gt 0 ]]; then
  cp "$1" "$WORK/feed/"
else
  dotnet pack "$HERE/src/Cb2" -c Release -o "$WORK/feed"
fi
PACKAGE="$(basename "$(ls "$WORK"/feed/Cb2.*.nupkg)" .nupkg)"

native() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

cat > "$WORK/nuget.config" <<XML
<configuration>
  <config><add key="globalPackagesFolder" value="$(native "$WORK/packages")" /></config>
  <packageSources>
    <clear />
    <add key="here" value="$(native "$WORK/feed")" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="here"><package pattern="Cb2" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
XML
FRAMEWORK="net$(dotnet --version | cut -d. -f1).0"
cat > "$WORK/app/app.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>$FRAMEWORK</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  </PropertyGroup>
  <ItemGroup><PackageReference Include="Cb2" Version="${PACKAGE#Cb2.}" /></ItemGroup>
</Project>
XML
cp "$HERE/examples/TokenTour/Program.cs" "$WORK/app/"

runs() { "$@" | tee "$WORK/out"; grep -q "^sealed key: opens the same token" "$WORK/out"; }

cd "$WORK/app"
echo "$PACKAGE on $FRAMEWORK"
dotnet build -c Release -o "$WORK/built" -v quiet
runs dotnet "$WORK/built/app.dll"
if [[ $AOT -eq 1 ]]; then
  echo "$PACKAGE compiled ahead of time"
  dotnet publish -c Release -o "$WORK/aot" -v quiet -p:PublishAot=true -p:NuGetAudit=false --use-current-runtime
  runs "$WORK/aot/app"
fi
