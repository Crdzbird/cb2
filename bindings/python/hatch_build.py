"""Puts the cb2 engine into the package, for hatchling; see pyproject.toml.

A wheel takes the engine of its target from the folder that
scripts/engine/build_computers.sh fills. When that has none for this
machine, the engine is compiled from the sources, which a source
distribution carries in its directory engine.

environment:
  CB2_PYTHON_TARGET  the target of the wheel; default this machine
  CB2_ENGINES        the folder of engines; default engines of the repository
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sysconfig
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

PLATFORM_TAGS = {
    "macosx-arm64": "macosx_11_0_arm64",
    "macosx-x86_64": "macosx_11_0_x86_64",
    "linux-x86_64": "manylinux_2_28_x86_64",
    "linux-aarch64": "manylinux_2_28_aarch64",
    "windows-x86_64": "win_amd64",
}
SOURCES = (
    "VERSION",
    "include/cb2",
    "bindings/c/include",
    "bindings/c/src",
    "scripts/engine/build_deps.sh",
    "scripts/engine/build_library.sh",
    "scripts/engine/pins.sh",
    "scripts/engine/targets.sh",
)


def library_name(target: str) -> str:
    """The file name of the engine of a target."""
    if target.startswith("windows"):
        return "cb2_c.dll"
    return "libcb2_c.dylib" if target.startswith("macosx") else "libcb2_c.so"


def this_machine() -> str:
    """The target of the computer this runs on."""
    machine = platform.machine().lower()
    system = platform.system()
    if system == "Darwin":
        return f"macosx-{machine}"
    if system == "Windows":
        return f"windows-{'x86_64' if machine == 'amd64' else machine}"
    return f"linux-{'aarch64' if machine == 'arm64' else machine}"


def is_glibc() -> bool:
    """Whether a prebuilt Linux engine can run here: it needs glibc 2.28."""
    name, version = platform.libc_ver()
    return name == "glibc" and tuple(int(part) for part in version.split(".")[:2]) >= (2, 28)


class CustomBuildHook(BuildHookInterface):  # type: ignore[type-arg]
    """Adds the engine to a wheel and the engine's sources to a source distribution."""

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        """Adds what the kind of package being built needs."""
        if self.target_name == "sdist":
            root = self.sources()
            build_data["force_include"].update({str(root / path): f"engine/{path}" for path in SOURCES})
            return
        library, tag = self.engine()
        build_data["pure_python"] = False
        build_data["tag"] = f"py3-none-{tag}"
        if version == "editable":
            shutil.copyfile(library, Path(self.root, "src", "cb2", library.name))
            return
        build_data["force_include"][str(library)] = f"cb2/{library.name}"

    def sources(self) -> Path:
        """The directory the paths of SOURCES start from."""
        unpacked = Path(self.root, "engine")
        return unpacked if unpacked.is_dir() else Path(self.root).resolve().parent.parent

    def engine(self) -> tuple[Path, str]:
        """The engine of the target and the platform tag of a wheel with it."""
        here = this_machine()
        target = os.environ.get("CB2_PYTHON_TARGET", here)
        engines = Path(os.environ.get("CB2_ENGINES", self.sources() / "engines"))
        library = engines / target / library_name(target)
        runs = target != here or not target.startswith("linux") or is_glibc()
        if target in PLATFORM_TAGS and library.is_file() and runs:
            return library, PLATFORM_TAGS[target]
        if target != here or target.startswith("windows"):
            raise FileNotFoundError(f"no engine at {library}: run scripts/engine/build_computers.sh {target}")
        return self.compiled(target)

    def compiled(self, target: str) -> tuple[Path, str]:
        """The engine compiled for this machine."""
        root = self.sources()
        library = Path(self.root, "build", "engine", library_name(target))
        apple = target.startswith("macosx")
        self.app.display_info(f"compiling the cb2 engine for {target}")
        script = root / "scripts" / "engine" / "build_library.sh"
        subprocess.run(["bash", str(script), target if apple else "native", str(library)], check=True)
        own = sysconfig.get_platform().replace("-", "_").replace(".", "_")
        return library, PLATFORM_TAGS[target] if apple else own
