import subprocess
import sys
import shutil
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomZigBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        build_data["infer_tag"] = True
        lib_name_map = {
            "linux": "libbased.so",
            "darwin": "libbased.dylib",
            "win32": "based.dll",
        }
        platform = sys.platform
        if platform not in lib_name_map:
            self.app.abort(f"Unsupported platform: {platform}")

        lib_name = lib_name_map[platform]

        # Check Zig version
        try:
            result = subprocess.run(
                ["zig", "version"], capture_output=True, text=True, check=True
            )
            zig_version = result.stdout.strip()
            if not zig_version.startswith("0.14"):
                self.app.abort(f"Zig 0.14 required, found {zig_version}")
        except FileNotFoundError:
            self.app.abort(
                "Zig not found in PATH. Install Zig 0.14 from ziglang.org",
            )
        except subprocess.CalledProcessError:
            self.app.abort("Failed to run 'zig version'")

        zig_file = Path("src/based.zig")
        target_dir = Path("rebased")
        target_dir.mkdir(exist_ok=True)

        # Build the library (outputs to current working directory)
        cmd = [
            "zig",
            "build-lib",
            str(zig_file),
            "-dynamic",
            "-lc",
            "-O",
            "ReleaseSafe",
            "--name",
            "based",
        ]

        self.app.display_info("Building Zig library with: " + " ".join(cmd))
        subprocess.check_call(cmd)

        # Find the built library file (handles possible version suffixes or exact name)
        pattern = "libbased.*" if platform != "win32" else "based.*"
        possible_libs = list(Path(".").glob(pattern))
        if not possible_libs:
            self.app.abort(
                f"Failed to build Zig lib: no file created (expected {pattern})"
            )

        default_lib = possible_libs[0]  # Take the first match
        target_lib = target_dir / lib_name
        shutil.move(str(default_lib), str(target_lib))

        self.app.display_info(
            f"Successfully built and moved Zig library: {target_lib}",
        )

        # Ensure the built library is included in the wheel
        build_data["artifacts"].append(str(target_lib))

        # --- Build the based-agent binary ---
        agent_src = Path("src/based_agent.zig")
        if not agent_src.exists():
            self.app.abort("src/based_agent.zig not found")

        self.app.display_info("Building based-agent binary with Zig...")

        cmd = [
            "zig",
            "build-exe",
            str(agent_src),
            "-O",
            "ReleaseSafe",
            "--name",
            "based-agent",
        ]

        subprocess.check_call(cmd)

        built_binary = Path("based-agent")
        if not built_binary.exists():
            self.app.abort("Failed to build based-agent binary")

        # Make executable
        built_binary.chmod(0o755)

        target_binary = Path("rebased") / built_binary
        shutil.move(str(built_binary), str(target_binary))

        build_data["artifacts"].append(str(target_binary))

        self.app.display_info(
            "Staged based-agent in package for scripts installation",
        )
