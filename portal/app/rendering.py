"""Shared, fail-closed offline tool execution for all worker actions.

Acquisition, database access and publication stay in the caller. Native tools
see only explicitly staged inputs, private scratch space and an empty network.
"""
from __future__ import annotations

import json
import os
import platform
import re
import struct
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time
import tempfile
import contextlib
import secrets
import shutil
from pathlib import PurePosixPath

from .action_supervisor import supervised_command
from .scanner_errors import (ScannerDiagnostic, scanner_failure_message, scanner_failure_reason,
                             scanner_os_error_reason, scanner_stage)


if __name__ == "__main__":
    # Run -m through the package module before defining a second RendererError
    # under __main__. Helm assessment catches the one from app.rendering.
    from .rendering import main as cli_main

    raise SystemExit(cli_main())


class RendererError(RuntimeError):
    def __init__(self, message, *, value_paths=(), infrastructure=False, reason=None, scanner_diagnostic=None,
                 template_location=None, helm_message=None):
        super().__init__(message)
        self.value_paths = list(value_paths)
        self.infrastructure = infrastructure
        self.reason = reason
        self.scanner_diagnostic = scanner_diagnostic
        self.template_location = template_location
        self.helm_message = helm_message if isinstance(helm_message, str) and helm_message in HELM_MESSAGES else None


def renderer_failure_reason(stderr):
    """Classify known native failures without retaining stderr or supplied values."""
    text = stderr.lower()
    if ('must specify --enable-helm' in text or 'is helm installed?' in text
            or ('helm' in text and 'executable file not found' in text)):
        return 'helm_unavailable'
    if any(marker in text for marker in ('helm pull', 'failed to fetch', 'failed to download',
                                         'looks like', 'no cached repo found', 'chart repository')):
        return 'artifact_retrieval_failed'
    if any(marker in text for marker in ('values don\'t meet the specifications', 'values do not meet the specifications',
                                         'cannot unmarshal', 'error converting yaml to json', 'yaml: line')):
        return 'invalid_values_or_yaml'
    if any(marker in text for marker in ('no such file or directory', 'must resolve to a file',
                                         'unable to find one of', 'missing in charts/ directory')):
        return 'missing_resource'
    if missing_value_paths(stderr) or 'nil pointer evaluating' in text:
        return 'required_values'
    if any(marker in text for marker in ('execution error at', 'template:', 'error calling', 'parse error at')):
        return 'template_error'
    if any(marker in text for marker in ('failed to find unique target for patch', 'no matches for id', 'unable to find target')):
        return 'patch_target_missing'
    return 'render_failed'


def missing_value_paths(stderr):
    # Retain identifiers only, never arbitrary template messages or supplied values.
    identifier = r"[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*"
    paths = re.findall(r"\.Values\.(" + identifier + r")", stderr)
    # Chart validation often names keys in backticks rather than Go expressions.
    paths += re.findall(r"`(" + identifier + r")`", stderr)
    # Helm required() messages also use unquoted dotted configuration keys.
    paths += re.findall(r"(?i)please set (" + identifier + r")", stderr)
    return sorted({path for path in paths if len(path) <= 160})[:50]


# A chart can put an arbitrary secret into fail/required, including text that
# looks like another Helm error. Publish only known literals and fixed diagnoses.
_HELM_VALIDATIONS = frozenset({
    "A Cluster name is required!",
    "At least one collector should be enabled",
    "No destinations found that can accept metrics from the Kubernetes Cluster metrics feature.",
    "The kube-state-metrics configuration requires a connection to kube-state-metrics",
    "The metrics collector is enabled, but there are no enabled features that will use it.",
})
_HELM_REASONS = {
    "required_values": "A required Helm value is missing. Supply it in a values file.",
    "invalid_values_or_yaml": "Helm rejected the YAML or chart values. Check syntax and value types.",
    "missing_resource": "Helm could not find a required file or dependency. Check the chart contents.",
    "artifact_retrieval_failed": "Helm could not retrieve a chart. Supply its dependencies locally.",
    "template_error": "Helm template execution failed. Check the template and its input values.",
    "render_failed": "Helm could not render this chart. Check the chart metadata and supplied values.",
}
_HELM_DETAILS = {
    "unexpected eof": "Helm template parse error (unexpected EOF). Check for an unclosed block.",
    "parse error at (": "Helm could not parse the template. Check the Go template syntax.",
    "nil pointer evaluating": "Helm encountered a nil pointer. Check that the parent values are defined.",
    "can't evaluate field": "Helm could not read a field. Check the type and structure of its parent value.",
    "missing in charts/ directory": "Helm dependencies are missing. Include them in the charts/ directory.",
    "meet the specifications": "Helm values failed schema validation. Check required fields and types in values.schema.json.",
    "mapping values are not allowed": "Helm YAML parse error (mapping values are not allowed). Check indentation and quoting.",
    "yaml parse error on ": "Helm produced invalid YAML. Check indentation and quoting in the rendered manifest.",
    "requires kubeversion": "The chart requires a different Kubernetes version. Check kubeVersion in Chart.yaml.",
}
HELM_MESSAGES = _HELM_VALIDATIONS.union(_HELM_REASONS.values(), _HELM_DETAILS.values())


def _helm_failure(stderr):
    """Decode Helm 3 and 4 error headers. Never forward the free-form message."""
    # Helm may print warnings before the error and a --debug suggestion after it.
    header = re.search(r"(?m)^Error: ", stderr)
    start = header.end() if header else 0
    body = stderr[start:start + 16384].strip()
    validation = body.startswith("execution error at (")
    # The entire payload after this header is controlled by required/fail.
    # Do not use it even to classify network, syntax or dependency failures.
    reason = "template_error" if validation else renderer_failure_reason(body)
    location = re.match(
        r"(?:(?:execution|parse) error at \(|template: )?"
        r"([A-Za-z0-9_./+-]{1,250}):([1-9][0-9]{0,7})(?::[0-9]{1,8})?(?:\)?: |[\r\n]|$)", body)
    template_location = None
    if location:
        path = PurePosixPath(location[1])
        if not path.is_absolute() and ".." not in path.parts and "templates" in path.parts:
            template_location = (path.as_posix(), int(location[2]))
            if reason == "render_failed":
                reason = "template_error"
    message = _HELM_REASONS.get(reason, _HELM_REASONS["render_failed"])
    paths = []
    if validation and template_location:
        first_line = body[location.end():].lstrip().split("\n", 1)[0].strip()
        if first_line in _HELM_VALIDATIONS:
            message = first_line
    elif not validation:
        lower = body.lower()
        message = next((text for marker, text in _HELM_DETAILS.items() if marker in lower), message)
        # Match the operand printed by the Go template engine, never a value
        # path supplied in an arbitrary line of text.
        operand = re.match(r"nil pointer evaluating (\.Values\.[\w.-]{1,160})", body)
        if template_location:
            operand = re.match(r'\s*executing "[^"\r\n]{1,250}" at <(\$?\.Values\.[\w.-]{1,160})>:'
                               r'\s*nil pointer evaluating', body[location.end():])
        if operand:
            paths = missing_value_paths(operand[1])
    return RendererError(message, reason=reason, value_paths=paths,
                         template_location=template_location, helm_message=message)


def helm_error_text(diagnostic):
    """Format a diagnostic whose location and paths were verified against the chart."""
    message = diagnostic.get("message")
    if not isinstance(message, str) or message not in HELM_MESSAGES:
        message = _HELM_REASONS.get(diagnostic.get("reason"), _HELM_REASONS["render_failed"])
    if diagnostic.get("template") and diagnostic.get("line"):
        message = f'{diagnostic["template"]}:{diagnostic["line"]}: {message}'
    paths = diagnostic.get("value_paths", ())
    if paths:
        message += f" (values: {', '.join(paths[:5])})"
    return message[:1200]


def _helm_source_failure(error, chart):
    """Confirm direct-render provenance in the staged chart, without following links."""
    from .helm_assessment_rules import VALUE, validation_rules
    from .helm_assessment_sources import MAX_TEXT, public_path

    name, line = error.template_location
    parts = PurePosixPath(name).parts
    if parts[0] != "templates":
        parts = parts[1:]  # Helm prefixes the path with the root chart name.
    if not parts or parts[0] not in {"templates", "charts"} or ".." in parts:
        return error
    path = chart
    try:
        for part in parts:
            path = path / part
            if path.is_symlink():
                return error
        if not path.is_file() or path.stat().st_size > MAX_TEXT:
            return error
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return error
    lines = text.split("\n")
    if line < 1 or line > len(lines):
        return error
    reason, message = error.reason, error.helm_message
    paths = set(error.value_paths).intersection(VALUE.findall(lines[line - 1]))
    for number, kind, operands in validation_rules(text):
        if number != line:
            continue
        paths.update(operands)
        if kind == "required" and message == _HELM_REASONS["template_error"]:
            reason, message = "required_values", _HELM_REASONS["required_values"]
    verified = sorted(paths)
    detail = helm_error_text(dict(message=message, template=public_path("/".join(parts)),
                                  line=line, value_paths=verified))
    return RendererError(detail, reason=reason, value_paths=verified,
                         template_location=error.template_location, helm_message=message)


TOOLS = {
    "helm": ("/usr/local/bin/helm", []),
    "kustomize": ("/usr/local/bin/kubectl", ["kustomize"]),
    "compose": ("/usr/local/bin/docker-compose", []),
}
SCANNERS = {name: ("/usr/local/bin/" + name, []) for name in ("syft", "grype", "trivy", "dockle")}
PLATFORM = sys.platform


def _effective_uid() -> int:
    return os.geteuid()


def sandbox_command(tool: str, args: list[str], cwd: str | Path, *,
                    read_only=None, writable=None, environment=None, probe=False,
                    _identity_prepared=False) -> list[str]:
    if PLATFORM != "linux":
        raise RendererError("Offline actions require Linux isolation", infrastructure=True)
    if _effective_uid() == 0 and not _identity_prepared:
        raise RendererError("Offline actions require a non-root tool identity", infrastructure=True)
    available = {**TOOLS, **SCANNERS}
    if tool not in available:
        raise RendererError("Unsupported offline tool")
    required = {"helm": {"template", "lint"}, "compose": {"config"}}
    command_index = 0
    if tool == "compose":
        # Compose's global options precede the subcommand in Discovery.
        while command_index < len(args) and args[command_index] in {
            "--project-name", "-p", "--file", "-f", "--env-file", "--profile",
        }:
            if command_index + 1 >= len(args):
                raise RendererError("Incomplete Compose rendering option")
            command_index += 2
    if not probe and tool in required and (command_index >= len(args) or args[command_index] not in required[tool]):
        raise RendererError("Only offline rendering commands are permitted")
    forbidden = ("--enable-helm", "--enable-alpha-plugins", "--enable-exec",
                 "--post-renderer", "--post-renderer-args", "--dependency-update")
    if any(str(arg).split("=", 1)[0] in forbidden for arg in args):
        raise RendererError("Renderer extensions are disabled")
    executable, prefix = available[tool]
    if not Path("/usr/bin/bwrap").is_file() or not Path(executable).is_file():
        raise RendererError("Required isolated tool is unavailable", infrastructure=True)
    source = Path(cwd).resolve(strict=True)
    if not source.is_dir() or source == Path("/"):
        raise RendererError("Invalid action source directory")
    # Only static native renderer binaries and this job's source are visible.
    # No worker /proc, environment, application files, database or upload volume.
    # Keep the private PID namespace without mounting procfs: Docker's locked
    # /proc masks can prevent a nested user namespace from creating that mount.
    command = ["/usr/bin/bwrap", "--die-with-parent", "--new-session",
               "--unshare-all", "--unshare-user", "--cap-drop", "ALL",
               "--clearenv", "--ro-bind", executable, "/tool",
               "--ro-bind", str(source), "/source", "--tmpfs", "/tmp",
               "--tmpfs", "/cache", "--dir", "/inputs",
               "--dev", "/dev", "--chdir", "/source"]
    destinations = set()
    for flag, mounts in (("--ro-bind", read_only or {}), ("--bind", writable or {})):
        for host, destination in mounts.items():
            target = PurePosixPath(destination)
            if (not target.is_absolute() or '..' in target.parts or str(target) != str(destination)
                    or len(target.parts) < 3 or target.parts[1] not in {"inputs", "cache"}
                    or destination in destinations):
                raise RendererError("Invalid offline action mount")
            destinations.add(destination)
            command += [flag, str(Path(host).resolve(strict=True)), str(target)]
    for key, value in {
        "HOME": "/tmp", "PATH": "/nonexistent", "TMPDIR": "/tmp",
        "HELM_PLUGINS": "/nonexistent", "HELM_CACHE_HOME": "/tmp/helm/cache",
        "HELM_CONFIG_HOME": "/tmp/helm/config", "HELM_DATA_HOME": "/tmp/helm/data",
        "KUBECONFIG": "/nonexistent", "DOCKER_CONFIG": "/nonexistent",
        "COMPOSE_DISABLE_ENV_FILE": "1", "COMPOSE_ANSI": "never",
    }.items():
        command += ["--setenv", key, value]
    # Only scanner policy knobs may be supplied, never process/control secrets.
    permitted = {"GRYPE_DB_CACHE_DIR", "GRYPE_DB_AUTO_UPDATE", "GRYPE_DB_VALIDATE_AGE",
                 "GRYPE_DB_MAX_ALLOWED_BUILT_AGE", "GRYPE_CHECK_FOR_APP_UPDATE",
                 "GRYPE_DB_REQUIRE_UPDATE_CHECK", "GRYPE_DB_VALIDATE_BY_HASH_ON_START",
                 "SYFT_CHECK_FOR_APP_UPDATE", "TRIVY_CACHE_DIR", "TRIVY_OFFLINE_SCAN",
                 "TRIVY_SKIP_DB_UPDATE", "TRIVY_SKIP_JAVA_DB_UPDATE", "TRIVY_SKIP_CHECK_UPDATE",
                 "SYFT_FILE_METADATA_CATALOGER_ENABLED", "SYFT_FILE_METADATA_SELECTION",
                 "GRYPE_SEARCH_INDEXED_ARCHIVES", "GRYPE_SEARCH_UNINDEXED_ARCHIVES"}
    for key, value in (environment or {}).items():
        if key not in permitted:
            raise RendererError("Unsupported offline tool environment setting")
        command += ["--setenv", key, str(value)]
    if tool == "kustomize" and args and args[0] == "build":
        args = args[1:]
    translated = []
    for arg in args:
        value = str(arg)
        if value == str(source) or value.startswith(str(source) + os.sep):
            value = "/source" + value[len(str(source)):]
        translated.append(value)
    return command + ["--", "/tool", *prefix, *translated]


def isolated_runner(tool: str, args: list[str], cwd: str | Path, *,
                    timeout: float = 60, max_output: int | None = None, check_cancelled=None) -> dict[str, str]:
    return offline_runner(tool, args, cwd, timeout=timeout, max_output=max_output,
                          check_cancelled=check_cancelled)


def _copy_action_tree(source: Path, target: Path):
    """Copy private inputs without following links or hiding filesystem errno."""
    target.mkdir()
    with os.scandir(source) as entries:
        for entry in entries:
            destination = target / entry.name
            if entry.is_symlink():
                # copy2 still stats the target before copying a link. An image's
                # /dev/stdout link can then resolve to the broker's own pipe.
                os.symlink(os.readlink(entry.path), destination)
            elif entry.is_dir(follow_symlinks=False):
                _copy_action_tree(Path(entry.path), destination)
            elif entry.is_file(follow_symlinks=False):
                shutil.copy2(entry.path, destination, follow_symlinks=False)
            else:
                raise RendererError("Unsupported scanner input file type", reason="invalid_scanner_input")
    shutil.copystat(source, target)


@contextlib.contextmanager
def _staged_identity(cwd, read_only, writable):
    """Root brokers drop identity; no chown of user inputs or shared databases.

    Scanner workers already execute under a per-attempt identity. Root brokers
    (patch/delivery) use a fresh identity and a private copy, including private
    writable caches. Symlinks are never followed when copying/chowning inputs.
    """
    root = _effective_uid() == 0
    with tempfile.TemporaryDirectory(prefix="cats-action-") as directory:
        staging = Path(directory)
        uid = 200000 + secrets.randbelow(1000000000) if root else None
        def copy(source, label):
            source, target = Path(source), staging / label
            if source.is_symlink():
                raise RendererError("Action mount roots cannot be symlinks")
            try:
                if source.is_dir():
                    _copy_action_tree(source, target)
                else:
                    shutil.copyfile(source, target)
            except OSError as error:
                # Include directory traversal and creation failures, not only files.
                reason = scanner_os_error_reason(error)
                raise RendererError(scanner_failure_message(reason), reason=reason) from error
            return target
        with scanner_stage("input_staging"):
            source = copy(cwd, "source") if root else Path(cwd)
            ro = {copy(path, "read-" + str(i)) if root else Path(path): value
                  for i, (path, value) in enumerate(read_only.items())}
        with scanner_stage("database_staging"):
            rw = {copy(path, "write-" + str(i)): value for i, (path, value) in enumerate(writable.items())}
        try:
            if root:
                staging.chmod(0o711)
                # Change children before their parent, and mode before ownership:
                # brokers intentionally have CHOWN but no DAC_OVERRIDE/FOWNER.
                for parent, folders, files in os.walk(staging, topdown=False, followlinks=False):
                    for path in [*(Path(parent) / n for n in files), Path(parent)]:
                        if path == staging or path.is_symlink():
                            continue
                        path.chmod(0o700 if path.is_dir() else 0o600)
                        os.chown(path, uid, uid)
            yield source, ro, rw, ({"user": uid, "group": uid, "extra_groups": []} if root else {})
        finally:
            if root:
                # Reclaim only our own copies; cleanup never follows input links.
                from .scan_runtime import reclaim
                reclaim(staging)


def offline_runner(tool: str, args: list[str], cwd: str | Path, *,
                   read_only=None, writable=None, environment=None, timeout: float = 600,
                   max_output: int | None = None, check_cancelled=None, _probe=False) -> dict[str, str]:
    if PLATFORM != "linux":
        raise RendererError("Offline actions require Linux isolation", infrastructure=True)
    with _staged_identity(cwd, read_only or {}, writable or {}) as (source, ro, rw, privileges):
        original = str(Path(cwd).resolve())
        translated = [str(source) + str(arg)[len(original):]
                      if str(arg) == original or str(arg).startswith(original + os.sep) else str(arg)
                      for arg in args]
        command = sandbox_command(tool, translated, source, read_only=ro, writable=rw,
                                  environment=environment, probe=_probe, _identity_prepared=bool(privileges))
        return _execute(tool, command, privileges, timeout, max_output, check_cancelled)


def _execute(tool, command, privileges, timeout, max_output, check_cancelled):
    """Bound wall time and optional output budget; spool native output to disk."""
    if max_output is None:
        max_output = 64 * 1024 * 1024
    with child_seccomp() as policy:
        command[1:1] = ["--seccomp", str(policy.fileno())]
        process = subprocess.Popen(supervised_command(command, pass_fds=(policy.fileno(),)),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env={"PATH": "/usr/bin:/bin"}, start_new_session=True,
                                   pass_fds=(policy.fileno(),), **privileges)
    outputs = {name: tempfile.TemporaryFile() for name in ("stdout", "stderr")}
    output_size = 0
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            for name in outputs:
                selector.register(getattr(process, name), selectors.EVENT_READ, name)
            next_check = 0.0
            while selector.get_map() or process.poll() is None:
                now = time.monotonic()
                if check_cancelled and now >= next_check:
                    check_cancelled()
                    next_check = now + 1
                remaining = deadline - now
                if remaining <= 0:
                    raise RendererError("Offline action exceeded time limit",
                                        reason="time_limit_exceeded" if tool in SCANNERS else None)
                for key, _ in selector.select(min(remaining, 0.2)):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    outputs[key.data].write(chunk)
                    output_size += len(chunk)
                    if max_output and output_size > max_output:
                        raise RendererError("Offline action exceeded output limit",
                                            reason="output_limit_exceeded" if tool in SCANNERS else None)
        for output in outputs.values():
            output.seek(0)
        if process.returncode:
            # Native stderr can contain user secrets; keep it out of persisted errors.
            diagnostic = outputs["stderr"].read().decode("utf-8", errors="replace")
            infrastructure = any(line.startswith("bwrap:") for line in diagnostic.splitlines())
            if tool in SCANNERS:
                reason = scanner_failure_reason(diagnostic)
                if infrastructure:
                    diagnostic = "\n".join(line for line in diagnostic.splitlines() if line.startswith("bwrap:"))
                raise RendererError(
                    scanner_failure_message(reason), infrastructure=infrastructure, reason=reason,
                    scanner_diagnostic=ScannerDiagnostic(tool, process.returncode, diagnostic),
                )
            if tool == "helm" and not infrastructure:
                raise _helm_failure(diagnostic)
            raise RendererError("Worker isolation is unavailable; check the host AppArmor and seccomp profiles"
                                if infrastructure else "Offline tool failed; review the supplied inputs",
                                value_paths=() if infrastructure else missing_value_paths(diagnostic),
                                infrastructure=infrastructure,
                                reason=None if infrastructure else renderer_failure_reason(diagnostic))
        try:
            stdout = outputs["stdout"].read().decode("utf-8", errors="strict")
        except UnicodeDecodeError as error:
            if tool not in SCANNERS:
                raise
            failure = RendererError("Scanner output is not valid UTF-8", reason="invalid_scanner_evidence")
            failure.scanner_stage = "evidence_validation"
            raise failure from error
        return {"stdout": stdout, "version": tool_version(tool)}
    except subprocess.TimeoutExpired as exc:
        raise RendererError("Offline action exceeded time limit",
                            reason="time_limit_exceeded" if tool in SCANNERS else None) from exc
    finally:
        # Let the dedicated supervisor kill and reap adopted descendants before
        # it exits. Killing it immediately would orphan bwrap's namespace init.
        try:
            process.terminate()
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        process.stdout.close()
        process.stderr.close()
        for output in outputs.values():
            output.close()


def child_seccomp():
    """Deny namespace and mount changes after bwrap setup, without writable /proc/sys.

    Architecture is checked before syscall IDs. clone3 gets ENOSYS so Go/libc
    can fall back to clone; clone permits threads but rejects namespace flags.
    Unknown architectures fail closed instead of running an unfiltered tool.
    """
    import tempfile
    architectures = {
        'x86_64': (0xC000003E, 56, 272, 308, 165, 166, 155),
        'aarch64': (0xC00000B7, 220, 97, 268, 40, 39, 41),
    }
    arch = architectures.get(platform.machine())
    if arch is None:
        raise RendererError('Unsupported renderer seccomp architecture')
    audit, clone, unshare, setns, mount, umount, pivot = arch
    # Classic BPF tuples: opcode, jump-if-true, jump-if-false, constant.
    instructions = [(0x20, 0, 0, 4), (0x15, 1, 0, audit),
                    (0x06, 0, 0, 0x80000000), (0x20, 0, 0, 0),
                    (0x45, 0, 1, 0x40000000), (0x06, 0, 0, 0x80000000)]
    for syscall in (unshare, setns, mount, umount, pivot):
        instructions += [(0x15, 0, 1, syscall), (0x06, 0, 0, 0x00050001)]
    instructions += [(0x15, 0, 1, 435), (0x06, 0, 0, 0x00050026),
                     (0x15, 0, 3, clone), (0x20, 0, 0, 16),
                     (0x45, 0, 1, 0x7E020000), (0x06, 0, 0, 0x00050001),
                     (0x06, 0, 0, 0x7FFF0000)]
    policy = tempfile.TemporaryFile()
    policy.write(b''.join(struct.pack('HBBI', *instruction) for instruction in instructions))
    policy.seek(0)
    return policy


def tool_version(tool: str) -> str:
    """Read build-generated metadata outside the untrusted source tree."""
    try:
        versions = json.loads(Path('/opt/discovery/tool-versions.json').read_text())
        return str(versions[tool])[:512]
    except (OSError, ValueError, KeyError, TypeError):
        return 'unavailable'


def helm_template(chart_root, *, source_root=None, release="cats", namespace="default",
                  values=(), set_values=(), include_crds=True, timeout=180,
                  check_cancelled=None, kube_version=None, api_versions=(), set_typed=(), max_output=None,
                  ignored_root_members=()):
    """Render an exact chart + ordered inputs using the common offline policy.

    Stage only the chart and selected values. Never mount the scan working
    directory, which can also contain registry authentication and control files.
    Compatibility values must be explicit; no workflow-specific retry changes
    the meaning of a submitted chart.
    """
    chart = Path(chart_root).resolve(strict=True)
    source = Path(source_root).resolve(strict=True) if source_root else chart.parent
    if not chart.is_dir() or not (chart / "Chart.yaml").is_file() or chart == Path(chart.anchor):
        raise RendererError("Invalid Helm chart directory")
    if source_root and not chart.is_relative_to(source):
        raise RendererError("Chart is outside the action source")
    if not isinstance(release, str) or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", release) or len(release) > 53:
        raise RendererError("Invalid Helm release name")
    if not isinstance(namespace, str) or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", namespace) or len(namespace) > 63:
        raise RendererError("Invalid Helm namespace")
    with tempfile.TemporaryDirectory(prefix="cats-helm-") as directory:
        staging = Path(directory)
        shutil.copytree(chart, staging / "chart", symlinks=True,
                        ignore=lambda path, names: ignored_root_members if Path(path) == chart else ())
        args = ["template", release, str(staging / "chart"), "--namespace", namespace]
        if include_crds:
            args.append("--include-crds")
        for i, value in enumerate(values):
            path = Path(value)
            if not path.is_absolute():
                path = source / path
            path = path.resolve(strict=True)
            if source_root and not path.is_relative_to(source):
                raise RendererError("Values file is outside the action source")
            target = staging / ("values-" + str(i) + ".yaml")
            shutil.copyfile(path, target)
            args += ["--values", str(target)]
        for override in set_values:
            if not isinstance(override, str) or "=" not in override:
                raise RendererError("Invalid Helm string override")
            args += ["--set-string", override]
        for override in set_typed:
            if not isinstance(override, str) or "=" not in override:
                raise RendererError("Invalid Helm typed override")
            args += ["--set", override]
        if kube_version:
            args += ["--kube-version", str(kube_version)]
        for version in api_versions:
            args += ["--api-versions", str(version)]
        try:
            return isolated_runner("helm", args, staging, timeout=timeout, max_output=max_output, check_cancelled=check_cancelled)
        except RendererError as exc:
            if exc.helm_message and exc.template_location:
                failure = _helm_source_failure(exc, staging / "chart")
                if failure is not exc:
                    raise failure from exc
            raise


def _helm_options(args, cwd, include_crds):
    if len(args) < 3 or args[0] != "template":
        raise RendererError("Expected Helm template release chart")
    options = {"release": args[1], "namespace": "default", "values": [],
               "set_values": [], "set_typed": [], "api_versions": [], "include_crds": include_crds}
    flags = {"--namespace": "namespace", "-n": "namespace", "--values": "values", "-f": "values",
             "--set-string": "set_values", "--set": "set_typed", "--kube-version": "kube_version",
             "--api-versions": "api_versions"}
    index = 3
    while index < len(args):
        flag = args[index]
        if flag == "--include-crds":
            options["include_crds"] = True
            index += 1
            continue
        if flag not in flags or index + 1 >= len(args):
            raise RendererError("Unsupported Helm rendering option")
        key, value = flags[flag], args[index + 1]
        if isinstance(options.get(key), list):
            options[key].append(value)
        else:
            options[key] = value
        index += 2
    # CLI acquisition may stage a downloaded chart in its own temporary directory.
    # Resolve relative values against the caller, then copy only the selected files.
    options["values"] = [Path(value) if Path(value).is_absolute() else Path(cwd) / value
                         for value in options["values"]]
    return options


def render_action(tool, args, cwd, *, check_cancelled=None, include_crds=True, restrict_source=True, max_output=None,
                  ignored_root_members=()):
    """Adapt native argument lists to the same source-only rendering action."""
    if tool != "helm":
        return isolated_runner(tool, args, cwd, max_output=max_output, check_cancelled=check_cancelled)
    options = _helm_options(args, cwd, include_crds)
    return helm_template(args[2], source_root=cwd if restrict_source else None,
                         check_cancelled=check_cancelled, max_output=max_output,
                         ignored_root_members=ignored_root_members, **options)


def assess_helm_action(args, cwd, runner, *, check_cancelled=None, restrict_source=True, private_values=(), action_root=None,
                       service_catalog=False, observe_secrets=None, ignored_root_members=()):
    """Apply the shared chart assessment to a scanner or discovery render callback."""
    from .helm_assessment import assess_helm

    options = _helm_options(args, cwd, False)
    base = Path(cwd).resolve()
    chart = base / args[2]
    if restrict_source and any(not path.resolve().is_relative_to(base) for path in (chart, *options["values"])):
        raise RendererError("Helm input is outside the action source")
    # Authorize chart-selected files against the original source boundary.
    # Only the caller can add private, explicitly selected layers after this check.
    if private_values:
        args = [*args, *(part for path in private_values for part in ("-f", str(path)))]
        options["values"].extend(private_values)
    workdir = action_root or cwd
    last_failure = None

    def attempt(synthetic):
        nonlocal last_failure
        try:
            if synthetic:
                with tempfile.TemporaryDirectory(prefix=".cats-assess-", dir=workdir if restrict_source else None) as scratch:
                    layer = Path(scratch) / "defaults.json"
                    layer.write_text(json.dumps(synthetic), encoding="utf-8")
                    output = runner("helm", [*args[:3], "-f", str(layer), *args[3:]], workdir)
            else:
                output = runner("helm", args, workdir)
            return output if isinstance(output, dict) else {"stdout": output}
        except RendererError as exc:
            last_failure = exc
            raise

    result = assess_helm(chart, attempt if runner is not None else None, values=options["values"],
                         set_values=options["set_values"], set_typed=options["set_typed"], check_cancelled=check_cancelled,
                         service_catalog=service_catalog, observe_secrets=observe_secrets,
                         ignored_root_members=ignored_root_members)
    if result["assessment"]["status"] == "static" and result["assessment"]["attempts"]:
        invalidate = getattr(runner, "invalidate_last", None)
        if callable(invalidate):
            invalidate()
    if last_failure and result["assessment"]["status"] == "static":
        result["render_failure"] = last_failure
    return result


# A chart can itself be the scanner workspace. Keep scanner-owned state out of
# both the byte identity and Helm's .Files, exclusively at the workspace root.
_SCANNER_OUTPUTS = frozenset({
    ".cats-helm-graph", ".cats-helm-graph.json", ".cats-helm-evaluation-graph.json", ".cats-helm-entries.jsonl",
    "helm-image-rendered", "helm-rendered", "helm-images.txt", "helm-discovery.jsonl", "helm-render-warnings.json",
    "helm-assessments.json", "preparation.json", "evaluation.json", "images.yml", "skipped_images.txt",
    "skipped_charts.txt", "final_images.txt", "configuration-skipped.txt", "configuration-scan-status.json",
    "portal-policy-findings.json", "portal-result.json", "service-overview.json", "results-export.tar.gz",
    "results", "sboms", "trivy-results", "image-archives", "image-archive-map.tsv",
    "prepare_inputs.log", "generate_sboms.log", "configuration_scan.log", "scan_sboms.log",
})


def main(argv=None):
    """CLI adapter used by ordinary scans; the implementation is also imported."""
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", action="store_true")
    parser.add_argument("--assessment-output", type=Path)
    parser.add_argument("--chart-name")
    parser.add_argument("--chart-instance")
    parser.add_argument("--static-only", action="store_true")
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    options = parser.parse_args(argv)
    try:
        if options.probe:
            with tempfile.TemporaryDirectory(prefix="cats-probe-") as directory:
                offline_runner("helm", ["version", "--short"], directory, timeout=15, _probe=True)
            return 0
        args = options.arguments
        if args and args[0] == "helm":
            args = args[1:]
        ignored = _SCANNER_OUTPUTS if len(args) >= 3 and Path(args[2]).resolve() == Path.cwd() else ()
        if options.assessment_output is None:
            result = render_action("helm", args, Path.cwd(), include_crds=False, restrict_source=False,
                                   ignored_root_members=ignored)
        else:
            def native(tool, args, cwd):
                return render_action(tool, args, cwd, include_crds=False, restrict_source=False,
                                     ignored_root_members=ignored)

            operator_dir = os.environ.get("CATS_HELM_OPERATOR_VALUES_DIR")
            private = sorted(Path(operator_dir).glob("*.yaml")) if operator_dir else []
            if operator_dir and not private:
                raise RendererError("Selected Helm values are unavailable")
            result = assess_helm_action(args, Path.cwd(), None if options.static_only else native,
                                       restrict_source=True, private_values=private, ignored_root_members=ignored)
            record = dict(result["assessment"], chart=options.chart_name, chart_identity=result["assessment"]["chart"],
                          chart_instance_id=options.chart_instance)
            if record["diagnostics"]:
                # A failed render can still contribute static image evidence.
                # Keep that successful assessment and report the last failed attempt.
                record["render_error"] = helm_error_text(record["diagnostics"][-1])
            from .helm_assessment_rules import SENSITIVE, public_boolean_setting
            selected = _helm_options(args, Path.cwd(), False)
            assignments = (*selected["set_values"], *selected["set_typed"])
            declared_paths = {path for layer in record["overrides"].get("layers", []) for path in layer["paths"]}
            replayable = all(public_boolean_setting(setting) and setting.partition("=")[0] in declared_paths
                             for setting in assignments)
            if operator_dir or selected["values"] or not replayable:
                record["private_operator_values"] = True
            if result["stdout"]:
                from .helm_assessment_rules import documents
                def contains_secret(value):
                    if isinstance(value, list):
                        return any(contains_secret(item) for item in value)
                    if not isinstance(value, dict):
                        return False
                    if value.get("kind") == "Secret" and (value.get("data") or value.get("stringData")):
                        return True
                    if value.get("kind") == "ConfigMap" and any(SENSITIVE.search(str(key)) for key in (value.get("data") or {})):
                        return True
                    if "value" in value and SENSITIVE.search(str(value.get("name", ""))):
                        return True
                    return any(contains_secret(item) for item in value.values())
                if contains_secret(documents(result["stdout"])):
                    record["sensitive_render"] = True
            options.assessment_output.write_text(json.dumps(record), encoding="utf-8")
        sys.stdout.write(result["stdout"])
        return 0
    except (RendererError, OSError) as exc:
        # Never echo arbitrary native diagnostics or input values into job logs.
        sys.stderr.write(str(exc) if isinstance(exc, RendererError) else "Offline action input is unavailable")
        sys.stderr.write("\n")
        return 1
