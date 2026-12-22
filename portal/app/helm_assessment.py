"""Offline Helm assessment. Only the assessment record is suitable for publication.

The caller supplies its existing isolated Helm action. Exact rendering always
gets the submitted inputs. Retries receive a private, lower-precedence overlay
for missing chart-declared values. Rendered manifests stay in transient stdout.
"""
from __future__ import annotations

import base64
import binascii
from pathlib import Path
import re
import tarfile
import zlib

from .deployment_bundle import workload_images
from .helm_assessment_sources import SENSITIVE, Sources, public_path, selected_values
from .helm_assessment_rules import (
    ACTION, InputError, MAX_FIELDS, MISSING, PATH, VALUE, active_schema, documents, lookup, merge, placeholder,
    helper_validation, property_schema, put, schema_rules, validation_rules,
)
from .oci_transport import valid_image_reference
from .rendering import HELM_MESSAGES, RendererError


MAX_ATTEMPTS = 6
RETRYABLE = {"required_values", "invalid_values_or_yaml", "template_error", "render_failed"}


def _operator_values(files, strings, typed, warnings):
    selected, layers = {}, []
    if len(files) > 64 or len(strings) + len(typed) > 256:
        raise InputError("selected_values_limit")
    for index, file in enumerate(files, 1):
        layer = selected_values(file)
        layers.append((f"values[{index}]", layer))
        selected = merge(selected, layer)
    for overrides, parse_type in ((strings, False), (typed, True)):
        layer = {}
        for override in overrides:
            if not isinstance(override, str):
                raise InputError("invalid_selected_values")
            key, sep, value = override.partition("=")
            if not sep or not re.fullmatch(PATH, key) or any(c in value for c in ",\\{}"):
                # Leave full strvals grammar to Helm. Uncertain paths must never
                # authorize inference or create a fabricated static identity.
                warnings.add("complex_set_override")
                continue
            if parse_type:
                if value.lower() in ("true", "false", "null"):
                    value = {"true": True, "false": False, "null": None}[value.lower()]
                elif re.fullmatch(r"-?(?:0|[1-9][0-9]{0,17})", value):
                    value = int(value)
            put(layer, key, value)
        if layer:
            layers.append(("--set" if parse_type else "--set-string", layer))
            selected = merge(selected, layer)
    return selected, layers


def _operator_paths(sources, layers):
    """Record chart-declared paths and independently typed feature flags for replay."""
    known, boolean_paths = set(), set()
    def leaves(node, prefix):
        for key, value in node.items():
            path = prefix + key
            if not re.fullmatch(PATH, path) or SENSITIVE.search(path) or len(known) >= 4096:
                continue
            known.add(path)
            if isinstance(value, bool):
                boolean_paths.add(path)
            if isinstance(value, dict):
                leaves(value, path + ".")
    for chart in sources.charts:
        leaves(chart["defaults"], chart["value_prefix"])
        for _, text in sources.templates(chart):
            for action in ACTION.findall(text):
                code = re.sub(r'"(?:\\.|[^"\\])*"|`[^`]*`', " ", action)
                for path in VALUE.findall(code):
                    if not SENSITIVE.search(path) and len(known) < 4096:
                        known.add(chart["value_prefix"] + path)
        def schema_fields(schema, prefix):
            props = schema.get("properties") if isinstance(schema, dict) else None
            if isinstance(props, dict):
                for key, child in props.items():
                    path = prefix + key
                    if re.fullmatch(PATH, path) and not SENSITIVE.search(path) and len(known) < 4096:
                        known.add(path)
                        if isinstance(child, dict) and child.get("type") == "boolean":
                            boolean_paths.add(path)
                        schema_fields(child, path + ".")
        schema_fields(chart["schema"], chart["value_prefix"])
    summaries = []
    for source, layer in layers:
        paths = sorted(path for path in known if lookup(layer, path) is not MISSING)[:64]
        entry = dict(source=source, paths=paths)
        flags = {path: lookup(layer, path) for path in paths if path in boolean_paths
                 and isinstance(lookup(layer, path), bool)}
        if source == "--set-string":
            # The scanner passes public flags through Helm's string form.
            # Preserve their receipts without changing the typed render input.
            flags.update({path: lookup(layer, path) == "true" for path in paths
                          if path in boolean_paths and lookup(layer, path) in ("true", "false")})
        if flags:
            entry["flags"] = flags
        summaries.append(entry)
    return known, summaries


def _private_tokens(node, tokens, *, private=False, checked_paths=None, path=""):
    if isinstance(node, dict):
        for key, child in node.items():
            _private_tokens(child, tokens, private=private or bool(SENSITIVE.search(key)),
                            checked_paths=checked_paths, path=path + "." + key if path else key)
    elif isinstance(node, list):
        for child in node:
            _private_tokens(child, tokens, private=private, checked_paths=checked_paths, path=path)
    elif isinstance(node, (str, int, float)) and not isinstance(node, bool) and str(node):
        if checked_paths is not None:
            image_path = path in checked_paths and re.search(
                r"(?:^|\.)(?:image(?:repository|registry|tag|digest|reference)?|repository|registry|tag|digest)$"
                r"|(?:^|\.)image\.(?:name|ref|reference)$", path, re.I)
            private = private or not image_path
        if not private:
            return
        # A rendered tag can contain plain text, a Helm b64enc result,
        # URL-safe base64, or a case-normalized form of a private field.
        node = str(node)
        if len(node) > 512:
            # Full long values cannot be OCI references. Keep a privacy
            # indicator so derived images still require public chart evidence.
            tokens.add(None)
            return
        raw = node.encode()
        variants = {node, node.lower(), raw.hex(), base64.b64encode(raw).decode(),
                    base64.urlsafe_b64encode(raw).decode()}
        tokens.update(v.rstrip("=") for v in variants if 0 < len(v.rstrip("=")) <= 512)
        if len(tokens) > 4096:
            raise InputError("sensitive_input_limit")


def _contains_private(ref, tokens):
    segments = re.split(r"[./:@_-]", ref)
    return any(value and (value in ref if len(value) >= 4 else value in segments) for value in tokens)


def _validation_plan(sources):
    rules = []
    for chart in sources.charts:
        try:
            chart["schema"] = active_schema(chart["schema"], chart["values"])
        except InputError:
            sources.warnings.add("schema_limit")
            chart["schema"] = {}
        for path in schema_rules(chart["schema"], chart["values"]):
            rules.append((chart, "", 0, "schema", [path]))
            if len(rules) >= 512:
                sources.warnings.add("validation_rule_limit")
                return rules
        for name, text in sources.templates(chart):
            for line, kind, paths in validation_rules(text):
                rules.append((chart, name, line, kind, paths))
                if len(rules) >= 512:
                    sources.warnings.add("validation_rule_limit")
                    return rules
    return rules


def _protected(selected, path):
    parts = path.split(".")
    for i in range(1, len(parts) + 1):
        value = lookup(selected, ".".join(parts[:i]))
        if value is not MISSING and (i == len(parts) or not isinstance(value, dict)):
            return True
    return False


def _monitoring_defaults(root, diagnostic, selected, synthetic, applied):
    """Supply one coherent metrics configuration only for recognized v4 validation gates.

    These helpers build messages and iterate maps dynamically. Their individual
    required fields cannot be inferred from a Go template operand or JSON schema.
    Never replace a chosen feature, collector, destination, or existing service.
    """
    if (root.get("name") != "k8s-monitoring" or not root["version"].startswith("4.")
            or diagnostic.get("template") != "templates/validations.yaml"
            or not all(any(d.get("name") == name and d.get("alias") == alias for d in root["declared"])
                       for name, alias in (("feature-cluster-metrics", "clusterMetrics"),
                                           ("telemetry-services", "telemetryServices")))):
        return False
    message = diagnostic.get("message")
    values = root["values"]
    if message == "A Cluster name is required!":
        paths = {"cluster.name": "cats-assessment"}
        available = lookup(values, "cluster.name") == "" and not lookup(values, "cluster.nameFrom")
    elif message == "At least one collector should be enabled":
        paths = {"collectors.metrics.presets": ["singleton"]}
        available = values.get("collectors") == {} and "collectors" not in selected
    elif message == "The metrics collector is enabled, but there are no enabled features that will use it.":
        paths = {"clusterMetrics.enabled": True}
        available = "collectors.metrics.presets" in applied and lookup(values, "clusterMetrics.enabled") is False
    elif message == "No destinations found that can accept metrics from the Kubernetes Cluster metrics feature.":
        paths = {"destinations.metrics.type": "prometheus",
                 "destinations.metrics.url": "https://assessment.invalid/api/v1/write"}
        available = values.get("destinations") == {} and "destinations" not in selected
    elif message == "The kube-state-metrics configuration requires a connection to kube-state-metrics":
        paths = {"telemetryServices.kube-state-metrics.deploy": True}
        available = lookup(values, "telemetryServices.kube-state-metrics.deploy") is False
    else:
        return False
    diagnostic["value_paths"] = sorted(paths)
    if (not available or len(applied) + len(paths) > MAX_FIELDS
            or any(_protected(selected, path) or path in applied for path in paths)):
        return False
    for path, value in paths.items():
        put(synthetic, path, value)
        applied[path] = "monitoring_validation"
    return True


def _failure_rules(rules, exc, sources, diagnostic):
    hints = set(exc.value_paths)
    location = getattr(exc, "template_location", None)
    matched = None
    line = ""
    if location:
        for chart in sources.charts:
            for name, text in sources.templates(chart):
                relative = name[len(chart["prefix"]):]
                if (location[0] in (relative, chart["name"] + "/" + relative) or
                        str(location[0]).endswith("/charts/" + chart["name"] + "/" + relative)):
                    if 1 <= location[1] <= text.count("\n") + 1:
                        matched = name, location[1]
                        owner = chart
                        lines = text.split("\n", location[1])
                        line = lines[location[1] - 1]
                        before = "\n".join(lines[:location[1] - 1])
                        diagnostic.update(template=public_path(name), line=location[1])
                    break
    targeted = [r for r in rules if (r[1], r[2]) == matched]
    if matched and not targeted:
        operands = sorted(hints.intersection(VALUE.findall(line)))
        if operands:
            diagnostic["value_paths"] = [owner["value_prefix"] + key for key in operands[:MAX_FIELDS]]
            targeted = [r for r in rules if r[0] is owner and any(p in operands for p in r[4])]
        action = ACTION.fullmatch(line.strip())
        if action and not targeted and exc.reason in {"required_values", "template_error"}:
            gate = helper_validation(action[1].strip("- \t\r\n"), sources.template_helpers(), owner["prefix"], before)
            if gate:
                targeted = [(owner, *matched, gate[1], gate[2])]
    if not matched:
        targeted = [r for r in rules if any(p in hints or (r[0]["value_prefix"] + p) in hints for p in r[4])]
    schema_only = [r for r in rules if r[3] == "schema"]
    if not targeted and exc.reason == "invalid_values_or_yaml":
        targeted = schema_only
    if targeted:
        diagnostic["value_paths"] = sorted({r[0]["value_prefix"] + p for r in targeted for p in r[4]})[:MAX_FIELDS]
    # With a verified failure at an unsupported location, never change other gates.
    return targeted or ([] if matched else rules)


def _add_synthetic(candidates, selected, synthetic, applied):
    changes = 0
    for chart, _, _, kind, paths in candidates:
        for path in paths:
            absolute = chart["value_prefix"] + path
            if _protected(selected, absolute) or absolute in applied or len(applied) >= MAX_FIELDS:
                continue
            current = lookup(chart["values"], path)
            if current is not MISSING and current not in ("", None, {}, [], False, 0):
                continue
            value = placeholder(path, property_schema(chart["schema"], path), current)
            if value is MISSING:
                continue
            put(synthetic, absolute, value)
            applied[absolute] = kind
            changes += 1
            break  # alternatives of one gate are mutually exclusive
        # Without native source coordinates, avoid changing unrelated gates
        # while trying to satisfy an ambiguous failure.
        if changes and kind == "conditional":
            break
    return bool(changes)


def _check_overlay(node, budget=2048):
    budget -= 1
    if budget < 0:
        raise InputError("synthetic_value_limit")
    if isinstance(node, (list, dict)):
        for child in node.values() if isinstance(node, dict) else node:
            budget = _check_overlay(child, budget)
    return budget


def _collect_secrets(doc, private_tokens):
    if not isinstance(doc, dict):
        return
    if doc.get("kind") == "List" and isinstance(doc.get("items"), list):
        for item in doc["items"]:
            _collect_secrets(item, private_tokens)
    if doc.get("kind") == "Secret":
        _private_tokens(doc.get("stringData"), private_tokens, private=True)
        data = doc.get("data")
        if isinstance(data, dict):
            _private_tokens(data, private_tokens, private=True)
            for value in data.values():
                if isinstance(value, str) and len(value) <= 1024:
                    try:
                        plain = base64.b64decode(value, validate=True).decode()
                        _private_tokens(plain, private_tokens, private=True)
                    except (ValueError, binascii.Error, UnicodeError):
                        pass


def _rendered(output, private_tokens, warnings, *, empty_catalog=False, observe_secrets=None):
    stdout = output.get("stdout") if isinstance(output, dict) else output
    if not isinstance(stdout, str):
        raise InputError("invalid_rendered_document")
    try:
        docs = documents(stdout)
    except InputError as exc:
        raise InputError("invalid_rendered_document") from exc
    if observe_secrets:
        observe_secrets(docs)
    if not docs and not empty_catalog:
        raise InputError("empty_render")
    def valid_resource(doc):
        if not (isinstance(doc, dict) and isinstance(doc.get("apiVersion"), str) and doc.get("apiVersion")
                and isinstance(doc.get("kind"), str) and doc.get("kind")):
            return False
        if doc["kind"] == "List":
            items = doc.get("items")
            return isinstance(items, list) and bool(items) and all(valid_resource(item) for item in items)
        if doc["kind"] in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "CronJob", "Job"}:
            spec = doc.get("spec")
            keys = {"Pod": (), "CronJob": ("jobTemplate", "spec", "template", "spec")}.get(doc["kind"], ("template", "spec"))
            for key in keys:
                spec = spec.get(key) if isinstance(spec, dict) else None
            if not isinstance(spec, dict) or not isinstance(spec.get("containers"), list) or not spec["containers"]:
                return False
        elif "/" in doc["apiVersion"] and doc["kind"] != "CustomResourceDefinition":
            def image_field(node):
                if isinstance(node, list):
                    return any(image_field(child) for child in node)
                return isinstance(node, dict) and any(k == "image" or image_field(v) for k, v in node.items())
            if image_field(doc.get("spec")):
                warnings.add("unclassified_resource_images")
        return True

    for doc in docs:
        _collect_secrets(doc, private_tokens)
    if not all(valid_resource(doc) for doc in docs):
        raise InputError("invalid_rendered_document")
    try:
        images = workload_images(docs)
    except (TypeError, ValueError, AttributeError) as exc:
        raise InputError("invalid_rendered_image") from exc
    if any(isinstance(ref, str) and _contains_private(ref, private_tokens) for ref in images):
        raise InputError("sensitive_image_reference_withheld")
    if len(images) > 1024 or any(not valid_image_reference(ref) for ref in images):
        raise InputError("invalid_rendered_image")
    return stdout, images


def assess_helm(chart_root, render, *, values=(), set_values=(), set_typed=(), check_cancelled=None,
                service_catalog=False, observe_secrets=None, ignored_root_members=()):
    """Assess a local chart directory. Infrastructure/cancellation errors propagate.

    render(overlay) returns stdout or a mapping with stdout and an optional
    version. The callback must place the overlay below the selected values
    files and --set arguments. A None callback requests static evidence only.
    Values file paths must already be authorized for this chart by the caller.
    """
    check = check_cancelled or (lambda: None)
    assessment = dict(status="static", complete=False, coverage="unsuccessful", synthetic_paths=[],
                      warnings=[], diagnostics=[], images=[], dependencies=[], chart={}, attempts=0,
                      overrides={"values_files": len(values), "string_settings": len(set_values),
                                 "typed_settings": len(set_typed)})
    result = dict(stdout="", assessment=assessment)
    warnings, operator_tokens, protected_tokens = set(), set(), set()
    try:
        sources = Sources(Path(chart_root), check, ignored_root_members=ignored_root_members)
        selected, layers = _operator_values(values, set_values, set_typed, warnings)
        sources.index(selected, layers)
        declared, summaries = _operator_paths(sources, layers) if layers else (set(), [])
        for _, layer in layers:
            _private_tokens(layer, operator_tokens, checked_paths=declared)
            _private_tokens(layer, protected_tokens)
        for chart in sources.charts:
            _private_tokens(chart["defaults"], protected_tokens)
        for doc in sources.secret_documents():
            _collect_secrets(doc, protected_tokens)
        assessment["overrides"]["layers"] = summaries
        root = sources.charts[0] if sources.charts else {}
        assessment["chart"] = dict(name=root.get("name", ""), version=root.get("version", ""),
                                   digest=sources.digest, digest_kind="chart_tree_sha256")
        assessment["dependencies"] = sources.dependencies
        # Discovery inventories catalog children independently. A grouping chart with no
        # resource files or declared native dependencies can legitimately render no YAML.
        empty_catalog = bool(service_catalog and root and not root["declared"] and
                             not any(name.startswith(("templates/", "crds/")) for name in sources.files))
    except (InputError, OSError, EOFError, tarfile.TarError, zlib.error, ValueError, OverflowError):
        assessment["warnings"] = ["unreadable_or_unsafe_chart_input"]
        return result
    def safe_image(ref):
        # A literal PodSpec in the original chart independently publishes this reference.
        # Credentials and Secret data always remain protected.
        return not _contains_private(ref, protected_tokens) and (
            ref in sources.literal_images or not _contains_private(ref, operator_tokens))

    applied, synthetic, rules = {}, {}, None
    if {"external_schema_reference", "uninspected_schema"} & sources.warnings:
        render = None  # a schema resolver must never read outside the assessed chart
    while render is not None and assessment["attempts"] < MAX_ATTEMPTS:
        check()
        assessment["attempts"] += 1
        try:
            _check_overlay(synthetic)
            output = render(synthetic)
            # Synthetic fields can affect rendered references only. Filtering
            # static chart sources by them would hide real repositories whose
            # names happen to include a setting such as "prometheus".
            synthetic_tokens = set()
            _private_tokens(synthetic, synthetic_tokens, private=True)
            stdout, refs = _rendered(output, protected_tokens, sources.warnings, empty_catalog=empty_catalog and not applied,
                                     observe_secrets=observe_secrets)
            if refs and "complex_set_override" in warnings:
                raise InputError("unverified_image_override")
            if refs and (operator_tokens or protected_tokens or synthetic_tokens):
                # Helm permits arbitrary transformations of private fields.
                # Require independent evidence of the final identity, even
                # for valid OCI names with no literal match to a secret.
                had_unresolved = "unresolved_template_image" in sources.warnings
                sources.static_images()
                public = {ref for ref, _, _ in sources.images if safe_image(ref)}
                for ref in refs:
                    if not safe_image(ref) or _contains_private(ref, synthetic_tokens):
                        raise InputError("sensitive_image_reference_withheld")
                    if ref not in public and not (ref.endswith(":latest") and ref[:-7] in public):
                        raise InputError("unverified_private_image")
                if not applied:
                    sources.images.clear()  # exact reports contain only active workloads
                    if not had_unresolved:
                        sources.warnings.discard("unresolved_template_image")
        except RendererError as exc:
            if exc.infrastructure:
                raise
            reason = exc.reason if exc.reason in RETRYABLE | {"missing_resource", "artifact_retrieval_failed"} else "render_failed"
            warnings.add(reason)
            diagnostic = {"reason": reason, "attempt": assessment["attempts"]}
            if exc.helm_message in HELM_MESSAGES:
                diagnostic["message"] = exc.helm_message
            assessment["diagnostics"].append(diagnostic)
            if rules is None:
                rules = _validation_plan(sources)
            candidates = _failure_rules(rules, exc, sources, diagnostic)
            if reason not in RETRYABLE or "complex_set_override" in warnings or assessment["attempts"] >= MAX_ATTEMPTS:
                break
            if not candidates and _monitoring_defaults(root, diagnostic, selected, synthetic, applied):
                continue
            if not _add_synthetic(candidates, selected, synthetic, applied):
                break
        except InputError as exc:
            warnings.add(str(exc))
            if str(exc) == "sensitive_input_limit":
                assessment["warnings"] = sorted(warnings)
                return result
            break
        else:
            complete = not (applied or sources.warnings)
            assessment.update(status="assessment" if applied else "exact", complete=complete,
                              coverage="complete" if complete else "partial")
            result["stdout"] = stdout
            if isinstance(output, dict) and isinstance(output.get("version"), str):
                result["version"] = output["version"]
            for ref in refs:
                sources.add_image(ref, "assessment_render" if applied else "exact_render", "rendered")
            break
    if not assessment["complete"]:
        sources.static_images()
        safe_images = {row for row in sources.images if safe_image(row[0])}
        if len(safe_images) != len(sources.images):
            warnings.add("sensitive_image_reference_withheld")
            sources.images = safe_images
        if assessment["status"] == "static":
            warnings.add("static_fallback")
            assessment["coverage"] = "partial" if sources.images or sources.dependencies else "unsuccessful"
        elif applied:
            warnings.add("synthetic_values_used")
    assessment["images"] = [dict(reference=ref, source=source, path=path)
                            for ref, source, path in sorted(sources.images)]
    assessment["warnings"] = sorted(warnings | sources.warnings)
    assessment["synthetic_paths"] = sorted(applied)
    assessment["synthetic_provenance"] = [{"path": path, "source": applied[path]} for path in sorted(applied)]
    return result
