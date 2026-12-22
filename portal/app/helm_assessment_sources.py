"""Read bounded local chart trees, vendored archives and static image declarations."""
from __future__ import annotations

import gzip
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
from urllib.parse import urlsplit

from .deployment_bundle import workload_images
from .helm_assessment_rules import ACTION, IDENTIFIER, InputError, MISSING, SENSITIVE, VALUE, documents, lookup, mapping, merge
from .oci_transport import DIGEST, valid_image_reference


MAX_FILES = 8192
MAX_BYTES = 64 * 1024 * 1024
MAX_TEXT = 2 * 1024 * 1024
MAX_ROWS = 1024
MAX_HELPER = 32 * 1024
MAX_IMAGE_HELPER = 4096
SAFE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,127}")
HELPER_TOKEN = re.compile(r"{{-?\s*/\*|\*/\s*-?}}|" + ACTION.pattern)



def label(value):
    return value if isinstance(value, str) and SAFE_NAME.fullmatch(value) else ""


def _link(path):
    return path.is_symlink() or bool(getattr(path, "is_junction", lambda: False)())


def selected_values(path):
    path = Path(path)
    if any(_link(p) for p in (path, *path.parents)) or not path.is_file() or path.stat().st_size > MAX_TEXT:
        raise InputError("invalid_selected_values")
    with path.open("rb") as stream:
        data = stream.read(MAX_TEXT + 1)
    if len(data) > MAX_TEXT:
        raise InputError("invalid_selected_values")
    return mapping(data)


def _hash_member(digest, relative, data):
    encoded = relative.encode("utf-8")
    digest.update(len(encoded).to_bytes(8, "big"))
    digest.update(encoded)
    digest.update(len(data).to_bytes(8, "big"))
    digest.update(data)


def retained_tree_digest(sources):
    """Recreate the directory walk's digest from the original relative paths and bytes."""
    digest = hashlib.sha256()
    paths = (PurePosixPath(name) for name in sources)
    for path in sorted(paths, key=lambda item: (item.parts[:-1], item.name)):
        data = sources[path.as_posix()]
        _hash_member(digest, path.as_posix(), data.encode("utf-8") if isinstance(data, str) else data)
    return "sha256:" + digest.hexdigest()


class Sources:
    """Hash original bytes and index only scanner-relevant members. Never extract into the chart."""

    def __init__(self, root, check, *, original_members=None, ignored_root_members=()):
        self.files = {}
        self.maps = {}
        self.count = self.size = 0
        self.check = check
        self.warnings = set()
        self.images = set()
        self.literal_images = set()
        self.dependencies = []
        self.charts = []
        self._helpers = None
        self.digest = ""
        digest = hashlib.sha256()
        root = Path(root)
        if any(_link(p) for p in (root, *root.parents)) or not root.is_dir():
            raise InputError("unsafe_chart_input")
        def walk_error(error):
            raise error
        for directory, names, files in os.walk(root, onerror=walk_error):
            if Path(directory) == root and ignored_root_members:
                names[:] = [name for name in names if name not in ignored_root_members]
                files = [name for name in files if name not in ignored_root_members]
            names.sort()
            for name in names:
                path = Path(directory) / name
                if _link(path):
                    raise InputError("unsafe_chart_input")
                self._charge(0)
            for name in sorted(files):
                path = Path(directory) / name
                relative = path.relative_to(root).as_posix()
                info = path.lstat()
                if _link(path) or not stat.S_ISREG(info.st_mode):
                    raise InputError("unsafe_chart_input")
                self._charge(info.st_size)
                with path.open("rb") as stream:
                    data = stream.read(info.st_size + 1)
                if len(data) != info.st_size:
                    raise InputError("chart_input_changed")
                _hash_member(digest, relative, data)
                if original_members is not None:
                    original_members[relative] = data
                self._member(relative, data, 0)
        self.digest = "sha256:" + digest.hexdigest()

    def _charge(self, size):
        self.check()
        self.count += 1
        self.size += size
        if self.count > MAX_FILES or self.size > MAX_BYTES:
            raise InputError("chart_limit")

    def _member(self, name, data, depth):
        path = PurePosixPath(name)
        if path.parent.name == "charts" and name.endswith((".tgz", ".tar.gz")):
            if depth >= 5:
                raise InputError("chart_limit")
            # Bound decompression before the tar parser reads headers, sparse
            # members or extended attributes. No archive paths reach disk.
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
                expanded = compressed.read(MAX_BYTES - self.size + 1)
            self._charge(len(expanded))
            seen = set()
            with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
                for member in archive:
                    self._charge(0)
                    nested = PurePosixPath(member.name)
                    if (nested.is_absolute() or ".." in nested.parts or not nested.parts or
                            ":" in member.name or "\\" in member.name or member.name.casefold() in seen or
                            not (member.isdir() or member.isreg()) or member.issparse()):
                        raise InputError("unsafe_chart_input")
                    seen.add(member.name.casefold())
                    if member.isreg():
                        if not 0 <= member.size <= len(expanded):
                            raise InputError("chart_limit")
                        stream = archive.extractfile(member)
                        self._member(name + "!/" + nested.as_posix(), stream.read(member.size), depth + 1)
        elif (path.name in {"Chart.yaml", "Chart.lock", "values.yaml", "values.schema.json", "requirements.yaml"}
              or "templates" in path.parts):
            if len(data) > MAX_TEXT:
                self.warnings.add("source_file_limit")
                if path.name == "values.schema.json":
                    self.warnings.add("uninspected_schema")
                return
            self.files[name] = data

    def add_image(self, value, source, path):
        if valid_image_reference(value):
            if len(self.images) < MAX_ROWS:
                self.images.add((value, source, path))
            else:
                self.warnings.add("image_limit")

    def read_map(self, path):
        if path not in self.files:
            return {}
        if path in self.maps:
            return self.maps[path]
        try:
            self.maps[path] = mapping(self.files[path], helm_defaults=PurePosixPath(path).name == "values.yaml")
        except (ValueError, TypeError):
            self.warnings.add("unreadable_chart_metadata")
            if PurePosixPath(path).name == "values.schema.json":
                self.warnings.add("uninspected_schema")
            self.maps[path] = {}
        return self.maps[path]

    def index(self, selected, layers=()):
        self.layers = layers
        index_bytes = 0
        for marker in sorted(self.files, key=lambda p: (p.count("/"), p)):
            if PurePosixPath(marker).name != "Chart.yaml":
                continue
            prefix = marker[:-len("Chart.yaml")]
            meta = self.read_map(marker)
            name, version = label(meta.get("name")), label(meta.get("version"))
            if not name or not version:
                self.warnings.add("invalid_chart_metadata")
            parents = [c for c in self.charts if prefix.startswith(c["prefix"] + "charts/")]
            if prefix and not parents:
                continue  # example or unrelated chart directory
            closest = max((len(c["prefix"]) for c in parents), default=0)
            instances = []
            for parent in (p for p in parents if len(p["prefix"]) == closest):
                aliases = [label(d.get("alias")) or name for d in parent["declared"] if d.get("name") == name]
                instances.extend((parent, alias) for alias in aliases or [name])
                if len(instances) > 256:
                    raise InputError("chart_limit")
            records = {prefix + key for key in ("values.yaml", "Chart.yaml", "values.schema.json")}
            footprint = sum(len(data) for key, data in self.files.items() if key.startswith(prefix + "templates/") or key in records)
            for parent, alias in instances or [(None, name)]:
                index_bytes += footprint
                if index_bytes > MAX_BYTES:
                    raise InputError("chart_limit")
                layer = selected if parent is None else parent["values"].get(alias, {})
                path = (parent["value_prefix"] + alias + ".") if parent else ""
                defaults = self.read_map(prefix + "values.yaml")
                values = merge(defaults, layer if isinstance(layer, dict) else {})
                if parent and isinstance(parent["values"].get("global"), dict):
                    values["global"] = merge(values.get("global", {}) if isinstance(values.get("global"), dict) else {},
                                             parent["values"]["global"])
                deps = meta.get("dependencies") or self.read_map(prefix + "requirements.yaml").get("dependencies") or []
                declared = [item for item in deps if isinstance(item, dict)] if isinstance(deps, list) else []
                chart = dict(prefix=prefix, value_prefix=path, name=name, version=version, meta=meta,
                             defaults=defaults, values=values, schema=self.read_map(prefix + "values.schema.json"),
                             declared=declared)
                self.charts.append(chart)
                if len(self.charts) > 256:
                    raise InputError("chart_limit")
                for dep in declared:
                    self._dependency(dep, marker)
                locked = self.read_map(prefix + "Chart.lock").get("dependencies", [])
                if isinstance(locked, list):
                    for dep in locked:
                        if isinstance(dep, dict):
                            self._dependency(dep, prefix + "Chart.lock")
        if not self.charts:
            self.warnings.add("invalid_chart_metadata")
        def external_reference(value):
            if isinstance(value, list):
                return any(external_reference(child) for child in value)
            if isinstance(value, dict):
                ref = value.get("$ref")
                return ((isinstance(ref, str) and not ref.startswith("#")) or
                        any(external_reference(child) for child in value.values()))
            return False
        if any(external_reference(chart["schema"]) for chart in self.charts):
            self.warnings.add("external_schema_reference")

    def _dependency(self, dep, path):
        name = label(dep.get("name"))
        if not name:
            return
        record = dict(name=name, version=label(dep.get("version")), path=public_path(path))
        alias = label(dep.get("alias"))
        if alias:
            record["alias"] = alias
        repo = dep.get("repository")
        if isinstance(repo, str) and repo.startswith("oci://") and valid_image_reference(repo[6:].rstrip("/") + "/" + name):
            record["reference"] = repo.rstrip("/") + "/" + name
        elif isinstance(repo, str) and len(repo) <= 512 and repo.startswith(("https://", "http://")):
            try:
                parsed = urlsplit(repo)
                if parsed.hostname and not (parsed.username or parsed.password or parsed.query or parsed.fragment):
                    record["repository"] = repo
            except ValueError:
                pass
        if len(self.dependencies) < MAX_ROWS:
            self.dependencies.append(record)
        else:
            self.warnings.add("dependency_limit")

    def templates(self, chart):
        prefix = chart["prefix"] + "templates/"
        for name, data in self.files.items():
            if name.startswith(prefix):
                try:
                    yield name, data.decode("utf-8-sig")
                except UnicodeError:
                    self.warnings.add("unreadable_template")

    def template_helpers(self):
        if self._helpers is None:
            self._helpers = template_helpers(self.files)
        return self._helpers

    def secret_documents(self):
        for name, data in self.files.items():
            if "templates" not in PurePosixPath(name).parts or b"Secret" not in data:
                continue
            for part in re.split(rb"(?m)^---[ \t]*(?:#[^\r\n]*)?\r?$", data):
                if b"Secret" not in part:
                    continue
                if b"{{" not in part:
                    try:
                        yield from documents(part)
                    except InputError:
                        self.warnings.add("unreadable_secret_source")
                elif re.search(rb"(?m)^kind:\s*['\"]?Secret\b", part):
                    # Metadata names commonly use helpers. Recover independent
                    # literal data entries without interpreting their Go code.
                    for block in re.finditer(rb"(?m)^(stringData|data):[^\n]*\n(?:[ \t][^\n]*(?:\n|$))*", part):
                        lines = [line for line in block[0].splitlines() if b"{{" not in line and b"}}" not in line]
                        try:
                            if lines:
                                yield dict(mapping(b"\n".join(lines)), kind="Secret")
                        except InputError:
                            self.warnings.add("unreadable_secret_source")

    def static_images(self):
        helpers = self.template_helpers()
        for chart in self.charts:
            resolved = {}
            values = chart["values"]
            origin = public_path(chart["prefix"] + "values.yaml")
            annotations = chart["meta"].get("annotations") or {}
            if not isinstance(annotations, dict):
                annotations = {}
            digest = annotations.get("cats.io/image-digest")
            chart_digest = digest if isinstance(digest, str) and DIGEST.fullmatch(digest) else ""
            self._values_images(values, origin, chart_digest, chart["value_prefix"])
            marker = public_path(chart["prefix"] + "Chart.yaml")
            base = annotations.get("org.opencontainers.image.base.name")
            base_digest = annotations.get("org.opencontainers.image.base.digest")
            if valid_image_reference(base):
                ref = base.split("@")[0] + "@" + base_digest if isinstance(base_digest, str) and DIGEST.fullmatch(base_digest) else base
                self.add_image(ref, "chart_annotation", marker)
            artifacthub = annotations.get("artifacthub.io/images")
            if isinstance(artifacthub, str):
                try:
                    for doc in documents(artifacthub):
                        for row in doc if isinstance(doc, list) else ():
                            if isinstance(row, dict):
                                self.add_image(row.get("image"), "chart_annotation", marker)
                except InputError:
                    self.warnings.add("unreadable_chart_metadata")
            for name, text in self.templates(chart):
                if "{{" not in text:
                    try:
                        docs = documents(text)
                        origin = public_path(name)
                        for ref in workload_images(docs):
                            self.add_image(ref, "template", origin)
                            if (ref, "template", origin) in self.images:
                                self.literal_images.add(ref)
                        # Operators can interpret image fields outside Kubernetes PodSpecs.
                        # Keep these literals as candidates with template provenance.
                        for doc in docs:
                            if isinstance(doc, dict) and "/" in str(doc.get("apiVersion", "")):
                                for ref in _literal_image_fields(doc.get("spec")):
                                    self.add_image(ref, "template", public_path(name))
                    except (InputError, ValueError, AttributeError, TypeError):
                        self.warnings.add("unreadable_template")
                    continue
                for expr in container_expressions(text):
                    if "{{" in expr:
                        expr = ACTION.sub(lambda token: _image_action(token[1], chart, helpers, resolved), expr)
                        if not valid_image_reference(expr):
                            self.warnings.add("unresolved_template_image")
                    self.add_image(expr, "template", public_path(name))

    def _values_images(self, values, origin, chart_digest, prefix):
        def add(value, paths):
            evidence = [source for source, layer in self.layers
                        if any(lookup(layer, path) is not MISSING for path in paths)]
            self.add_image(value, "values", " + ".join([origin, *dict.fromkeys(evidence)]))
        def walk(node, key="", group=False, path=""):
            if isinstance(node, list):
                for child in node:
                    walk(child, key, group, path)
                return
            if not isinstance(node, dict):
                if (group or key in ("image", "images", "imageref", "imagereference")) and isinstance(node, str):
                    add(node, [path])
                return
            image_map = (group or key in ("image", "images") or key.endswith("image") or
                         ("repository" in node and ("tag" in node or "digest" in node)))
            if image_map:
                full = node.get("reference") or node.get("ref")
                repository = node.get("repository") or (node.get("name") if any(k in node for k in ("tag", "digest", "registry")) else None)
                fields = [path + "." + field for field in ("repository", "name", "registry", "tag", "digest", "reference", "ref")]
                if valid_image_reference(full):
                    add(full, fields)
                elif valid_image_reference(repository):
                    registry = node.get("registry")
                    if isinstance(registry, str) and registry:
                        repository = registry.rstrip("/") + "/" + repository
                    digest = node.get("digest") or (chart_digest if key == "image" and not node.get("tag") else "")
                    tag = node.get("tag")
                    if digest:
                        repository = repository.split("@")[0] + "@" + str(digest)
                    elif tag and "@" not in repository:
                        repository += ":" + str(tag)
                    add(repository, fields)
            for field, child in node.items():
                if not re.fullmatch(IDENTIFIER, field):
                    continue
                norm = field.lower()
                if SENSITIVE.search(norm) or norm in ("chart", "charts", "dependencies", "repositories"):
                    continue
                if image_map and norm in {"repository", "registry", "name", "reference", "ref", "tag", "digest", "pullpolicy"}:
                    continue
                walk(child, norm, key == "images", path + "." + field if path else prefix + field)
        walk(values)


def _literal_image_fields(node):
    if isinstance(node, list):
        for item in node:
            yield from _literal_image_fields(item)
    elif isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str) or SENSITIVE.search(key) or key in ("data", "stringData", "env"):
                continue
            if key == "image" and isinstance(value, str):
                yield value
            else:
                yield from _literal_image_fields(value)


def template_helpers(files):
    """Index complete named template bodies. Helm names are global, so reject collisions."""
    helpers = {}
    for path, data in files.items():
        if "templates" not in PurePosixPath(path).parts or not (b"define" in data or b"block" in data):
            continue
        try:
            text = data.decode("utf-8-sig")
        except UnicodeError:
            return {}
        comment, name = False, None
        for token in HELPER_TOKEN.finditer(text):
            if token[1] is None:
                comment = token[0].startswith("{{")
                continue
            if comment:
                # A subsequent action scan must not treat commented code as evidence.
                name = None
                continue
            code = token[1].strip("- \t\r\n")
            if re.match(r"(?:define|block)\s+", code):
                # A block can replace an included helper. Reserve its name without evaluating it.
                definition = re.match(r'(define|block)\s+(["`])([\w.-]{1,128})\2', code)
                if not definition or len(helpers) >= MAX_FILES:
                    return {}
                key = definition[3]
                unique = definition[1] == "define" and definition.end() == len(code) and key not in helpers
                name = key if unique else None
                helpers[key] = None
                start, depth, trim = token.end(), 0, token[1].endswith("-")
            elif name and re.match(r"(?:if|with|range)\s+", code):
                depth += 1
            elif name and code == "end":
                if depth:
                    depth -= 1
                    continue
                if token.start() - start <= MAX_HELPER:
                    body = text[start:token.start()]
                    if trim:
                        body = body.lstrip()
                    helpers[name] = (path, body.rstrip() if token[1].startswith("-") else body)
                name = None
    return helpers


def _image_action(action, chart, helpers, resolved):
    values, meta = chart["values"], chart["meta"]
    include = re.fullmatch(r'include\s+"([\w.-]{1,128})"\s+\.', action.strip("- \t\r\n"))
    if not include:
        return simple_image_action(action, values, meta)
    helper = helpers.get(include[1])
    if not helper or not helper[0].startswith(chart["prefix"] + "templates/") or len(helper[1]) > MAX_IMAGE_HELPER:
        return "?"
    if include[1] not in resolved:
        resolved[include[1]] = _helper_image_part(helper[1], values, meta)
    return resolved[include[1]]


def _image_helper_actions(body, field):
    """Follow simple image-field guards only, retaining the chosen formatting actions."""
    active, branches, output = True, [], []
    pos, trim = 0, False
    for token in ACTION.finditer(body):
        gap = body[pos:token.start()]
        if gap and (gap.strip() or not (trim or token[1].startswith("-"))):
            return []
        pos, trim = token.end(), token[1].endswith("-")
        code = token[1].strip("- \t\r\n")
        if code == "end":
            if not branches:
                return []
            active, _ = branches.pop()
            continue
        if code.startswith("if "):
            branches.append((active, active))
        elif code == "else" or code.startswith("else if "):
            if not branches or branches[-1][1] is None:
                return []
        elif code.startswith(("range ", "with ", "define ", "block ")):
            return []
        else:
            if active:
                output.append(code)
            continue
        parent, remaining = branches[-1]
        guard = re.fullmatch(r"(?:else )?if \.Values\.(image\.(?:digest|sha|tag)|global\.imageRegistry)", code)
        if guard and field(guard[1]) != "?":
            active = remaining and bool(field(guard[1]))
        elif code == 'if not (hasPrefix "sha256:" $digest)':
            active = remaining and not field("image.digest").startswith("sha256:")
        elif code == "else":
            active = remaining
        else:
            return []
        branches[-1] = (parent, None if code == "else" else remaining and not active)
    tail = body[pos:]
    return [] if branches or tail.strip() or (tail and not trim) else output


def _helper_image_part(body, values, meta):
    """Resolve only known formatting operations on declared image fields and chart metadata."""
    def field(path):
        value = lookup(values, path)
        if value is MISSING or value is None:
            return ""
        return value if isinstance(value, str) and len(value) <= 512 else "?"

    output = _image_helper_actions(body, field)
    version, tag = label(meta.get("appVersion")), field("image.tag")
    if output == ["(((.Values.global).image).registry) | default ((.Values.global).imageRegistry) "
                  "| default .Values.image.registry"]:
        return field("global.image.registry") or field("global.imageRegistry") or field("image.registry") or "?"
    if output == ['printf ":%s" .Chart.AppVersion']:
        return ":" + version if version else "?"
    if output == ['printf ":%s" .Values.image.tag']:
        return ":" + tag if tag else "?"
    if output in (["$digest := .Values.image.digest", 'printf "@%s" $digest'],
                  ["$digest := .Values.image.digest", '$digest = printf "sha256:%s" $digest', 'printf "@%s" $digest']):
        return "@" + ("sha256:" if len(output) == 3 else "") + field("image.digest")
    if len(output) != 1:
        return "?"
    image = re.fullmatch(
        r'printf "%s/%s:%s(@%s)?" \.Values\.(global\.imageRegistry|image\.registry) \.Values\.image\.repository '
        r'\(default (\(printf "v%s" \.Chart\.AppVersion\)|\.Chart\.AppVersion) \.Values\.image\.tag\)'
        r'(?: \.Values\.(image\.(?:sha|digest)))?', output[0])
    if not image or bool(image[1]) != bool(image[4]) or not (tag or version):
        return "?"
    tag = tag or ("v" if image[3].startswith("(") else "") + version
    digest = "@" + field(image[4]) if image[4] else ""
    return field(image[2]) + "/" + field("image.repository") + ":" + tag + digest


def simple_image_action(action, values, meta):
    """Resolve a bounded subset of literal formatting. Unknown Helm code stays unresolved."""
    def operand(token):
        match = VALUE.fullmatch(token)
        if match:
            value = lookup(values, match[1])
        elif token in (".Chart.AppVersion", ".Chart.Version"):
            value = meta.get("appVersion" if token == ".Chart.AppVersion" else "version")
        elif re.fullmatch(r'"[A-Za-z0-9./_:@+-]*"', token):
            value = token[1:-1]
        else:
            return None
        return str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else None

    parts = [part.strip() for part in action.strip("- ").split("|")]
    if len(parts) > 4:
        return "?"
    printf = re.fullmatch(r'printf\s+"(%s[:/@]%s)"\s+(\S+)\s+(\S+)', parts[0])
    if printf:
        items = [operand(printf[2]), operand(printf[3])]
        value = printf[1] % tuple(items) if None not in items else None
    else:
        value = operand(parts[0])
    for part in parts[1:]:
        if part == "quote":
            continue
        fallback = re.fullmatch(r"default\s+(\S+)", part)
        if not fallback:
            return "?"
        value = value or operand(fallback[1])
    return value if value is not None else "?"


def container_expressions(text):
    """Locate image fields of container list entries, ignoring block scalars and Secret data."""
    for part in re.split(r"(?m)^---[ \t]*(?:#[^\r\n]*)?\r?$", text):
        if not re.search(r"(?m)^kind:\s*['\"]?(?:Secret|ConfigMap)\b", part):
            yield from _container_lines(part)


def _container_lines(text):
    collection = item = block = None
    for line in text.splitlines():
        content = line.lstrip()
        indent = len(line) - len(content)
        if not content or content.startswith(("#", "{{")):
            continue
        if block is not None:
            if indent > block:
                continue
            block = None
        if re.search(r":\s*[|>][+-]?[0-9]?\s*(?:#.*)?$", content):
            block = indent
        if re.fullmatch(r"(?:containers|initContainers|ephemeralContainers):\s*(?:#.*)?", content):
            collection, item = indent, None
            continue
        if collection is None:
            continue
        if indent < collection or (indent == collection and not content.startswith("-")):
            collection = item = None
            continue
        if content == "-" or content.startswith("- "):
            if item is None or indent <= item:
                item = indent
                content = content[1:].lstrip()
            else:
                continue
        elif item is None or indent != item + 2:
            continue
        if content.startswith("image:"):
            yield content[6:].split(" #", 1)[0].strip().strip("'\"")


def public_path(path):
    """Expose chart-relative file provenance, excluding unusual/unprintable names."""
    return path if len(path) <= 300 and re.fullmatch(r"[A-Za-z0-9_./!+-]+", path) else "[chart file]"
