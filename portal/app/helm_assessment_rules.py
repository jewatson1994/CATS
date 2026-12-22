"""Bounded YAML parsing and inference of missing values from local Helm chart declarations."""
from __future__ import annotations

from fractions import Fraction
import math
import re

import yaml


IDENTIFIER = r"[A-Za-z_][A-Za-z0-9_-]{0,63}"
PATH = rf"{IDENTIFIER}(?:\.{IDENTIFIER}){{0,15}}"
VALUE = re.compile(rf"\$?\.Values\.({PATH})(?![\w.-])")
ACTION = re.compile(r"{{((?:(?!{{|}})[\s\S])*)}}")
MISSING = object()
MAX_FIELDS = 48
SENSITIVE = re.compile(r"password|passwd|passphrase|token|secret|credential|api.?key|linking.?key|private.?key|auth|certificate", re.I)


def public_boolean_setting(setting):
    """Only simple boolean assignments can appear verbatim in replay metadata."""
    if not isinstance(setting, str):
        return False
    path, _, value = setting.partition("=")
    return bool(re.fullmatch(PATH, path) and not SENSITIVE.search(path) and value in {"true", "false"})


class InputError(ValueError):
    """A fixed diagnostic code, safe to publish."""


class _Loader(yaml.SafeLoader):
    depth = 0
    count = 0
    yaml_implicit_resolvers = {
        key: [(tag, rx) for tag, rx in rules if tag != "tag:yaml.org,2002:timestamp"]
        for key, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def compose_node(self, parent, index):
        self.depth += 1
        self.count += 1
        try:
            if self.depth > 50 or self.count > 150000:
                raise InputError("document_limit")
            alias = self.check_event(yaml.AliasEvent)
            node = super().compose_node(parent, index)
            if not hasattr(self, "expanded"):
                self.expanded = {}
            if alias:
                # SafeLoader expands YAML merge aliases during construction. Account for
                # the expanded tree beforehand, including recursive merge aliases.
                if node not in self.expanded:
                    raise InputError("document_limit")
            elif isinstance(node, yaml.MappingNode):
                self.expanded[node] = 1 + sum(self.expanded[k] + self.expanded[v] for k, v in node.value)
            elif isinstance(node, yaml.SequenceNode):
                self.expanded[node] = 1 + sum(self.expanded[v] for v in node.value)
            else:
                self.expanded[node] = 1
            if self.expanded[node] > 150000:
                raise InputError("document_limit")
            return node
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        keys = [k.value for k, _ in node.value if isinstance(k, yaml.ScalarNode)]
        if len(keys) != len(set(keys)):
            raise InputError("ambiguous_yaml")
        return super().construct_mapping(node, deep)


class _DefaultValuesLoader(_Loader):
    # Native Helm consumes the last occurrence in a chart's default values.
    # Keep all of the node, depth and alias limits of the assessment loader.
    construct_mapping = yaml.SafeLoader.construct_mapping


def documents(data, *, loader=_Loader):
    """Bound alias expansion as well as nesting before any subsequent traversal."""
    if len(data) > 16 * 1024 * 1024:
        raise InputError("document_limit")
    budget = 150000

    def visit(value, depth):
        nonlocal budget
        budget -= 1
        if depth > 50 or budget < 0:
            raise InputError("document_limit")
        if isinstance(value, dict):
            for key, child in value.items():
                if not isinstance(key, str):
                    raise InputError("unsupported_yaml")
                visit(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                visit(child, depth + 1)
        elif value is not None and not isinstance(value, (bool, str, int, float)):
            raise InputError("unsupported_yaml")

    try:
        docs = []
        for doc in yaml.load_all(data, Loader=loader):
            visit(doc, 0)
            if doc is not None:
                docs.append(doc)
        return docs
    except (yaml.YAMLError, RecursionError, UnicodeError, OverflowError, ValueError) as exc:
        raise InputError("invalid_yaml") from exc


def mapping(data, *, helm_defaults=False):
    docs = documents(data, loader=_DefaultValuesLoader if helm_defaults else _Loader)
    if not docs:
        return {}
    if len(docs) != 1 or not isinstance(docs[0], dict):
        raise InputError("invalid_mapping")
    return docs[0]


def merge(base, layer):
    result = dict(base)
    for key, value in layer.items():
        if isinstance(result.get(key), dict) and isinstance(value, dict):
            value = merge(result[key], value)
        result[key] = value
    return result


def lookup(values, path):
    for key in path.split("."):
        if not isinstance(values, dict) or key not in values:
            return MISSING
        values = values[key]
    return values


def put(values, path, value):
    keys = path.split(".")
    for key in keys[:-1]:
        values = values.setdefault(key, {})
        if not isinstance(values, dict):
            return
    values[keys[-1]] = value


def _refs(action, variables):
    # Quoted messages are data, never evidence of a value path.
    code = re.sub(r'"(?:\\.|[^"\\])*"|\x60[^\x60]*\x60', " ", action)
    result = VALUE.findall(code)
    for variable in re.findall(r"\$([A-Za-z_]\w*)", code):
        if variable in variables:
            result.append(variables[variable])
    return list(dict.fromkeys(result))


def validation_rules(text):
    """Resolve required operands and explicit empty-value guards, including local variables."""
    rules, variables, stack = [], {}, []
    line, last = 1, 0
    for token in ACTION.finditer(text):
        action = token[1].strip("- \t\n\r")
        line += text.count("\n", last, token.start())
        last = token.start()
        refs = _refs(action, variables)
        assignment = re.match(r"\$(\w+)\s*:=", action)
        if assignment and len(refs) == 1:
            variables[assignment[1]] = refs[0]
        if re.match(r"(?:if|with|range|define|block)\s", action):
            stack.append(action)
        elif action == "end" and stack:
            stack.pop()
        elif action.startswith("else") and stack:
            stack[-1] = action[4:].strip()
        if re.search(r'\brequired\s+"', action) and refs:
            rules.append((line, "required", refs))
        if re.match(r"fail\s+", action):
            # Do not manufacture matching values for regexes or bypass positive gates.
            for gate in reversed(stack):
                negative = re.findall(rf"(?:\bnot|\bempty)\s+(\$?\.Values\.{PATH}|\$[A-Za-z_]\w*)", gate)
                choices = [path for item in negative for path in _refs(item, variables)]
                if not choices and re.search(r"\bnot\s+\(\s*or\b", gate):
                    choices = _refs(gate, variables)
                if choices:
                    choices.sort(key=lambda p: 0 if re.search(r"(?:secret(?:name|ref)?|existingclaim)$", p, re.I) else 1)
                    rules.append((line, "conditional", choices))
                    break
        if len(stack) > 128 or len(rules) > 512:
            break
    return rules


def helper_validation(call, helpers, prefix, before):
    """Follow simple root-context includes when Helm points at the caller.

    Only accept a single required operand or a single empty-value guard.
    A helper accepting a dict, changing scope or checking multiple conditions
    cannot tell us which root value to supply.
    """
    # A dot passed from inside a loop or with block is not the chart root.
    # A named template may also have received an entirely different context.
    scopes = []
    for token in ACTION.finditer(before):
        code = token[1].strip("- \t\n\r")
        if re.match(r"\$\s*:?=", code):
            return None
        block = re.match(r"(if|with|range|define|block)\s", code)
        if block:
            scopes.append(block[1])
        elif code == "end" and scopes:
            scopes.pop()
        elif code.startswith("else with ") and scopes:
            scopes[-1] = "with"
        if len(scopes) > 128:
            return None
    if any(scope != "if" for scope in scopes):
        return None
    for _ in range(6):
        include = re.fullmatch(r'(?:include|template)\s+"([\w.-]+)"\s+[.$]', call)
        helper = helpers.get(include[1]) if include else None
        if not helper or not helper[0].startswith(prefix + "templates/"):
            return None
        body = helper[1]
        actions = [token[1].strip("- \t\n\r") for token in ACTION.finditer(body)]
        if len(actions) == 1:
            call = actions[0]
            if not re.fullmatch(rf'required\s+"[^"]*"\s+\$?\.Values\.{PATH}', call):
                continue
        elif not (len(actions) == 3 and re.fullmatch(rf"if\s+(?:not|empty)\s+\$?\.Values\.{PATH}", actions[0])
                  and actions[1].startswith("fail ") and actions[2] == "end"):
            return None
        rules = validation_rules(body)
        return rules[0] if len(rules) == 1 else None
    return None


def property_schema(schema, path):
    for key in path.split("."):
        props = schema.get("properties") if isinstance(schema, dict) else None
        schema = props.get(key) if isinstance(props, dict) else None
    return schema if isinstance(schema, dict) else {}


def active_schema(original, values):
    """Read local references and simple, decidable conditional requirements without fetching schemas."""
    remaining = 4096

    def combine(first, second):
        result = merge(first, second)
        required = [key for spec in (first, second) for key in
                    (spec["required"] if isinstance(spec.get("required"), list) else []) if isinstance(key, str)]
        if required:
            result["required"] = list(dict.fromkeys(required))
        return result

    def condition(test, current):
        if not isinstance(test, dict) or not isinstance(current, dict) or set(test) - {"properties", "required"}:
            return None
        required, props = test.get("required", []), test.get("properties", {})
        if not isinstance(required, list) or not isinstance(props, dict):
            return None
        if any(not isinstance(key, str) or key not in current for key in required):
            return False
        for key, constraint in props.items():
            if key not in current:
                continue
            if not isinstance(constraint, dict):
                return None
            if set(constraint) == {"const"}:
                if current[key] != constraint["const"]:
                    return False
            elif set(constraint) == {"enum"} and isinstance(constraint["enum"], list):
                if current[key] not in constraint["enum"]:
                    return False
            else:
                return None
        return True

    def resolve(spec, current, refs, depth):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 40:
            raise InputError("schema_limit")
        if not isinstance(spec, dict):
            return {}
        normalized = {key: value for key, value in spec.items()
                      if key not in ("$defs", "definitions", "$ref", "allOf", "if", "then", "else", "properties", "items")}
        ref = spec.get("$ref")
        local = re.fullmatch(rf"#/(\$defs|definitions)/({IDENTIFIER})", ref) if isinstance(ref, str) else None
        if local and ref not in refs and isinstance(original.get(local[1]), dict):
            normalized = combine(resolve(original[local[1]].get(local[2]), current, refs | {ref}, depth + 1), normalized)
        parts = spec.get("allOf", [])
        if not isinstance(parts, list):
            parts = []
        active = condition(spec["if"], current) if "if" in spec else None
        for part in [*parts, spec.get("then" if active else "else") if active is not None else None]:
            if isinstance(part, dict):
                normalized = combine(normalized, resolve(part, current, refs, depth + 1))
        props = spec.get("properties")
        if isinstance(props, dict):
            resolved = {key: resolve(sub, current.get(key) if isinstance(current, dict) else None, refs, depth + 1)
                        for key, sub in props.items() if re.fullmatch(IDENTIFIER, key)}
            normalized = combine(normalized, {"properties": resolved})
        if isinstance(spec.get("items"), dict):
            normalized["items"] = resolve(spec["items"], None, refs, depth + 1)
        return normalized

    return resolve(original, values, frozenset(), 0)


def schema_rules(schema, values, prefix=""):
    if not isinstance(schema, dict):
        return []
    required, props = schema.get("required", []), schema.get("properties", {})
    if not isinstance(required, list) or not isinstance(props, dict):
        return []
    rules = []
    requirements = dict.fromkeys(k for k in required if isinstance(k, str))
    for key in dict.fromkeys([*requirements, *props]):
        if not re.fullmatch(IDENTIFIER, key):
            continue
        path = prefix + key
        sub = props.get(key, {})
        present = isinstance(values, dict) and key in values
        needs_value = not present
        if present and isinstance(sub, dict) and values[key] in ("", [], None):
            minimum = sub.get("minLength", sub.get("minItems", 0))
            needs_value = ((isinstance(minimum, int) and minimum > 0) or
                           (isinstance(sub.get("enum"), list) and values[key] not in sub["enum"]))
        if (key in requirements and not present) or (present and needs_value):
            rules.append(path)
        if present or key in requirements:
            rules.extend(schema_rules(sub, values.get(key, {}) if isinstance(values, dict) else {}, path + "."))
        if len(rules) >= 512:
            break
    return rules


def _number(schema, key, integer):
    """Choose an inert value on the schema's permitted interval and multiple."""
    values = {}
    for name in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"):
        if name in schema:
            n = schema[name]
            if type(n) not in (int, float) or abs(n) > 2**53 or not math.isfinite(n):
                return MISSING
            values[name] = Fraction(str(n))
    limit = 2**53
    low = max(values.get("minimum", -limit), values.get("exclusiveMinimum", -limit))
    high = min(values.get("maximum", limit), values.get("exclusiveMaximum", limit))
    preferred = 443 if key.endswith("port") else 1
    step = values.get("multipleOf", 1 if integer else None)
    if step is not None:
        if step <= 0:
            return MISSING
        if integer:
            step = Fraction(step).numerator
        first = math.ceil(Fraction(low) / step)
        last = math.floor(Fraction(high) / step)
        first += first * step == values.get("exclusiveMinimum")
        last -= last * step == values.get("exclusiveMaximum")
        if first > last:
            return MISSING
        n = min(max(round(Fraction(preferred) / step), first), last) * step
    else:
        if low > high:
            return MISSING
        n = min(max(preferred, low), high)
        if n in (values.get("exclusiveMinimum"), values.get("exclusiveMaximum")):
            if low == high:
                return MISSING
            n = (low + high) / 2
    return int(n) if int(n) == n else float(n)


def placeholder(path, schema, current):
    """Construct inert values of the declared type. Never invent an image to scan."""
    parts = path.lower().split(".")
    if any(p in {"image", "images", "repository", "registry", "digest", "tag"} for p in parts):
        return MISSING
    key = parts[-1]
    typ = schema.get("type")
    if typ is None:
        if "properties" in schema:
            typ = "object"
        elif "items" in schema:
            typ = "array"
    if isinstance(typ, list):
        typ = next((t for t in typ if isinstance(t, str) and t != "null"), None)
    if typ is None and current is not MISSING and current is not None:
        typ = {bool: "boolean", int: "integer", float: "number", list: "array", dict: "object"}.get(type(current))
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        if SENSITIVE.search(path):
            return "cats-assessment" if "cats-assessment" in enum else MISSING
        return next((v for v in enum if isinstance(v, (bool, int, float, str)) and len(str(v)) <= 256), MISSING)
    if typ in ("integer", "number") or (typ is None and re.search(r"port$|replicas$|count$", key)):
        return _number(schema, key, integer=typ != "number")
    if typ == "boolean":
        return True
    if typ == "array":
        count, item = schema.get("minItems", 1), schema.get("items", {})
        if not isinstance(count, int) or not 0 <= count <= 8 or not isinstance(item, dict):
            return MISSING
        child = placeholder(path + ".item", item, MISSING)
        return [child] * max(count, 1) if child is not MISSING else MISSING
    if typ == "object":
        return {}
    fmt = schema.get("format")
    if fmt in ("uri", "url", "uri-reference") or re.search(r"url$|uri$|endpoint$|address$", key):
        return "https://assessment.invalid"
    if fmt in ("hostname", "idn-hostname") or key.endswith(("host", "hostname", "domain")):
        return "assessment.invalid"
    if fmt == "email" or key.endswith("email"):
        return "assessment@example.invalid"
    if fmt == "ipv4":
        return "192.0.2.1"
    if fmt == "ipv6":
        return "2001:db8::1"
    low, high = schema.get("minLength", 1), schema.get("maxLength", 256)
    if not isinstance(low, int) or not isinstance(high, int) or not 0 <= low <= min(high, 256):
        return MISSING
    return "cats-assessment".ljust(low, "x")[:high]
