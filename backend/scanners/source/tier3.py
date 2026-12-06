"""Bounded, intraprocedural misuse checks. Never execute source or export literals.

Values live only in this module's transient abstract environment. Scope/branch
boundaries and unknown mutations deliberately sacrifice recall for honest evidence.
"""
from __future__ import annotations

import ast
import base64
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import math
from pathlib import Path
import re

from backend.scanners._finding import RawFinding
from backend.scanners.source.tier1 import EXT_TO_LANGUAGE
from backend.scanners.source.tier2 import _parser

LIMIT = 8192
MAX_DEPTH = 32
MAX_FILE = 2 * 1024 * 1024
SECURITY_NAME = re.compile(r"(?:^|_)(?:key|secret|token|password|passwd|nonce|iv|seed)(?:$|_)|(?:Key|Secret|Token|Password|Nonce|IV)$", re.I)
PUBLIC_NAME = re.compile(r"public|certificate|cert_|fingerprint|key_id|keyid", re.I)
CALLS = {"call", "call_expression", "method_invocation", "object_creation_expression", "new_expression"}
STRINGS = {"string", "string_literal", "interpreted_string_literal", "raw_string_literal", "template_string", "concatenated_string"}
ASSIGNMENTS = {"assignment", "assignment_expression", "short_var_declaration", "assignment_statement", "variable_declarator", "var_spec", "const_spec"}
FUNCTIONS = {"function_definition", "function_declaration", "method_declaration", "constructor_declaration", "arrow_function", "function_expression", "lambda", "func_literal", "method_definition"}
BRANCHES = {"if_statement", "for_statement", "while_statement", "do_statement", "try_statement", "switch_statement", "switch_expression", "select_statement", "with_statement", "for_in_statement", "enhanced_for_statement"}
RULES = {
    "hardcoded-key": ("CWE-321", "Hardcoded cryptographic key", "A source constant reaches a recognized key parameter.", "Generate a fresh key using a CSPRNG, store it in a secret manager, and rotate any deployed copy."),
    "hardcoded-secret": ("CWE-798", "Potential embedded secret", "A security-related name and a sufficiently varied literal indicate a candidate secret.", "Review whether this is a real secret; if deployed, remove it from source, store it securely and rotate it."),
    "weak-random": ("CWE-338", "Weak randomness in a security context", "A non-cryptographic random source reaches a key/IV parameter or a security-named variable.", "Use the platform CSPRNG for keys, tokens and IVs; review and rotate affected deployed material."),
    "ecb-mode": ("CWE-327", "ECB mode configured", "A recognized cipher API receives an explicit ECB mode, resolved through local constants.", "Use an authenticated encryption mode such as AES-GCM with correctly managed nonces."),
    "constant-iv": ("CWE-1204", "Constant IV or nonce", "A source constant reaches a recognized IV/nonce parameter.", "For CBC, use a fresh unpredictable IV. For GCM/CTR, enforce nonce uniqueness per key; review the full encryption lifecycle."),
}
LIMITATION = "Static source evidence only; execution, credential validity and runtime key/IV reuse are not established."


@dataclass(frozen=True)
class Value:
    kind: str = "unknown"
    value: object = None
    origin: int = 0
    line: int = 1
    depth: int = 0


UNKNOWN = Value()


def _entropy(data: bytes) -> float:
    return -sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values()) if data else 0.0


def _bytes(value: Value) -> bytes | None:
    if value.kind != "literal":
        return None
    if isinstance(value.value, bytes):
        return value.value
    if isinstance(value.value, str):
        return value.value.encode("utf-8")
    return None


class Analyzer:
    def __init__(self, path: Path, source: bytes, language: str, scan_id: str):
        self.path, self.source, self.language, self.scan_id = path, source, language, scan_id
        self.findings: dict[tuple, RawFinding] = {}

    def text(self, node):
        return self.source[node.start_byte:node.end_byte].decode("utf-8", errors="replace") if node else ""

    def symbol(self, name):
        return Value("symbol", name)

    def literal(self, node, value):
        if isinstance(value, (str, bytes)) and len(value.encode("utf-8") if isinstance(value, str) else value) > LIMIT:
            return UNKNOWN
        return Value("literal", value, node.start_byte, node.start_point.row + 1)

    def emit(self, rule, node, value=UNKNOWN, *, potential=False, material=None, mode=None, primitive="AES"):
        cwe, title, explanation, remediation = RULES[rule]
        if rule == "constant-iv" and mode == "CBC":
            cwe = "CWE-329"
        material_rule = rule in {"hardcoded-key", "hardcoded-secret"}
        origin = value.origin if material_rule else node.start_byte
        identity = "m1-" + hashlib.sha256(f"{self.path.name}:{origin}:{'material' if material_rule else rule}".encode()).hexdigest()[:20]
        if rule == "hardcoded-key":
            self.findings.pop(("hardcoded-secret", value.origin), None)
        if rule == "hardcoded-secret" and ("hardcoded-key", value.origin) in self.findings:
            return
        data = _bytes(value)
        facts = dict(ruleId=rule, identity=identity, certainty="potential" if potential else "observed",
                     cwe=cwe, title=title, explanation=explanation, remediation=remediation,
                     limitation=LIMITATION, sourceLine=value.line if value.kind != "unknown" else node.start_point.row + 1,
                     sinkLine=node.start_point.row + 1, traceDepth=min(value.depth, MAX_DEPTH))
        if material:
            facts["materialType"] = material
        if data is not None:
            facts.update(byteLength=len(data), entropyBitsPerByte=round(_entropy(data), 3))
        finding = RawFinding(sourceModule="M1_source_scanner", scanTargetId=self.scan_id,
            filePath=str(self.path), lineNumber=node.start_point.row + 1, language=self.language,
            rawSignal=f"{title} (literal values redacted)", detectedPrimitive=("Embedded key material" if material_rule else primitive if rule in {"constant-iv", "ecb-mode"} else "Weak random material"),
            primitiveCategory="key-management" if material_rule or rule == "weak-random" else "symmetric-cipher",
            artifactType="related-crypto-material" if material_rule or rule == "weak-random" else "algorithm",
            usageContext="key-management" if material_rule else "encryption", mode=mode,
            confidence=0.65 if potential else 0.95, detectionTier="ast-dataflow", misuseFacts=facts)
        self.findings[(rule, origin)] = finding

    def invalidate(self, node, env):
        """Unknown calls/index writes may mutate all aliases of an argument."""
        if node is None:
            return
        names = {self.text(n) for n in self.walk(node) if n.type == "identifier"}
        origins = {env[name].origin for name in names if name in env and env[name].kind not in {"symbol", "unknown"}}
        for name in list(env):
            if name in names or (env[name].kind not in {"symbol", "unknown"} and env[name].origin in origins):
                env[name] = UNKNOWN

    def walk(self, node):
        yield node
        for child in node.named_children:
            yield from self.walk(child)

    def name(self, node, env):
        if node is None:
            return ""
        if node.type in {"identifier", "type_identifier", "package_identifier"}:
            v = env.get(self.text(node), UNKNOWN)
            return str(v.value) if v.kind == "symbol" else ""
        if node.type in {"attribute", "member_expression", "selector_expression", "field_access"}:
            base = node.child_by_field_name("object") or node.child_by_field_name("operand")
            part = node.child_by_field_name("attribute") or node.child_by_field_name("property") or node.child_by_field_name("field")
            root = self.name(base, env)
            return f"{root}.{self.text(part)}" if root else ""
        text = self.text(node)
        if text.startswith(("javax.crypto.", "java.security.", "java.util.")):
            return text
        return ""

    def evaluate(self, node, env, depth=0):
        if node is None or depth > MAX_DEPTH or node.has_error:
            return UNKNOWN
        typ, text = node.type, self.text(node)
        if typ in {"identifier", "type_identifier"}:
            v = env.get(text, UNKNOWN)
            return replace(v, depth=v.depth + 1) if v.depth < MAX_DEPTH else UNKNOWN
        if typ in STRINGS:
            try:
                if self.language == "python":
                    value = ast.literal_eval(text)
                elif typ in {"raw_string_literal", "template_string"}:
                    if "${" in text:
                        return UNKNOWN
                    value = text[1:-1]
                else:
                    value = ast.literal_eval(text)
                return self.literal(node, value) if isinstance(value, (str, bytes)) else UNKNOWN
            except (ValueError, SyntaxError, MemoryError, RecursionError):
                return UNKNOWN
        if typ in {"integer", "number", "int_literal", "decimal_integer_literal"}:
            try:
                return self.literal(node, int(text.replace("_", ""), 0) if text.startswith(("0x", "0o", "0b")) else int(text.replace("_", "")))
            except ValueError:
                return UNKNOWN
        if typ in {"parenthesized_expression", "as_expression", "type_assertion", "expression_list"}:
            return self.evaluate(node.named_children[0], env, depth + 1) if len(node.named_children) == 1 or typ == "as_expression" else UNKNOWN
        if typ in {"attribute", "member_expression", "selector_expression", "field_access"}:
            name = self.name(node, env)
            if re.fullmatch(r"(?:Crypto|Cryptodome)\.Cipher\.AES\.MODE_(ECB|CBC|GCM|CTR|CFB|OFB)", name):
                return self.literal(node, name.rsplit("_", 1)[-1])
            return self.symbol(name) if name else UNKNOWN
        if typ in {"binary_operator", "binary_expression"}:
            left = self.evaluate(node.child_by_field_name("left"), env, depth + 1)
            right = self.evaluate(node.child_by_field_name("right"), env, depth + 1)
            if left.kind == "weak" or right.kind == "weak":
                return left if left.kind == "weak" else right
            if left.kind != "literal" or right.kind != "literal":
                return UNKNOWN
            op_node = node.child_by_field_name("operator")
            op = self.text(op_node) if op_node else self.source[node.child_by_field_name("left").end_byte:node.child_by_field_name("right").start_byte].decode().strip()
            try:
                if op == "+" and type(left.value) == type(right.value) and isinstance(left.value, (str, bytes)):
                    return self.literal(node, left.value + right.value)
                if op == "*" and isinstance(left.value, (str, bytes)) and isinstance(right.value, int) and 0 <= right.value <= LIMIT and len(left.value) * right.value <= LIMIT:
                    return self.literal(node, left.value * right.value)
            except (TypeError, OverflowError):
                pass
            return UNKNOWN
        if typ == "array_creation_expression":
            dimensions = [n for n in self.walk(node) if n.type == "decimal_integer_literal"]
            if re.match(r"new\s+byte\s*\[", text) and len(dimensions) == 1 and "{" not in text:
                size = self.evaluate(dimensions[0], env)
                if size.kind == "literal" and 0 <= size.value <= LIMIT:
                    return self.literal(node, bytes(size.value))
            return UNKNOWN
        if typ == "type_conversion_expression" and re.sub(r"\s", "", self.text(node.child_by_field_name("type"))) == "[]byte":
            return self.evaluate(node.child_by_field_name("operand"), env, depth + 1)
        if typ in CALLS:
            return self.call(node, env, depth)
        return UNKNOWN

    def call(self, node, env, depth):
        if node.type == "method_invocation":
            obj = node.child_by_field_name("object")
            base = self.name(obj, env)
            name = f"{base}.{self.text(node.child_by_field_name('name'))}" if base else ""
            fn = None
        else:
            fn = node.child_by_field_name("function") or node.child_by_field_name("constructor") or node.child_by_field_name("type")
            name = self.name(fn, env)
            obj = fn.child_by_field_name("object") if fn else None
        args_node = node.child_by_field_name("arguments")
        args, keywords = [], {}
        for arg in args_node.named_children if args_node else []:
            if arg.type == "keyword_argument":
                keywords[self.text(arg.child_by_field_name("name"))] = self.evaluate(arg.child_by_field_name("value"), env, depth + 1)
            else:
                args.append(self.evaluate(arg, env, depth + 1))
        get = lambda i: args[i] if len(args) > i else UNKNOWN
        receiver = self.evaluate(obj, env, depth + 1) if obj is not None and not name else UNKNOWN
        # Value-preserving wrappers, never arbitrary methods/function returns.
        method = self.text(node.child_by_field_name("name")) if node.type == "method_invocation" else self.text(fn.child_by_field_name("property") or fn.child_by_field_name("attribute")) if fn else ""
        if receiver.kind in {"literal", "weak", "secure"} and method in {"encode", "getBytes", "toString"}:
            return receiver
        if name in {"str", "bytes", "bytearray"} and self.language == "python":
            return get(0)
        if name == "Buffer.from":
            value = get(0)
            if get(1).value in {"hex", "base64"} and isinstance(value.value, str):
                try:
                    decoded = bytes.fromhex(value.value) if get(1).value == "hex" else base64.b64decode(value.value, validate=True)
                    return self.literal(node, decoded)
                except (ValueError, TypeError):
                    return UNKNOWN
            return value
        if name == "Buffer.alloc" or (name == "make" and self.language == "go" and args_node and args_node.named_children and self.text(args_node.named_children[0]).replace(" ", "") == "[]byte"):
            size = get(0) if name == "Buffer.alloc" else get(1)
            if size.kind == "literal" and isinstance(size.value, int) and 0 <= size.value <= LIMIT and (name != "Buffer.alloc" or len(args) == 1):
                return self.literal(node, bytes(size.value))
            return UNKNOWN
        if name in {"java.util.Random", "java.security.SecureRandom", "random.Random", "random.SystemRandom"}:
            return self.symbol("random" if name == "random.Random" else "secrets" if name == "random.SystemRandom" else name)
        weak = name == "Math.random" or bool(re.fullmatch(r"random\.(?:random|randbytes|randint|randrange|getrandbits|choice|choices|uniform)|java\.util\.Random\.(?:nextInt|nextLong|nextFloat|nextDouble|nextBytes|nextBoolean)|math/rand\.(?:Int|Intn|Int31|Int31n|Int63|Int63n|Float32|Float64|Read|Uint32|Uint64)", name))
        if weak:
            if name.endswith((".nextBytes", ".Read")):
                self.fill(args_node, env, "weak", node)
            return Value("weak", None, node.start_byte, node.start_point.row + 1)
        if name.startswith(("secrets.", "java.security.SecureRandom.", "crypto/rand.")) or name in {"os.urandom", "crypto.randomBytes", "crypto.randomFillSync"}:
            if name.endswith((".nextBytes", ".Read", ".randomFillSync")):
                self.fill(args_node, env, "secure", node)
            return Value("secure", None, node.start_byte, node.start_point.row + 1)
        key, iv, mode, known = UNKNOWN, UNKNOWN, None, True
        primitive = "AES"
        if name in {"Crypto.Cipher.AES.new", "Cryptodome.Cipher.AES.new"}:
            key, mode = keywords.get("key", get(0)), keywords.get("mode", get(1)).value
            iv = keywords.get("iv", keywords.get("IV", keywords.get("nonce", get(2))))
        elif name == "crypto.createCipheriv":
            key, iv = get(1), get(2)
            mode = self.mode(get(0))
            primitive = self.cipher_name(get(0))
        elif name == "javax.crypto.spec.SecretKeySpec":
            key = get(0)
        elif name in {"cryptography.hazmat.primitives.ciphers.algorithms.AES", "crypto/aes.NewCipher"}:
            key = get(0)
        elif name == "javax.crypto.Cipher.getInstance":
            mode = self.mode(get(0))
            primitive = self.cipher_name(get(0))
        elif name in {"javax.crypto.spec.IvParameterSpec", "javax.crypto.spec.GCMParameterSpec"}:
            iv = get(1) if name.endswith("GCMParameterSpec") else get(0)
            primitive = "Cipher IV configuration"
        elif name in {"crypto/cipher.NewCBCEncrypter", "crypto/cipher.NewCTR"}:
            iv, mode = get(1), "CBC" if name.endswith("CBCEncrypter") else "CTR"
            primitive = "Cipher IV configuration"
        elif name.startswith("cryptography.hazmat.primitives.ciphers.modes.") and name.rsplit(".", 1)[-1] in {"ECB", "CBC", "GCM", "CTR", "CFB", "OFB"}:
            mode, iv = name.rsplit(".", 1)[-1], get(0)
            primitive = "Cipher IV configuration"
        else:
            known = False
        if known:
            if _bytes(key) is not None:
                self.emit("hardcoded-key", node, key, material="secret-key")
            if key.kind == "weak":
                self.emit("weak-random", node, key, material="secret-key")
            if mode == "ECB":
                self.emit("ecb-mode", node, mode="ECB", primitive=primitive)
            if mode != "ECB" and _bytes(iv) is not None:
                self.emit("constant-iv", node, iv, material="nonce" if mode in {"GCM", "CTR"} else "initialization-vector", mode=mode, primitive=primitive)
            if iv.kind == "weak":
                self.emit("weak-random", node, iv, material="initialization-vector")
            return UNKNOWN
        # require/import bindings are established only for recognized modules.
        if name == "require" and get(0).value in {"crypto", "node:crypto"}:
            return self.symbol("crypto")
        self.invalidate(args_node, env)
        self.invalidate(obj, env)
        return UNKNOWN

    def fill(self, args_node, env, kind, node):
        if not args_node or not args_node.named_children:
            return
        arg = args_node.named_children[0]
        name = self.text(arg)
        previous = env.get(name, UNKNOWN)
        for alias, value in list(env.items()):
            if alias == name or (previous.kind not in {"unknown", "symbol"} and value.kind not in {"unknown", "symbol"} and value.origin == previous.origin):
                env[alias] = Value(kind, None, node.start_byte, node.start_point.row + 1)

    def mode(self, value):
        if value.kind == "literal" and isinstance(value.value, str):
            match = re.search(r"(?:^|[-/])(ECB|CBC|GCM|CTR|CFB|OFB)(?:$|[-/])", value.value, re.I)
            return match.group(1).upper() if match else None
        return None

    def cipher_name(self, value):
        if value.kind == "literal" and isinstance(value.value, str):
            name = re.split(r"[-/]", value.value.upper())[0]
            return {"AES": "AES", "DES": "DES", "DESEDE": "3DES", "CHACHA20": "ChaCha20"}.get(name, "Cipher IV configuration")
        return "Cipher IV configuration"

    def imports(self, node, env):
        typ = node.type
        if typ in {"import_statement", "import_from_statement"} and self.language == "python":
            module = self.text(node.child_by_field_name("module_name"))
            for child in node.named_children:
                if child == node.child_by_field_name("module_name"):
                    continue
                if child.type == "aliased_import":
                    name = self.text(child.child_by_field_name("name"))
                    alias = self.text(child.child_by_field_name("alias"))
                else:
                    name = self.text(child)
                    alias = name.split(".")[0] if not module else name
                full = f"{module}.{name}" if module else name if child.type == "aliased_import" else alias
                env[alias] = self.symbol(full)
            return True
        if typ == "import_declaration" and self.language == "java":
            text = re.sub(r"^import\s+(?:static\s+)?|;|\s", "", self.text(node))
            if not text.endswith(".*"):
                env[text.rsplit(".", 1)[-1]] = self.symbol(text)
            return True
        if typ == "import_spec" and self.language == "go":
            path = self.text(node.child_by_field_name("path")).strip('"`')
            name = self.text(node.child_by_field_name("name")) or path.rsplit("/", 1)[-1]
            env[name] = self.symbol(path)
            return True
        if typ == "import_statement" and self.language in {"javascript", "typescript"}:
            source = self.text(node.child_by_field_name("source")).strip('"\'')
            if source in {"crypto", "node:crypto"}:
                for n in self.walk(node):
                    if n.type == "import_specifier":
                        original = self.text(n.child_by_field_name("name"))
                        alias = self.text(n.child_by_field_name("alias")) or original
                        env[alias] = self.symbol(f"crypto.{original}")
                    elif n.type == "namespace_import":
                        env[self.text(n.named_children[-1])] = self.symbol("crypto")
                    elif n.type == "import_clause":
                        for child in n.named_children:
                            if child.type == "identifier":
                                env[self.text(child)] = self.symbol("crypto")
            return True
        return False

    def statement(self, node, env):
        if node.has_error and node.type in ASSIGNMENTS:
            self.invalidate(node, env)
            return
        if self.imports(node, env):
            return
        if node.type in FUNCTIONS:
            # Do not treat outer values as local constants. Inherited import symbols
            # are invalidated by parameters and local bindings before body traversal.
            inner = {k: v for k, v in env.items() if v.kind == "symbol"}
            params = node.child_by_field_name("parameters")
            for n in self.walk(params) if params else []:
                if n.type == "identifier":
                    inner[self.text(n)] = UNKNOWN
            body = node.child_by_field_name("body")
            if body:
                for n in self.walk(body):
                    if n.type in ASSIGNMENTS:
                        target = n.child_by_field_name("left") or n.child_by_field_name("name")
                        if target and target.type == "identifier":
                            inner[self.text(target)] = UNKNOWN
                self.statement(body, inner)
            return
        if node.type in BRANCHES:
            for child in node.named_children:
                self.statement(child, dict(env))
            for n in self.walk(node):
                if n.type in ASSIGNMENTS:
                    self.invalidate(n.child_by_field_name("left") or n.child_by_field_name("name"), env)
            for key, value in list(env.items()):
                if value.kind != "symbol":
                    env[key] = UNKNOWN
            return
        if node.type in ASSIGNMENTS:
            target = node.child_by_field_name("left") or node.child_by_field_name("name")
            value_node = node.child_by_field_name("right") or node.child_by_field_name("value")
            value = self.evaluate(value_node, env)
            targets = target.named_children if target and target.type == "expression_list" else [target]
            for i, dest in enumerate(targets):
                if dest is None:
                    continue
                if dest.type != "identifier":
                    if dest.type == "object_pattern" and value.kind == "symbol" and value.value == "crypto":
                        for binding in dest.named_children:
                            original = binding.child_by_field_name("key") or binding
                            alias = binding.child_by_field_name("value") or binding
                            env[self.text(alias)] = self.symbol(f"crypto.{self.text(original)}")
                        continue
                    self.invalidate(dest, env)
                    continue
                name = self.text(dest)
                env[name] = value if i == 0 else UNKNOWN
                if value_node and (data := _bytes(value)) is not None:
                    private = b"-----BEGIN " in data and b"PRIVATE KEY-----" in data
                    if private or (SECURITY_NAME.search(name) and not PUBLIC_NAME.search(name) and len(data) >= 16 and _entropy(data) >= 3.0):
                        self.emit("hardcoded-secret", dest, value, potential=True, material="private-key" if private else "credential")
                if value.kind == "weak" and SECURITY_NAME.search(name) and not PUBLIC_NAME.search(name):
                    self.emit("weak-random", dest, value, material="token")
            return
        if node.type in CALLS:
            self.evaluate(node, env)
            return
        if node.type in {"augmented_assignment", "update_expression"}:
            self.invalidate(node, env)
            return
        if node.type in {"return_statement", "raise_statement", "throw_statement"}:
            for child in node.named_children:
                self.evaluate(child, env)
            for key, value in list(env.items()):
                if value.kind != "symbol":
                    env[key] = UNKNOWN
            return
        for child in node.named_children:
            self.statement(child, env)


def scan_misuse(path: Path, scan_target_id: str) -> list[RawFinding]:
    language = EXT_TO_LANGUAGE.get(path.suffix.lower())
    if not language:
        return []
    try:
        if path.stat().st_size > MAX_FILE:
            return []
        source = path.read_bytes()
        parser = _parser("tsx" if path.suffix.lower() == ".tsx" else language)
        tree = parser.parse(source)
        analyzer = Analyzer(path, source, language, scan_target_id)
        env = {name: analyzer.symbol(name) for name in ("str", "bytes", "bytearray") if language == "python"}
        if language in {"javascript", "typescript"}:
            env.update({name: analyzer.symbol(name) for name in ("Math", "Buffer", "require")})
        if language == "go":
            env["make"] = analyzer.symbol("make")
        analyzer.statement(tree.root_node, env)
        return list(analyzer.findings.values())
    except (OSError, RecursionError):
        return []


def redact_signal(signal: str) -> str:
    """Remove literals/comments from every public M1 signal, including fallbacks.

    Algorithm/parameter fields are extracted before this step. Retaining an
    apparent algorithm label here could disclose a key whose value is "AES".
    API names remain available to purpose/context inference.
    """
    literal_or_comment = re.compile(
        r"(?P<literal>(?:[bBrRuUfF]{0,2})(?:\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`[\s\S]*?`))"
        r"|(?P<comment>\#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/)"
        r"|(?P<number>\b(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?)\b)"
    )
    return literal_or_comment.sub(lambda m: '"[REDACTED]"' if m.lastgroup == "literal" else "[REDACTED]", signal)
